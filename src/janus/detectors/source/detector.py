"""tree-sitter based source-code detector (ADR-0004).

Only call / constructor nodes are candidates. Comments are never read. String literals are
read only as arguments of a recognised API. Callees are resolved through the file's imports
before matching ``rules/source_apis.yaml``.
"""

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Literal

import tree_sitter_c
import tree_sitter_cpp
import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from janus.core.models import AssetKind, CryptoAsset, Location, Primitive
from janus.detectors.base import MAX_TEXT_BYTES, Detector, Observation, evidence
from janus.detectors.names import parse_cipher_string, split_signature_algorithm
from janus.detectors.source.rules import (
    ApiRule,
    ArgSpec,
    BoundRule,
    LanguageKey,
    SourceApiRules,
    load_source_rules,
)

Dialect = Literal["python", "java", "go", "c", "cpp", "javascript", "typescript", "tsx"]


@dataclass(frozen=True, slots=True)
class _DialectInfo:
    rules: LanguageKey
    language: Callable[[], object]


_DIALECTS: dict[Dialect, _DialectInfo] = {
    "python": _DialectInfo("python", tree_sitter_python.language),
    "java": _DialectInfo("java", tree_sitter_java.language),
    "go": _DialectInfo("go", tree_sitter_go.language),
    "c": _DialectInfo("c", tree_sitter_c.language),
    "cpp": _DialectInfo("c", tree_sitter_cpp.language),
    "javascript": _DialectInfo("javascript", tree_sitter_javascript.language),
    "typescript": _DialectInfo("javascript", tree_sitter_typescript.language_typescript),
    "tsx": _DialectInfo("javascript", tree_sitter_typescript.language_tsx),
}

EXTENSIONS: dict[str, Dialect] = {
    ".py": "python",
    ".java": "java",
    ".go": "go",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
}

_CALLS: dict[LanguageKey, frozenset[str]] = {
    "python": frozenset({"call"}),
    "java": frozenset({"method_invocation", "object_creation_expression"}),
    "go": frozenset({"call_expression"}),
    "c": frozenset({"call_expression"}),
    "javascript": frozenset({"call_expression", "new_expression"}),
}
_ALL_CALLS = frozenset().union(*_CALLS.values())
# Qualified constant references matched by `reference: true` rules (never callees).
_REFERENCES: dict[LanguageKey, frozenset[str]] = {"go": frozenset({"selector_expression"})}
_STRING = frozenset(
    {
        "string",
        "string_literal",
        "interpreted_string_literal",
        "raw_string_literal",
        "template_string",
        "concatenated_string",
    }
)
_STRING_CONTENT = frozenset(
    {
        "string_content",
        "string_fragment",
        "interpreted_string_literal_content",
        "raw_string_literal_content",
        "escape_sequence",
    }
)
_INTERPOLATION = frozenset({"interpolation", "template_substitution"})
_INT = frozenset(
    {
        "integer",
        "decimal_integer_literal",
        "hex_integer_literal",
        "int_literal",
        "number_literal",
        "number",
    }
)
_NULL = frozenset({"none", "null", "undefined", "nil", "null_literal"})
_COMMENTS = frozenset({"comment", "line_comment", "block_comment"})
# Nodes that open a new function scope (follow-up calls never cross these).
_SCOPES = frozenset(
    {
        "function_definition",  # python, c, c++
        "lambda",
        "method_declaration",  # java, go
        "constructor_declaration",
        "lambda_expression",  # java, c++
        "function_declaration",  # go, js/ts
        "func_literal",
        "function_expression",  # js/ts
        "function",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
        "generator_function",
    }
)
_WRAPPERS = frozenset({"parenthesized_expression", "expression_list"})
_BYTE_GEN_ARG0 = frozenset(
    {
        "urandom",
        "token_bytes",
        "get_random_bytes",
        "randomBytes",
        "getBytesSync",
        "randbytes",
        "Uint8Array",
        "alloc",
    }
)
_JS_GLOBAL_PREFIXES = ("window.", "globalThis.", "self.")
_REQUIRE_CALL = re.compile(r"^require\((['\"`])(?P<mod>.+?)\1\)\.(?P<rest>.+)$")
_MAX_KEY_BITS = 65536


@cache
def _parser(dialect: Dialect) -> Parser:
    return Parser(Language(_DIALECTS[dialect].language()))


def _text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _parse_int(text: str) -> int | None:
    t = text.strip().replace("_", "").rstrip("lLuU")
    for base in (0, 10):
        try:
            return int(t, base)
        except ValueError:
            continue
    return None


def _children(node: Node | None) -> list[Node]:
    if node is None:
        return []
    return [c for c in node.named_children if c.type not in _COMMENTS]


@dataclass(frozen=True, slots=True)
class Val:
    """A statically resolved argument value."""

    kind: Literal["str", "int", "bytes", "symbol", "ident", "none", "other", "multi"]
    text: str = ""
    num: int | None = None
    # kind "multi": the variable may hold one of these (some assignments or a default branch
    # resolve, others do not, or they differ). Becomes candidate findings (ADR-0022).
    alts: tuple["Val", ...] = ()
    via: str = ""  # how a multi value was found: "" (assignments) or "table" (ADR-0022)


@dataclass(frozen=True, slots=True)
class _Name:
    name: str
    primitive: Primitive | None = None
    mode: str | None = None


class _FileAnalysis:
    """Single-pass index of one parsed file: imports, constants and call sites."""

    def __init__(self, dialect: Dialect, source: bytes, rules: SourceApiRules) -> None:
        self.dialect = dialect
        self.lang: LanguageKey = _DIALECTS[dialect].rules
        self.rules = rules
        self.lines = source.decode("utf-8", errors="replace").splitlines()
        self.imports: dict[str, str] = {}
        self.wildcards: list[str] = []
        self.includes: list[str] = []
        self.consts: dict[str, Node] = {}
        self.assigns: dict[str, list[tuple[int | None, Node]]] = {}
        # Go tables (ADR-0022 fix 3): struct field order, composite-literal values per
        # field, and variables typed as a local struct per function scope
        self.struct_fields: dict[str, list[str]] = {}
        self.embedded: dict[str, list[str]] = {}
        self.literals: list[Node] = []
        self.typed_vars: dict[int, dict[str, str]] = {}
        # JS finite domains (ADR-0022 fix 7): functions, object tables of function refs, calls
        self.functions: dict[str, tuple[Node, list[str]]] = {}
        self._domain_guard: set[tuple[str, int]] = set()
        self.fixed: dict[str, Val] = {}
        self.calls: list[Node] = []
        self.refs: list[Node] = []
        self.by_callee: dict[str, list[Node]] = {}
        # byte ranges of arguments a matched rule already read its name from: a constant
        # reference inside one (hmac.New(crypto.SHA256.New, k)) is not reported twice
        self.consumed: list[tuple[int, int]] = []
        root = _parser(dialect).parse(source).root_node
        self._index(root)

    # ------------------------------------------------------------------ indexing

    def _index(self, root: Node) -> None:
        call_types = _CALLS[self.lang]
        ref_types = _REFERENCES.get(self.lang, frozenset())
        stack = [root]
        while stack:
            node = stack.pop()
            t = node.type
            if t in _COMMENTS:
                continue
            if t in call_types:
                self.calls.append(node)
                self.by_callee.setdefault(self.callee_text(node), []).append(node)
            elif t in ref_types and not _is_callee(node):
                self.refs.append(node)
            self._index_imports(node)
            self._index_consts(node)
            if self.lang == "go":
                self._index_go_tables(node)
            elif self.lang == "javascript" and t == "function_declaration":
                fname, params = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("parameters"),
                )
                if fname is not None and params is not None:
                    names = [_text(c) for c in params.named_children if c.type == "identifier"]
                    self.functions[_text(fname)] = (node, names)
            stack.extend(reversed(node.children))
        self.calls.sort(key=lambda n: n.start_byte)
        self.refs.sort(key=lambda n: n.start_byte)

    def _index_imports(self, node: Node) -> None:
        t = node.type
        if self.lang == "python":
            if t == "import_statement":
                for n in node.children_by_field_name("name"):
                    if n.type == "aliased_import":
                        self.imports[_text(n.child_by_field_name("alias"))] = _text(
                            n.child_by_field_name("name")
                        )
                    else:
                        head = _text(n).split(".")[0]
                        self.imports[head] = head
            elif t == "import_from_statement":
                mod_node = node.child_by_field_name("module_name")
                if mod_node is None or mod_node.type == "relative_import":
                    return
                mod = _text(mod_node)
                if any(c.type == "wildcard_import" for c in node.children):
                    self.wildcards.append(mod)
                for n in node.children_by_field_name("name"):
                    if n.type == "aliased_import":
                        name = _text(n.child_by_field_name("name"))
                        self.imports[_text(n.child_by_field_name("alias"))] = f"{mod}.{name}"
                    else:
                        self.imports[_text(n)] = f"{mod}.{_text(n)}"
        elif self.lang == "java" and t == "import_declaration":
            if any(c.type == "static" for c in node.children):
                return
            target = next(
                (c for c in node.named_children if c.type in ("scoped_identifier", "identifier")),
                None,
            )
            if target is None:
                return
            full = _text(target)
            if any(c.type == "asterisk" for c in node.children):
                self.wildcards.append(full)
            else:
                self.imports[full.rsplit(".", 1)[-1]] = full
        elif self.lang == "go" and t == "import_spec":
            path = self._string(node.child_by_field_name("path")) or ""
            alias_node = node.child_by_field_name("name")
            if alias_node is not None:
                alias = _text(alias_node)
            else:
                segs = path.split("/")
                alias = segs[-2] if len(segs) > 1 and re.fullmatch(r"v\d+", segs[-1]) else segs[-1]
            if alias == ".":
                self.wildcards.append(path)
            elif alias != "_":
                self.imports[alias] = path
        elif self.lang == "javascript":
            if t == "import_statement":
                mod = self._module(self._string(node.child_by_field_name("source")))
                clause = next((c for c in node.named_children if c.type == "import_clause"), None)
                for c in _children(clause):
                    if c.type == "identifier":
                        self.imports[_text(c)] = mod
                    elif c.type == "namespace_import":
                        for ident in c.named_children:
                            self.imports[_text(ident)] = mod
                    elif c.type == "named_imports":
                        for spec in c.named_children:
                            name = _text(spec.child_by_field_name("name"))
                            alias = _text(spec.child_by_field_name("alias")) or name
                            self.imports[alias] = f"{mod}.{name}"
            elif t == "variable_declarator":
                value = node.child_by_field_name("value")
                if value is None or value.type != "call_expression":
                    return
                if _text(value.child_by_field_name("function")) != "require":
                    return
                args = _children(value.child_by_field_name("arguments"))
                if not args:
                    return
                mod = self._module(self._string(args[0]))
                target = node.child_by_field_name("name")
                if target is None:
                    return
                if target.type == "identifier":
                    self.imports[_text(target)] = mod
                elif target.type == "object_pattern":
                    for p in target.named_children:
                        if p.type == "shorthand_property_identifier_pattern":
                            self.imports[_text(p)] = f"{mod}.{_text(p)}"
                        elif p.type == "pair_pattern":
                            key = _text(p.child_by_field_name("key"))
                            self.imports[_text(p.child_by_field_name("value"))] = f"{mod}.{key}"
        elif self.lang == "c" and t == "preproc_include":
            self.includes.append(_text(node.child_by_field_name("path")).strip('<>"'))

    def _index_consts(self, node: Node) -> None:
        t = node.type
        pairs: list[tuple[Node | None, Node | None]] = []
        if t in ("assignment", "assignment_expression"):
            pairs.append((node.child_by_field_name("left"), node.child_by_field_name("right")))
        elif t == "variable_declarator":
            pairs.append((node.child_by_field_name("name"), node.child_by_field_name("value")))
        elif t in ("short_var_declaration", "assignment_statement"):
            lefts = _children(node.child_by_field_name("left"))
            rights = _children(node.child_by_field_name("right"))
            pairs.extend(zip(lefts, rights, strict=False))
        elif t in ("const_spec", "var_spec"):
            names = node.children_by_field_name("name")
            values = _children(node.child_by_field_name("value"))
            pairs.extend(zip(names, values, strict=False))
        elif t == "preproc_def":
            pairs.append((node.child_by_field_name("name"), node.child_by_field_name("value")))
        elif t == "init_declarator":
            decl = node.child_by_field_name("declarator")
            while decl is not None and decl.type in ("pointer_declarator", "array_declarator"):
                decl = decl.child_by_field_name("declarator")
            pairs.append((decl, node.child_by_field_name("value")))
        elif t == "array_declarator" and self.lang == "c":
            self._index_c_array(node)
        for left, right in pairs:
            if left is not None and right is not None and left.type == "identifier":
                self.consts[_text(left)] = right
                self.assigns.setdefault(_text(left), []).append((_scope_id(node), right))

    def _index_go_tables(self, node: Node) -> None:
        t = node.type
        if t == "type_spec":
            name, body = node.child_by_field_name("name"), node.child_by_field_name("type")
            if name is None or body is None or body.type != "struct_type":
                return
            fields: list[str] = []
            embedded: list[str] = []
            for decl in body.named_children[0].named_children if body.named_children else []:
                if decl.type != "field_declaration":
                    continue
                names = [_text(n) for n in decl.children_by_field_name("name")]
                if not names:  # embedded struct: its fields are promoted
                    embedded.append(_text(decl.child_by_field_name("type")).lstrip("*"))
                fields += names or embedded[-1:]
            self.struct_fields[_text(name)] = fields
            self.embedded[_text(name)] = embedded
        elif t == "composite_literal":
            self.literals.append(node)
        elif t in ("method_declaration", "function_declaration"):
            lists = [node.child_by_field_name("receiver"), node.child_by_field_name("parameters")]
            scope = self.typed_vars.setdefault(node.id, {})
            for plist in lists:
                for param in _children(plist):
                    if param.type != "parameter_declaration":
                        continue
                    typ = _text(param.child_by_field_name("type")).lstrip("*")
                    for n in param.children_by_field_name("name"):
                        scope[_text(n)] = typ

    def _table(self, typ: str, field: str) -> list[Node]:
        """Values given to ``typ.field`` by every composite literal of ``typ`` in this file."""
        order = self.struct_fields.get(typ)
        if order is not None and field not in order:
            return []  # declared here without that field
        out: list[Node] = []
        for lit in self.literals:
            if _text(lit.child_by_field_name("type")) != typ:
                continue
            elems = _children(lit.child_by_field_name("body"))
            for i, el in enumerate(elems):
                if el.type == "keyed_element":
                    key, val = [*_children(el), None, None][:2]
                    if key is not None and val is not None and _text(key) == field:
                        out.append(_children(val)[0] if _children(val) else val)
                elif (
                    el.type == "literal_element" and order and i < len(order) and order[i] == field
                ):
                    out.append(_children(el)[0] if _children(el) else el)
        return out

    def _table_value(self, node: Node, depth: int) -> Val | None:
        """``m.Hash`` (or ``m.Hash.New``) where ``m`` is a local struct-typed variable: the
        set of values the file's composite literals give that field (ADR-0022 fix 3)."""
        if self.lang != "go" or node.type != "selector_expression":
            return None
        parts = re.sub(r"\s+", "", _text(node)).split(".")
        if len(parts) < 2:
            return None
        cur = node.parent
        typ: str | None = None
        while cur is not None and typ is None:
            if cur.type in ("method_declaration", "function_declaration"):
                typ = self.typed_vars.get(cur.id, {}).get(parts[0])
                break
            cur = cur.parent
        if typ is None:
            return None
        values = self._table(typ, parts[1])
        for emb in self.embedded.get(typ, []) if not values else []:
            values += self._table(emb, parts[1])  # promoted from an embedded struct
        if not values:
            return None
        rest = "".join("." + p for p in parts[2:])
        alts: list[Val] = []
        for v in values:
            val = self.value(v, depth + 1)
            if val.kind == "symbol":
                alts.append(Val("symbol", val.text + rest))
            elif val.kind in ("str", "int") and not rest:
                alts.append(val)
        alts = list(dict.fromkeys(alts))
        return Val("multi", alts=tuple(alts), via="table") if alts else None

    def _index_c_array(self, node: Node) -> None:
        """``unsigned char key[16];`` → key is 16 bytes of key material."""
        name = node.child_by_field_name("declarator")
        size = node.child_by_field_name("size")
        decl = node.parent
        while decl is not None and decl.type not in ("declaration", "field_declaration"):
            decl = decl.parent
        type_text = _text(decl.child_by_field_name("type")) if decl is not None else ""
        if name is None or size is None or not re.search(r"char|uint8|byte", type_text):
            return
        n = self._int_of(size)
        if n is not None:
            self.fixed[_text(name)] = Val("bytes", num=n)

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _module(name: str | None) -> str:
        return (name or "").removeprefix("node:")

    def _string(self, node: Node | None) -> str | None:
        if node is None or node.type not in _STRING:
            return None
        if node.type == "concatenated_string":
            parts = [self._string(c) for c in node.named_children]
            return None if any(p is None for p in parts) else "".join(p or "" for p in parts)
        if any(c.type in _INTERPOLATION for c in node.children):
            return None
        content = [c for c in node.children if c.type in _STRING_CONTENT]
        if content:
            return "".join(_text(c) for c in content)
        raw = _text(node)
        return re.sub(r"^[a-zA-Z]*(['\"`]+)(.*?)\1$", r"\2", raw, flags=re.DOTALL)

    def _int_of(self, node: Node) -> int | None:
        v = self.value(node)
        return v.num if v.kind == "int" else None

    def callee_text(self, call: Node) -> str:
        t = call.type
        if t == "method_invocation":
            obj = call.child_by_field_name("object")
            name = _text(call.child_by_field_name("name"))
            raw = f"{_text(obj)}.{name}" if obj is not None else name
        elif t == "object_creation_expression":
            raw = "new " + re.sub(r"<.*>", "", _text(call.child_by_field_name("type")))
        elif t == "new_expression":
            raw = "new " + _text(call.child_by_field_name("constructor"))
        else:
            raw = _text(call.child_by_field_name("function"))
        raw = re.sub(r"\s+", "", raw).replace("?.", ".")
        if raw.startswith("new"):
            raw = "new " + raw[3:].lstrip()
        raw = raw.removeprefix("::")
        for prefix in _JS_GLOBAL_PREFIXES:
            raw = raw.removeprefix(prefix)
        return raw

    def resolve(self, callee: str) -> list[str]:
        """Fully-qualified candidates for a callee, using imports. Empty = unresolved."""
        if self.lang == "c":
            return [callee]
        prefix = ""
        if callee.startswith("new "):
            prefix, callee = "new ", callee[4:]
        m = _REQUIRE_CALL.match(callee)
        if m and self.lang == "javascript":
            return [f"{prefix}{self._module(m.group('mod'))}.{m.group('rest')}"]
        head, _, rest = callee.partition(".")
        if head in self.imports:
            base = self.imports[head]
            if self.lang == "go":
                return [f"{prefix}{base}.{rest}"] if rest else []
            return [f"{prefix}{base}.{rest}" if rest else f"{prefix}{base}"]
        out: list[str] = []
        if self.lang == "java" and rest and head[:1].islower():
            out.append(prefix + callee)  # fully-qualified use: javax.crypto.Cipher.getInstance
        if self.lang == "javascript" and callee.startswith("crypto.subtle."):
            out.append(callee)  # WebCrypto global
        out.extend(f"{prefix}{w}.{callee}" for w in self.wildcards)
        return out

    def args(self, call: Node) -> tuple[list[Node], dict[str, Node]]:
        pos: list[Node] = []
        kw: dict[str, Node] = {}
        for a in _children(call.child_by_field_name("arguments")):
            if a.type == "keyword_argument":
                name, value = a.child_by_field_name("name"), a.child_by_field_name("value")
                if name is not None and value is not None:
                    kw[_text(name)] = value
            elif a.type in ("list_splat", "dictionary_splat", "spread_element"):
                continue
            else:
                pos.append(a)
        return pos, kw

    def value(self, node: Node, depth: int = 0) -> Val:
        t = node.type
        if depth > 6:
            return Val("other")
        if t in _WRAPPERS:
            kids = _children(node)
            return self.value(kids[0], depth + 1) if len(kids) == 1 else Val("other")
        if t in _NULL:
            return Val("none")
        if t in _STRING:
            s = self._string(node)
            return Val("str", s) if s is not None else Val("other", _text(node))
        if t in _INT:
            n = _parse_int(_text(node))
            return Val("int", num=n) if n is not None else Val("other", _text(node))
        if t == "preproc_arg":
            raw = _text(node).strip()
            n = _parse_int(raw)
            if n is not None:
                return Val("int", num=n)
            if raw.startswith('"') and raw.endswith('"'):
                return Val("str", raw[1:-1])
            return Val("symbol", raw)
        if t == "identifier":
            name = _text(node)
            if name in self.fixed:
                return self.fixed[name]
            scoped = self._scoped_value(name, node, depth)
            if scoped is not None:
                return scoped
            if len(self.assigns.get(name, [])) > 1:
                # assigned only in other functions, more than once: not this variable
                return Val("symbol" if self.lang == "c" else "ident", name)
            if self.lang == "javascript" and name not in self.assigns:
                domain = self._param_domain(node, name, depth)
                if domain is not None:
                    return domain
            target = self.consts.get(name)
            if target is not None and target is not node:
                resolved = self.value(target, depth + 1)
                # A variable holding a call result is a runtime value unless the call is an
                # imported API object (e.g. curve = ec.SECP256R1()).
                local_call = target.type in _ALL_CALLS and resolved.kind == "symbol"
                if local_call and not self.resolve(resolved.text):
                    return Val("ident", name)
                return resolved
            return Val("symbol" if self.lang == "c" else "ident", name)
        if t in _ALL_CALLS or t == "array_creation_expression":
            n = self._byte_len(node, depth)
            if n is not None:
                return Val("bytes", num=n)
            if t in _ALL_CALLS:
                callee = self.callee_text(node)
                if self._api_call(callee):
                    return Val("symbol", callee)
                # a project function's result (digest_for(alg)) is a run-time value, never
                # an algorithm named after the function
                return Val("ident", callee)
        alts = self._default_branches(node, depth)
        if alts is not None:
            return alts
        table = self._table_value(node, depth)
        if table is not None:
            return table
        if self.lang == "javascript":
            js = self._js_finite(node, depth)
            if js is not None:
                return js
        if t in (
            "attribute",
            "member_expression",
            "selector_expression",
            "field_access",
            "scoped_identifier",
            "qualified_identifier",
            "field_expression",
        ):
            return Val("symbol", re.sub(r"\s+", "", _text(node)))
        return Val("other", _text(node))

    def _scoped_value(self, name: str, node: Node, depth: int) -> Val | None:
        """Assignments to ``name`` in the use's function scope (else file level). One
        resolved value everywhere -> that value; some resolved -> ``multi`` (candidates).
        None when the name has no assignment in either scope (caller falls back)."""
        assigns = self.assigns.get(name, [])
        scope = _scope_id(node)
        here = [r for s, r in assigns if s == scope and r is not node]
        if not here and scope is not None:
            here = [r for s, r in assigns if s is None and r is not node]
        if not here:
            return None
        vals = [self._assigned(r, name, depth) for r in here]
        return _merge_values(vals)

    def _assigned(self, target: Node, name: str, depth: int) -> Val:
        """Value of one assignment. A call result is a run-time value unless the call is an
        imported API object (e.g. ``curve = ec.SECP256R1()``)."""
        resolved = self.value(target, depth + 1)
        if (
            target.type in _ALL_CALLS
            and resolved.kind == "symbol"
            and not self.resolve(resolved.text)
        ):
            return Val("ident", name)
        return resolved

    def _default_branches(self, node: Node, depth: int) -> Val | None:
        t = node.type
        branches: list[Node] = []
        if t in ("boolean_operator", "binary_expression"):
            op = node.child_by_field_name("operator")
            if _text(op) in ("or", "||", "??"):
                sides = (node.child_by_field_name("left"), node.child_by_field_name("right"))
                branches = [n for n in sides if n is not None]
        elif t in ("conditional_expression", "ternary_expression"):
            kids = _children(node)
            if t == "conditional_expression" and self.lang == "python" and len(kids) == 3:
                branches = [kids[0], kids[2]]  # a if cond else b
            elif len(kids) == 3:
                branches = [kids[1], kids[2]]  # cond ? a : b
        if not branches:
            return None
        return _merge_values([self.value(b, depth + 1) for b in branches])

    # ------------------------------------------------------------------ JS finite domains

    def _js_finite(self, node: Node, depth: int) -> Val | None:
        """ADR-0022 fix 7: ``'sha' + bits`` where ``bits`` has a finite set of values in this
        file (a regex group of literal alternatives, or every in-file call's argument)."""
        t = node.type
        if t == "binary_expression" and _text(node.child_by_field_name("operator")) == "+":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or right is None:
                return None
            lv, rv = self.value(left, depth + 1), self.value(right, depth + 1)
            la, ra = _choices(lv), _choices(rv)
            if not la or not ra or len(la) * len(ra) > 16:
                return None
            joined = list(dict.fromkeys(Val("str", a + b) for a in la for b in ra))
            if len(joined) == 1:  # every combination is the same string: exact
                return joined[0]
            return Val("multi", alts=tuple(joined), via="concatenation")
        if t == "subscript_expression":
            return self._regex_group(node, depth)
        return None

    def _regex_group(self, node: Node, depth: int) -> Val | None:
        """``m[2]`` with ``m = s.match(/...(256|384|512).../)``: the group's literal options."""
        obj, idx = node.child_by_field_name("object"), node.child_by_field_name("index")
        if obj is None or idx is None or obj.type != "identifier":
            return None
        n = _parse_int(_text(idx))
        target = self.consts.get(_text(obj))
        if n is None or target is None or target.type != "call_expression":
            return None
        if not self.callee_text(target).endswith(".match"):
            return None
        pos, _ = self.args(target)
        if not pos or pos[0].type != "regex":
            return None
        pattern = _text(pos[0].child_by_field_name("pattern"))
        options = _capture_group(pattern, n)
        if not options:
            return None
        return Val("multi", alts=tuple(Val("str", o) for o in options), via="concatenation")

    def _param_domain(self, node: Node, name: str, depth: int) -> Val | None:
        """A parameter's values: the argument every in-file call passes for it, directly
        (``f(x)``) or through an object table of function references (``T[k](x)``)."""
        cur = node.parent
        while cur is not None and cur.type != "function_declaration":
            cur = cur.parent
        if cur is None:
            return None
        fname = _text(cur.child_by_field_name("name"))
        params = self.functions.get(fname, (cur, []))[1]
        if name not in params:
            return None
        key = (fname, params.index(name))
        if key in self._domain_guard or depth > 6:
            return None
        self._domain_guard.add(key)
        try:
            vals: list[Val] = []
            for call in self.calls:
                if call.type != "call_expression" or fname not in self._call_targets(call):
                    continue
                pos, _ = self.args(call)
                if key[1] >= len(pos):
                    return None
                vals.append(self.value(pos[key[1]], depth + 1))
        finally:
            self._domain_guard.discard(key)
        if not vals or any(v.kind not in (*_NAMED, "multi") for v in vals):
            return None
        merged = _merge_values(vals)
        return merged if merged.kind != "other" else None

    def _call_targets(self, call: Node) -> list[str]:
        fn = call.child_by_field_name("function")
        if fn is None:
            return []
        if fn.type == "identifier":
            return [_text(fn)]
        if fn.type == "subscript_expression":
            table = fn.child_by_field_name("object")
            obj = self.consts.get(_text(table)) if table is not None else None
            if obj is not None and obj.type == "object":
                pairs = [p for p in _children(obj) if p.type == "pair"]
                return [_text(p.child_by_field_name("value")) for p in pairs]
        return []

    def _byte_len(self, node: Node, depth: int) -> int | None:
        if node.type == "array_creation_expression":
            if "byte" not in _text(node.child_by_field_name("type")):
                return None
            dims = next((c for c in node.named_children if c.type == "dimensions_expr"), None)
            kids = _children(dims)
            return self._num(kids[0], depth) if kids else None
        callee = self.callee_text(node)
        last = re.split(r"\.|::", callee.removeprefix("new "))[-1]
        pos, kw = self.args(node)
        if last in _BYTE_GEN_ARG0 and pos:
            return self._num(pos[0], depth)
        if last == "make" and len(pos) >= 2 and "byte" in _text(pos[0]):
            return self._num(pos[1], depth)
        if last == "generate_key":
            bits_node = kw.get("bit_length") or (pos[0] if pos else None)
            bits = self._num(bits_node, depth) if bits_node is not None else None
            return bits // 8 if bits else None
        return None

    def _num(self, node: Node, depth: int) -> int | None:
        v = self.value(node, depth + 1)
        return v.num if v.kind == "int" else None

    # ------------------------------------------------------------------ observation

    def observations(self, rel: str) -> Iterator[Observation]:
        for call in self.calls:
            callee = self.callee_text(call)
            hit: tuple[str, BoundRule, re.Match[str] | None] | None = None
            for fqn in self.resolve(callee):
                for bound_rule, m in self.rules.matches(self.lang, fqn):
                    if self._when_holds(bound_rule.rule, call):
                        hit = (fqn, bound_rule, m)
                        break
                if hit is not None:
                    break
            if hit is None:
                yield from self._table_calls(call, rel)
                continue
            fn = call.child_by_field_name("function")
            if fn is not None:  # crypto.SHA256.New(): the inner constant is not a second finding
                self.consumed.append((fn.start_byte, fn.end_byte))
            fqn, bound, m = hit
            if bound.library is not None and not self._has_library(bound.library):
                continue
            yield from self._observe(call, fqn, bound, m, rel)
        for ref in self.refs:
            if any(a <= ref.start_byte and ref.end_byte <= b for a, b in self.consumed):
                continue
            for fqn in self.resolve(re.sub(r"\s+", "", _text(ref))):
                matched = self.rules.match(self.lang, fqn, reference=True)
                if matched is not None:
                    yield from self._observe(ref, fqn, matched[0], matched[1], rel)
                    break

    def _table_calls(self, call: Node, rel: str) -> Iterator[Observation]:
        """``m.Hash.New()``: the callee read through a struct table becomes one candidate
        call per table value (ADR-0022 fix 3)."""
        fn = call.child_by_field_name("function")
        table = self._table_value(fn, 0) if fn is not None else None
        if table is None:
            return
        hits: list[tuple[str, BoundRule, re.Match[str] | None]] = []
        for alt in table.alts:
            for fqn in self.resolve(alt.text):
                matched = self.rules.match(self.lang, fqn)
                if matched is not None:
                    hits.append((fqn, matched[0], matched[1]))
                    break
        if len(hits) != len(table.alts):
            return  # some table values are not crypto: leave the call alone
        names = [m.group("name") if m is not None and m.groupdict().get("name")
                 else (b.rule.algorithm or fqn) for fqn, b, m in hits]  # fmt: skip
        for fqn, bound, m in hits:
            yield from self._observe(call, fqn, bound, m, rel, candidate=("table", names))

    def _when_holds(self, rule: ApiRule, call: Node) -> bool:
        if rule.when is None:
            return True
        pos, _ = self.args(call)
        if not -len(pos) <= rule.when.arg < len(pos):
            return False
        v = self.value(pos[rule.when.arg])
        text = v.text if v.kind in ("str", "symbol", "ident") else ""
        return re.fullmatch(rule.when.regex, text) is not None

    def _has_library(self, library: str) -> bool:
        prefixes = self.rules.c_libraries.get(library, [])
        return any(inc.startswith(p) for inc in self.includes for p in prefixes)

    def _observe(
        self,
        call: Node,
        fqn: str,
        bound: BoundRule,
        m: re.Match[str] | None,
        rel: str,
        candidate: tuple[str, list[str]] | None = None,
    ) -> Iterator[Observation]:
        rule = bound.rule
        pos, kw = self.args(call)
        dynamic = False
        candidate_of: str | None = candidate[0] if candidate else None  # ADR-0022 resolved_by
        names: list[_Name]
        if rule.algorithm is not None:
            names = [_Name(rule.algorithm)]
        elif m is not None and m.groupdict().get("name"):
            names = [_Name(m.group("name"))]
        elif rule.name is not None:
            self._consume(rule.name, pos, kw)
            v = self._spec_value(rule.name, call, fqn, pos, kw)
            alts = (
                [a for a in v.alts if a.kind in _NAMED and not self._local_symbol(a)]
                if v and v.kind == "multi"
                else []
            )
            if alts:
                candidate_of = v.via or "assignments" if v is not None else "assignments"
                names = []
                for a in alts:
                    text = a.text if a.kind != "int" else str(a.num)
                    names += _apply_transforms(text, rule.name.transform, symbol=a.kind == "symbol")
                names = list(dict.fromkeys(names))  # 'RSA-SHA'+bits: RSA once, not per bits
            elif v is None or v.kind not in ("str", "symbol", "int") or self._local_symbol(v):
                yield self._unresolved(call, fqn, rel)
                return
            else:
                text = v.text if v.kind != "int" else str(v.num)
                names = _apply_transforms(text, rule.name.transform, symbol=v.kind == "symbol")
        else:  # pragma: no cover - ApiRule validator guarantees a name source
            return

        ignore = {i.lower() for i in rule.ignore}
        names = [n for n in names if n.name and n.name.lower() not in ignore]
        if not names:
            return

        context = (
            self._usage_context(call)
            if any((n.primitive or rule.primitive) is Primitive.HASH for n in names)
            else None
        )
        key_size = self._key_size(rule, call, fqn, pos, kw)
        param = self._text_spec(rule.parameter_set, call, fqn, pos, kw)
        if param is not None and rule.parameter_set_unit == "bytes" and param.isdigit():
            param = str(int(param) * 8)  # e.g. blake2b(digest_size=32) -> 256-bit output
        mode = self._text_spec(rule.mode, call, fqn, pos, kw)
        row, col = call.start_point
        line = self.lines[row] if row < len(self.lines) else ""
        props = {"api": fqn, "language": self.dialect}
        if candidate_of is not None:
            listed = candidate[1] if candidate else [n.name for n in names]
            props |= {
                "evidence_kind": "candidate",
                "resolved_by": candidate_of,
                "candidates": ",".join(dict.fromkeys(listed)),
            }
        for i, n in enumerate(names):
            yield Observation(
                crypto=CryptoAsset(
                    name=n.name,
                    asset_type=rule.asset_type,
                    primitive=_with_context(n.primitive or rule.primitive, context),
                    key_size=key_size if i == 0 and candidate_of is None else None,
                    parameter_set=param if i == 0 and candidate_of is None else None,
                    mode=(n.mode or mode or None) and (n.mode or mode or "").lower(),
                    library=bound.library,
                    properties=dict(props),
                ),
                location=Location(path=rel, line=row + 1, column=col + 1),
                evidence=evidence(line),
                confidence=0.6 if candidate_of else (0.5 if dynamic else 1.0),
            )

    def _api_call(self, callee: str) -> bool:
        """A call whose result can name an algorithm: an imported library object
        (``ec.SECP256R1()``, ``hashes.SHA256()``) or, in C, a function a source rule
        recognises (``EVP_sha256()``). Project functions are neither."""
        if self.lang == "c":
            return self.rules.match("c", callee) is not None
        return bool(self.resolve(callee))

    def _local_symbol(self, v: Val) -> bool:
        """An attribute of a local object (``self.digest_method``, ``m.Hash.New``) or the
        result of a local function (``pick()``): a run-time value, not a library constant.
        C symbols are macros and Java class constants need not be imported, so both keep
        their previous handling."""
        if v.kind != "symbol" or self.lang not in ("python", "go", "javascript"):
            return False
        head = re.split(r"\.|::", v.text, maxsplit=1)[0]
        return head not in self.imports and not self.resolve(v.text)

    def _unresolved(self, call: Node, fqn: str, rel: str) -> Observation:
        row, col = call.start_point
        line = self.lines[row] if row < len(self.lines) else ""
        return Observation(
            crypto=CryptoAsset(
                name=f"{fqn}(<unresolved>)",
                properties={"api": fqn, "language": self.dialect},
            ),
            location=Location(path=rel, line=row + 1, column=col + 1),
            evidence=evidence(line),
            confidence=0.0,
            unresolved=True,
        )

    def _consume(self, spec: ArgSpec, pos: list[Node], kw: dict[str, Node]) -> None:
        node: Node | None = None
        if spec.kwarg is not None and spec.kwarg in kw:
            node = kw[spec.kwarg]
        elif spec.arg is not None and -len(pos) <= spec.arg < len(pos):
            node = pos[spec.arg]
        if node is not None:
            self.consumed.append((node.start_byte, node.end_byte))

    def _spec_value(
        self, spec: ArgSpec, call: Node, fqn: str, pos: list[Node], kw: dict[str, Node]
    ) -> Val | None:
        if spec.callee:
            return Val("str", fqn)
        node: Node | None = None
        if spec.kwarg is not None and spec.kwarg in kw:
            node = kw[spec.kwarg]
        elif spec.arg is not None and -len(pos) <= spec.arg < len(pos):
            node = pos[spec.arg]
        if node is None:
            return None
        if spec.property is not None:
            return self._property(node, spec.property)
        return self.value(node)

    def _property(self, node: Node, prop: str) -> Val | None:
        if node.type == "identifier" and _text(node) in self.consts:
            node = self.consts[_text(node)]
        if node.type in _STRING:
            return self.value(node)  # WebCrypto allows 'AES-GCM' instead of {name: 'AES-GCM'}
        for pair in _children(node):
            if pair.type != "pair":
                continue
            key = pair.child_by_field_name("key")
            key_text = self._string(key) if key is not None and key.type in _STRING else _text(key)
            val = pair.child_by_field_name("value")
            if key_text == prop and val is not None:
                return self.value(val)
        return None

    def _text_spec(
        self, spec: ArgSpec | None, call: Node, fqn: str, pos: list[Node], kw: dict[str, Node]
    ) -> str | None:
        if spec is None:
            return None
        v = self._spec_value(spec, call, fqn, pos, kw)
        if v is None or v.kind not in ("str", "symbol", "int"):
            return None
        text = v.text if v.kind != "int" else str(v.num)
        out = _apply_transforms(text, spec.transform, symbol=v.kind == "symbol")
        return out[0].name if out and out[0].name else None

    def _key_size(
        self, rule: ApiRule, call: Node, fqn: str, pos: list[Node], kw: dict[str, Node]
    ) -> int | None:
        for spec in rule.key_size:
            v = self._spec_value(spec, call, fqn, pos, kw)
            ks = _to_bits(v, spec.transform, rule.key_size_unit)
            if ks is not None:
                return ks
        if rule.key_size_followup is not None:
            return self._followup(call, rule.key_size_followup.method, rule.key_size_followup.arg)
        return None

    def _usage_context(self, call: Node) -> Primitive | None:
        """mac/kdf when ``call`` sits in the arguments of an HMAC/KDF call in the same scope."""
        child, cur = call, call.parent
        while cur is not None and cur.type not in _SCOPES:
            if cur.type in _ALL_CALLS:
                args = cur.child_by_field_name("arguments")
                inside = args is not None and args.start_byte <= child.start_byte < args.end_byte
                if inside:
                    for fqn in self.resolve(self.callee_text(cur)):
                        usage = self.rules.usage_for(self.lang, fqn)
                        if usage is not None:
                            return usage
            child, cur = cur, cur.parent
        return None

    def _followup(self, call: Node, method: str, arg: int) -> int | None:
        """Read e.g. ``kpg.initialize(2048)`` for ``kpg = KeyPairGenerator.getInstance(...)``.

        Only follow-up calls in the same function scope and after the creating call count, so
        a variable name reused in another method never lends its key size (ADR-0004).
        """
        var = _assigned_name(call)
        if var is None:
            return None
        scope = _scope_id(call)
        follows = [
            f
            for f in self.by_callee.get(f"{var}.{method}", [])
            if f.start_byte > call.end_byte and _scope_id(f) == scope
        ]
        for follow in sorted(follows, key=lambda n: n.start_byte):
            pos, _ = self.args(follow)
            if not -len(pos) <= arg < len(pos):
                continue
            target = pos[arg]
            ks = _to_bits(self.value(target), [], "bits")
            if ks is not None:
                return ks
            if target.type in _ALL_CALLS:  # e.g. new RSAKeyGenParameterSpec(3072, ...)
                inner, _ = self.args(target)
                for a in inner:
                    ks = _to_bits(self.value(a), ["digits"], "bits")
                    if ks is not None:
                        return ks
        return None


def _choices(v: Val) -> list[str]:
    """String forms of a value or of each alternative of a multi value."""
    vals = v.alts if v.kind == "multi" else (v,)
    out = [x.text if x.kind == "str" else str(x.num) if x.kind == "int" else None for x in vals]
    return [o for o in out if o is not None] if all(o is not None for o in out) else []


def _capture_group(pattern: str, n: int) -> list[str]:
    """Literal alternatives of capture group ``n`` (``(256|384|512)``), else []."""
    starts = [i for i, ch in enumerate(pattern) if ch == "(" and (i == 0 or pattern[i - 1] != "\\")
              and not pattern.startswith("(?", i)]  # fmt: skip
    if n < 1 or n > len(starts):
        return []
    i, depth = starts[n - 1] + 1, 1
    j = i
    while j < len(pattern) and depth:
        depth += {"(": 1, ")": -1}.get(pattern[j], 0)
        j += 1
    body = pattern[i : j - 1]
    options = body.split("|")
    return options if all(re.fullmatch(r"[A-Za-z0-9_-]+", o) for o in options) else []


_RESOLVED = ("str", "symbol", "int", "bytes")  # bytes: key material length
_NAMED = ("str", "symbol", "int")


def _merge_values(vals: list[Val]) -> Val:
    """Combine the possible values of one expression (ADR-0022 fix 8)."""
    flat: list[Val] = []
    for v in vals:
        flat.extend(v.alts if v.kind == "multi" else (v,))
    known = list(dict.fromkeys(v for v in flat if v.kind in _RESOLVED))
    if not known:
        return Val("other")
    if len(known) == 1 and len(known) == len(flat):
        return known[0]
    if len(known) == 1 and all(v.kind == known[0].kind and v == known[0] for v in flat):
        return known[0]
    return Val("multi", alts=tuple(known))


def _is_callee(node: Node) -> bool:
    parent = node.parent
    return (
        parent is not None
        and parent.type in _ALL_CALLS
        and (parent.child_by_field_name("function") == node)
    )


def _with_context(primitive: Primitive, context: Primitive | None) -> Primitive:
    return context if context is not None and primitive is Primitive.HASH else primitive


def _scope_id(node: Node) -> int | None:
    """Id of the innermost enclosing function-like node (None = module level)."""
    cur = node.parent
    while cur is not None:
        if cur.type in _SCOPES:
            return cur.id
        cur = cur.parent
    return None


def _assigned_name(call: Node) -> str | None:
    parent = call.parent
    if parent is None:
        return None
    if parent.type == "variable_declarator":
        return _text(parent.child_by_field_name("name"))
    if parent.type in ("assignment", "assignment_expression"):
        return _text(parent.child_by_field_name("left"))
    if parent.type == "expression_list" and parent.parent is not None:
        decl = parent.parent
        if decl.type in ("short_var_declaration", "assignment_statement"):
            rights = _children(decl.child_by_field_name("right"))
            lefts = _children(decl.child_by_field_name("left"))
            for i, r in enumerate(rights):
                if r.id == call.id and i < len(lefts):
                    return _text(lefts[i])
    return None


def _to_bits(v: Val | None, transforms: list[str], unit: str) -> int | None:
    if v is None:
        return None
    bits: int | None = None
    if v.kind == "bytes" and v.num is not None:
        bits = v.num * 8
    elif v.kind == "int" and v.num is not None:
        bits = v.num * (8 if unit == "bytes" else 1)
    elif v.kind in ("str", "symbol") and "digits" in transforms:
        m = re.search(r"\d{3,5}", v.text)
        bits = int(m.group()) if m else None
    if bits is None or not 0 < bits <= _MAX_KEY_BITS:
        return None
    return bits


def _apply_transforms(text: str, transforms: list[str], *, symbol: bool) -> list[_Name]:
    items = [_Name(text)]
    if symbol and not any(t == "last" or t.startswith("segment:") for t in transforms):
        items = [_Name(re.split(r"\.|::", text)[-1])]
    for t in transforms:
        out: list[_Name] = []
        for it in items:
            name = it.name
            if t == "last":
                out.append(_Name(re.split(r"\.|::", name)[-1], it.primitive, it.mode))
            elif t.startswith("segment:"):
                parts = re.split(r"\.|::", name)
                idx = int(t.split(":", 1)[1])
                out.append(_Name(parts[idx] if -len(parts) <= idx < len(parts) else name))
            elif t.startswith("strip:"):
                out.append(
                    _Name(re.sub(t[6:], "", name, flags=re.IGNORECASE), it.primitive, it.mode)
                )
            elif t == "digits":
                dm = re.search(r"\d{2,5}", name)
                out.append(_Name(dm.group() if dm else ""))
            elif t == "java_transformation":
                parts = name.split("/")
                mode = parts[1] if len(parts) > 1 and parts[1].upper() != "NONE" else None
                out.append(_Name(parts[0], it.primitive, mode))
            elif t == "signature":
                sig = split_signature_algorithm(name)
                if sig:
                    out.extend(_Name(p.name, p.primitive) for p in sig)
                else:
                    out.append(it)
            elif t == "cipher_string":
                out.extend(_Name(p.name, p.primitive) for p in parse_cipher_string(name))
            elif t.startswith("split:"):
                sep = t[6:]
                out.extend(_Name(s.strip(), it.primitive) for s in name.split(sep) if s.strip())
        items = out
    return items


class SourceDetector(Detector):
    """Finds crypto API calls in Python, Java, Go, C/C++ and JavaScript/TypeScript."""

    name = "source"
    asset_kind = AssetKind.SOURCE_CODE

    def __init__(self, rules: SourceApiRules | None = None) -> None:
        self.rules = rules if rules is not None else load_source_rules()

    def accepts(self, path: Path) -> bool:
        if path.name.endswith((".min.js", ".d.ts")):
            return False
        return path.suffix.lower() in EXTENSIONS and path.stat().st_size <= MAX_TEXT_BYTES

    def detect(self, path: Path, rel: str) -> Iterator[Observation]:
        dialect = EXTENSIONS[path.suffix.lower()]
        analysis = _FileAnalysis(dialect, path.read_bytes(), self.rules)
        yield from analysis.observations(rel)
