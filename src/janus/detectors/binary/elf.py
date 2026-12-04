"""Minimal, bounded, read-only ELF reading on top of pyelftools (ADR-0008).

Nothing is executed or loaded. Malformed input raises ``ElfParseError``; callers still scan
the raw bytes for constants and banners.
"""

from dataclasses import dataclass, field
from io import BytesIO

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

ELF_MAGIC = b"\x7fELF"
MAX_SYMBOLS_PER_TABLE = 1_000_000
_SYMBOL_TYPES = frozenset({"STT_FUNC", "STT_OBJECT", "STT_NOTYPE", "STT_GNU_IFUNC"})


class ElfParseError(ValueError):
    """The file has the ELF magic but its structures could not be read."""


@dataclass
class ElfInfo:
    machine: str
    elf_class: int
    needed: list[str] = field(default_factory=list)
    imported: list[str] = field(default_factory=list)  # undefined dynamic symbols
    defined: list[str] = field(default_factory=list)  # defined symbols (.symtab / .dynsym)
    has_symtab: bool = False
    has_interp: bool = False


def is_elf(head: bytes) -> bool:
    return head[:4] == ELF_MAGIC


def parse_elf(data: bytes) -> ElfInfo:
    """Read linkage and symbol metadata. Raises ElfParseError on any malformed structure."""
    if not is_elf(data):
        raise ElfParseError("not an ELF file")
    try:
        elf = ELFFile(BytesIO(data))
        info = ElfInfo(machine=str(elf["e_machine"]), elf_class=int(elf.elfclass))
        seen_imported: set[str] = set()
        seen_defined: set[str] = set()
        for segment in elf.iter_segments():
            if segment["p_type"] == "PT_INTERP":
                info.has_interp = True
        for section in elf.iter_sections():
            if isinstance(section, DynamicSection):
                for tag in section.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        info.needed.append(str(getattr(tag, "needed", "")))
            if not isinstance(section, SymbolTableSection):
                continue
            if section.name == ".symtab":
                info.has_symtab = True
            count = section.num_symbols()
            if count > MAX_SYMBOLS_PER_TABLE:
                raise ElfParseError(f"{section.name}: {count} symbols exceeds the limit")
            for sym in section.iter_symbols():
                name = str(sym.name)
                if not name or sym["st_info"]["type"] not in _SYMBOL_TYPES:
                    continue
                if sym["st_shndx"] == "SHN_UNDEF":
                    if section.name == ".dynsym" and name not in seen_imported:
                        seen_imported.add(name)
                        info.imported.append(name)
                elif name not in seen_defined:
                    seen_defined.add(name)
                    info.defined.append(name)
    except ElfParseError:
        raise
    except Exception as exc:  # pyelftools raises many exception types on hostile input
        raise ElfParseError(f"{type(exc).__name__}: {exc}") from exc
    return info
