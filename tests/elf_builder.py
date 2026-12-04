"""Tiny synthetic ELF64 writer for tests: no compiler, no committed binaries.

Produces a little-endian x86-64 ELF with optional .dynstr/.dynsym/.dynamic (DT_NEEDED,
imported symbols), .rodata (arbitrary bytes, e.g. constant tables) and .symtab/.strtab
(defined symbols). Only what pyelftools needs to read; nothing here is runnable.
"""

import struct

SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_DYNAMIC, SHT_DYNSYM = 1, 2, 3, 6, 11
STB_GLOBAL, STT_OBJECT, STT_FUNC = 1, 1, 2
DT_NULL, DT_NEEDED = 0, 1


class _Strtab:
    def __init__(self) -> None:
        self.data = bytearray(b"\x00")

    def add(self, s: str) -> int:
        off = len(self.data)
        self.data += s.encode() + b"\x00"
        return off


def _sym(name_off: int, shndx: int, stype: int = STT_FUNC) -> bytes:
    return struct.pack("<IBBHQQ", name_off, (STB_GLOBAL << 4) | stype, 0, shndx, 0, 0)


def make_elf(
    *,
    needed: tuple[str, ...] = (),
    imported: tuple[str, ...] = (),
    defined: tuple[str, ...] = (),
    rodata: bytes = b"",
    machine: int = 62,  # EM_X86_64
) -> bytes:
    shstr = _Strtab()
    sections: list[tuple[str, int, bytes, int, int, int]] = []  # name,type,data,link,info,ent
    # index 0 is the null section; indices below are assigned in order.
    dynamic = bool(needed or imported)
    idx = 1
    if dynamic:
        dynstr = _Strtab()
        dynstr_i, idx = idx, idx + 3
        dynsym = bytearray(b"\x00" * 24)  # symbol 0 is always the null symbol
        for name in imported:
            dynsym += _sym(dynstr.add(name), 0)  # SHN_UNDEF
        dyn = b"".join(struct.pack("<qQ", DT_NEEDED, dynstr.add(n)) for n in needed)
        dyn += struct.pack("<qQ", DT_NULL, 0)
        sections += [
            (".dynstr", SHT_STRTAB, bytes(dynstr.data), 0, 0, 0),
            (".dynsym", SHT_DYNSYM, bytes(dynsym), dynstr_i, 1, 24),
            (".dynamic", SHT_DYNAMIC, dyn, dynstr_i, 0, 16),
        ]
    rodata_i = idx
    sections.append((".rodata", SHT_PROGBITS, rodata or b"\x00", 0, 0, 0))
    idx += 1
    if defined:
        strtab = _Strtab()
        symtab = bytearray(b"\x00" * 24)
        for name in defined:
            symtab += _sym(strtab.add(name), rodata_i, STT_FUNC)
        strtab_i = idx + 1
        sections += [
            (".symtab", SHT_SYMTAB, bytes(symtab), strtab_i, 1, 24),
            (".strtab", SHT_STRTAB, bytes(strtab.data), 0, 0, 0),
        ]
        idx += 2
    shstrtab_i = idx
    names = [shstr.add(s[0]) for s in sections]
    shstrtab_name = shstr.add(".shstrtab")
    sections.append((".shstrtab", SHT_STRTAB, bytes(shstr.data), 0, 0, 0))
    names.append(shstrtab_name)

    body = bytearray()
    offsets = []
    for _, _, data, *_ in sections:
        while (64 + len(body)) % 8:
            body += b"\x00"
        offsets.append(64 + len(body))
        body += data
    while (64 + len(body)) % 8:
        body += b"\x00"
    shoff = 64 + len(body)
    shdrs = bytearray(b"\x00" * 64)  # null section header
    for (_, stype, data, link, info, ent), name, off in zip(sections, names, offsets, strict=True):
        shdrs += struct.pack("<IIQQQQIIQQ", name, stype, 0, 0, off, len(data), link, info, 8, ent)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack(
        "<HHIQQQIHHHHHH", 3, machine, 1, 0, 0, shoff, 0, 64, 56, 0, 64, len(sections) + 1,
        shstrtab_i,
    )  # fmt: skip
    return bytes(ehdr + body + shdrs)
