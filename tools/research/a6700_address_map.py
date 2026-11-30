"""Canonical address translation for ILCE-6700 (``sony-a6700``) programs.

Three address conventions meet in the a6700 notes: ELF virtual addresses (what
``llvm-objdump``/``llvm-nm`` and the ELF headers use), file offsets (what a hex
view or ``dd`` uses), and Ghidra addresses (what the shared and side servers
return).  Mixing them silently produces plausible-looking but wrong addresses,
so every record must state its convention and use this module to convert.

The table below is *measured*, not copied from prose:

* ``ghidra_image_base`` is the base reported by the live Ghidra server
  (``get_metadata`` / ``list_open_programs``).
* ``elf_va_to_ghidra`` is ``ghidra_image_base - min(p_vaddr)`` for loadable
  ELF images.  For ET_REL kernel modules every ``sh_addr`` is zero, so the
  slide is the Ghidra placement of ``.text`` (base + ``0x28`` because Ghidra
  packs the 0x24-byte build-id note first).
* ``file_offset_to_ghidra`` is the slide of the executable/read-only segment
  (``elf_va_to_ghidra + p_vaddr - p_offset``); for ET_REL modules it is
  ``.text`` placement minus ``.text`` file offset.
* Flat images have no ELF headers; their slide is the loader/Ghidra load base.

``check`` re-derives every slide from the ELF headers and fails on drift:

    python -m tools.research.a6700_address_map list
    python -m tools.research.a6700_address_map convert --program appFw.so \\
        --from elf-va --value 0x176d090
    python -m tools.research.a6700_address_map check

The two ``av-cam`` ELF wrappers (``av-cam-a6700.elf``, ``av-cam-a6700-v2.elf``)
both contain the flat run input ``artifacts/a6700-boot/av-cam.bin`` byte for
byte (``a6700_run`` loads that flat file at PA ``0x401000000``; the ELF base
``0xffffffc001000000`` is a link VA, not that PA). The Ghidra programs are
AArch64 ET_EXEC images:

* ``av-cam-a6700-v2.elf``: the PT_LOAD starts at file ``0x1000`` and maps the
  flat image at Ghidra ``0xffffffc001000000``. Flat offset ``f`` is Ghidra
  ``base + f``. Its ``e_entry`` (``base + 0xa8``) lands on the flat ``0xa8``
  prologue (``f353bfa9``). This is the layout that matches the run input, and
  it maps the whole flat image.
* ``av-cam-a6700.elf``: the PT_LOAD starts at file ``0`` and covers the 0x78-byte
  ELF header, so the flat image sits at Ghidra ``base + 0x78 + f``. Its
  ``e_entry`` lands on flat ``0x30`` (a literal word), and Ghidra maps only the
  first ``0xd2a6f0`` flat bytes. It is an alternate, not the run layout.

Measured on 2026-11-30 with live Ghidra reads: the flat ``ORIL`` magic at flat
``0x8`` is at ``base + 0x8`` (v2) and ``base + 0x80`` (v1); the string
``N3Sdt22SdfDataStructureYcBaseE`` at flat ``0x30c380`` is at ``base + 0x30c380``
(v2) and ``base + 0x30c3f8`` (v1).

Read-only static analysis: this module opens artifacts for reading only.
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from project_paths import PROJECT_ROOT

USR_FULL = "artifacts/a6700-boot/analysis/usr_full"
CP_FW = "artifacts/a6700-boot/cp-fw"
ANALYSIS = "artifacts/a6700-boot/analysis"

# Source labels: [O] measured from ELF headers / loader / live Ghidra,
# [A] assumed from the project import convention.
S_GHIDRA = "[O] Ghidra get_metadata base_address"
S_PT_LOAD = "[O] ELF PT_LOAD min vaddr/offset (pyelftools)"
S_ET_REL = ("[O] ET_REL SHF_ALLOC sections packed from image base; "
            ".text placement verified against Ghidra segments")
S_FLAT = "[O] flat load base equals the Ghidra memory block start"
S_FLAT_A = "[A] flat load base from the loader record"
S_KALLSYMS = ("[O] Ghidra get_metadata base_address ffffff8008080000 (2026-11-30); "
              "ELF PT_LOAD vaddr agrees")
S_EXEC = "[O] ELF linked base (ET_EXEC min p_vaddr)"
S_CONVENTION = "[A] project import convention (session setup section 2.5)"
S_AVCAM = ("[O] Ghidra get_metadata base_address ffffffc001000000 for "
           "av-cam-a6700.elf and -v2.elf (2026-11-30); ELF PT_LOAD vaddr agrees")
S_AVCAM_FLAT = ("[O] flat av-cam.bin bytes equal the ELF file bytes at the flat "
                "start; Ghidra reads at flat 0x0, 0x8, 0xa8, 0x30c380 (2026-11-30)")

# The flat av-cam run input (a6700_run loads it at PA 0x401000000).
AVCAM_FLAT = "artifacts/a6700-boot/av-cam.bin"
AVCAM_FLAT_SIZE = 0xD2A768
AVCAM_BASE = 0xFFFFFFC001000000

PROGRAM_ORDER = (
    "appFw.so",
    "libObj.so",
    "dmm.ko",
    "im.elf",
    "cpapp-b.bin",
    "loader_spi.bin",
    "mini_ldr.bin",
    "DGU.bin_",
    "vmlinux.bin",
    "vmlinux-kallsyms.elf",
    "av-cam-a6700.elf",
    "av-cam-a6700-v2.elf",
)


@dataclass(frozen=True)
class Program:
    """One importable program and its two address slides.

    ``segments`` holds ``(file_offset, vaddr, filesize)`` for each loadable
    ELF segment.  An empty tuple means one constant file-offset slide (ET_REL
    modules and flat images).  The public ``file_offset_to_ghidra`` is the
    primary executable/read-only slide; the conversion functions use
    ``segments`` when non-empty so a second LOAD with a different file/VMA gap
    (``appFw.so`` RW data) stays correct.
    """

    name: str
    kind: str  # "elf32", "elf64", "flat"
    path: str
    ghidra_project: str
    ghidra_port: int
    ghidra_image_base: int
    elf_va_to_ghidra: int
    file_offset_to_ghidra: int
    source_image_base: str
    source_elf_slide: str
    source_file_slide: str
    et_rel: bool = False
    text_elf_va: int | None = None
    text_file_offset: int | None = None
    text_size: int | None = None
    image_size: int | None = None
    segments: tuple[tuple[int, int, int], ...] = ()
    # Ghidra address of flat-image offset 0 when the ELF wraps the flat run
    # input (av-cam ELFs only); None for every other program.
    flat_base_ghidra: int | None = None

    def absolute_path(self) -> Path:
        return PROJECT_ROOT / self.path

    def ghidra_from_flat(self, offset: int) -> int:
        """Flat run-input offset -> Ghidra address (av-cam ELFs only)."""
        if self.flat_base_ghidra is None:
            raise AddressError(f"{self.name}: no flat-image convention")
        if not 0 <= offset < AVCAM_FLAT_SIZE:
            raise AddressError(
                f"{self.name}: flat offset 0x{offset:x} is outside the "
                f"0x{AVCAM_FLAT_SIZE:x}-byte flat image"
            )
        addr = self.flat_base_ghidra + offset
        # Refuse flat bytes that this ELF's PT_LOAD does not map in Ghidra.
        self.file_offset_from_ghidra(addr)
        return addr

    def flat_from_ghidra(self, addr: int) -> int:
        """Ghidra address -> flat run-input offset (av-cam ELFs only)."""
        if self.flat_base_ghidra is None:
            raise AddressError(f"{self.name}: no flat-image convention")
        self.file_offset_from_ghidra(addr)
        offset = addr - self.flat_base_ghidra
        if not 0 <= offset < AVCAM_FLAT_SIZE:
            raise AddressError(
                f"{self.name}: Ghidra address 0x{addr:x} is outside the flat image"
            )
        return offset

    def ghidra_from_elf_va(self, va: int) -> int:
        if self.kind == "flat":
            # Flat images have no ELF VA; the runtime VA is the Ghidra address.
            return va
        if self.et_rel:
            lo = self.text_elf_va if self.text_elf_va is not None else 0
            size = self.text_size if self.text_size is not None else 0
            if not lo <= va < lo + size:
                raise AddressError(
                    f"{self.name}: ET_REL ELF VAs are section-relative; pass a "
                    f".text offset in [0x{lo:x}, 0x{lo + size:x})"
                )
        return va + self.elf_va_to_ghidra

    def elf_va_from_ghidra(self, addr: int) -> int:
        if self.kind == "flat":
            return addr
        if self.et_rel:
            lo = (self.text_elf_va or 0) + self.elf_va_to_ghidra
            size = self.text_size or 0
            if not lo <= addr < lo + size:
                raise AddressError(
                    f"{self.name}: 0x{addr:x} is outside the ET_REL .text range "
                    f"[0x{lo:x}, 0x{lo + size:x})"
                )
        return addr - self.elf_va_to_ghidra

    def ghidra_from_file_offset(self, offset: int) -> int:
        if offset < 0:
            raise AddressError(f"{self.name}: negative file offset")
        if self.kind == "flat" and self.image_size is not None \
                and offset >= self.image_size:
            raise AddressError(
                f"{self.name}: file offset 0x{offset:x} is past the "
                f"0x{self.image_size:x}-byte image"
            )
        for seg_off, vaddr, size in self.segments:
            if seg_off <= offset < seg_off + size:
                return vaddr + self.elf_va_to_ghidra + (offset - seg_off)
        if self.segments:
            raise AddressError(
                f"{self.name}: file offset 0x{offset:x} is not in a loadable segment"
            )
        return offset + self.file_offset_to_ghidra

    def file_offset_from_ghidra(self, addr: int) -> int:
        if self.kind == "flat" and self.image_size is not None:
            base = self.file_offset_to_ghidra
            if not base <= addr < base + self.image_size:
                raise AddressError(
                    f"{self.name}: Ghidra address 0x{addr:x} is outside the flat "
                    f"image [0x{base:x}, 0x{base + self.image_size:x})"
                )
            return addr - base
        for seg_off, vaddr, size in self.segments:
            base = vaddr + self.elf_va_to_ghidra
            if base <= addr < base + size:
                return seg_off + (addr - base)
        if self.segments:
            raise AddressError(
                f"{self.name}: Ghidra address 0x{addr:x} is not in a loadable segment"
            )
        offset = addr - self.file_offset_to_ghidra
        if offset < 0:
            raise AddressError(
                f"{self.name}: Ghidra address 0x{addr:x} is below the load base"
            )
        return offset


class AddressError(ValueError):
    """An address is outside the program or in the wrong convention."""


class UnknownProgram(KeyError):
    """No table entry or importable artifact matches the requested name."""

    def __str__(self) -> str:
        return str(self.args[0]) if self.args else "unknown program"


class MissingArtifact(FileNotFoundError):
    """The program's artifact is not present on this checkout."""


class MissingDependency(RuntimeError):
    """pyelftools is not installed in the running interpreter."""


PROGRAMS: dict[str, Program] = {
    "appFw.so": Program(
        name="appFw.so", kind="elf64", path=f"{USR_FULL}/lib/appFw.so",
        ghidra_project="a6700-appfw-full", ghidra_port=8090,
        ghidra_image_base=0x00100000,
        elf_va_to_ghidra=0x00100000, file_offset_to_ghidra=0x00100000,
        source_image_base=S_GHIDRA, source_elf_slide=S_PT_LOAD,
        source_file_slide=S_PT_LOAD,
        text_elf_va=0x176D090, text_file_offset=0x176D090,
        text_size=0x1EC5C30,
        segments=((0x0, 0x0, 0x4488EED), (0x4489AA0, 0x4499AA0, 0x105D308)),
    ),
    "libObj.so": Program(
        name="libObj.so", kind="elf64", path=f"{USR_FULL}/lib/libObj.so",
        ghidra_project="a6700-headless", ghidra_port=8089,
        ghidra_image_base=0x00100000,
        elf_va_to_ghidra=0x00100000, file_offset_to_ghidra=0x00100000,
        source_image_base=S_GHIDRA, source_elf_slide=S_PT_LOAD,
        source_file_slide=S_PT_LOAD,
        text_elf_va=0x600B0, text_file_offset=0x600B0, text_size=0x18A1C8,
        segments=((0x0, 0x0, 0x29D293), (0x29DE98, 0x2ADE98, 0x81058)),
    ),
    "dmm.ko": Program(
        name="dmm.ko", kind="elf64", path=f"{USR_FULL}/kmod/dmm.ko",
        ghidra_project="a6700-headless", ghidra_port=8089,
        ghidra_image_base=0x00100000,
        elf_va_to_ghidra=0x00100028, file_offset_to_ghidra=0x000FFFC0,
        source_image_base=S_GHIDRA, source_elf_slide=S_ET_REL,
        source_file_slide=S_ET_REL, et_rel=True,
        text_elf_va=0x0, text_file_offset=0x68, text_size=0xC2D8,
    ),
    "im.elf": Program(
        name="im.elf", kind="elf64", path=f"{USR_FULL}/bin/im.elf",
        ghidra_project="a6700-headless", ghidra_port=8089,
        ghidra_image_base=0x00400000,
        elf_va_to_ghidra=0x0, file_offset_to_ghidra=0x00400000,
        source_image_base=S_GHIDRA, source_elf_slide=S_PT_LOAD,
        source_file_slide=S_PT_LOAD,
        text_elf_va=0x402490, text_file_offset=0x2490, text_size=0x4D50,
        segments=((0x0, 0x400000, 0x894B), (0x8C50, 0x418C50, 0xB00)),
    ),
    "cpapp-b.bin": Program(
        name="cpapp-b.bin", kind="flat", path=f"{CP_FW}/cpapp-b.bin",
        ghidra_project="a6700-headless", ghidra_port=8089,
        ghidra_image_base=0x00108000,
        elf_va_to_ghidra=0x0, file_offset_to_ghidra=0x00108000,
        source_image_base=S_FLAT, source_elf_slide=S_FLAT,
        source_file_slide=S_FLAT, image_size=17_892_024,
    ),
    "loader_spi.bin": Program(
        name="loader_spi.bin", kind="flat", path=f"{CP_FW}/loader_spi.bin",
        ghidra_project="a6700-cp-loader", ghidra_port=8092,
        ghidra_image_base=0x0, elf_va_to_ghidra=0x0, file_offset_to_ghidra=0x0,
        source_image_base=S_FLAT, source_elf_slide=S_FLAT,
        source_file_slide=S_FLAT, image_size=39_184,
    ),
    "mini_ldr.bin": Program(
        name="mini_ldr.bin", kind="flat", path=f"{CP_FW}/mini_ldr.bin",
        ghidra_project="a6700-cp-loader", ghidra_port=8092,
        ghidra_image_base=0x0, elf_va_to_ghidra=0x0, file_offset_to_ghidra=0x0,
        source_image_base=S_FLAT, source_elf_slide=S_FLAT,
        source_file_slide=S_FLAT, image_size=40_752,
    ),
    "DGU.bin_": Program(
        name="DGU.bin_", kind="flat", path=f"{CP_FW}/DGU.bin_",
        ghidra_project="a6700-cp-loader", ghidra_port=8092,
        ghidra_image_base=0x0, elf_va_to_ghidra=0x0, file_offset_to_ghidra=0x0,
        source_image_base=S_FLAT, source_elf_slide=S_FLAT,
        source_file_slide=S_FLAT, image_size=24_336,
    ),
    "vmlinux.bin": Program(
        name="vmlinux.bin", kind="flat", path="artifacts/a6700-boot/vmlinux.bin",
        ghidra_project="a6700-headless", ghidra_port=8089,
        ghidra_image_base=0x0, elf_va_to_ghidra=0x0, file_offset_to_ghidra=0x0,
        source_image_base=S_FLAT_A, source_elf_slide=S_FLAT_A,
        source_file_slide=S_FLAT_A, image_size=6_610_952,
    ),
    "vmlinux-kallsyms.elf": Program(
        name="vmlinux-kallsyms.elf", kind="elf64",
        path=f"{ANALYSIS}/vmlinux-kallsyms.elf",
        ghidra_project="a6700-headless", ghidra_port=8089,
        ghidra_image_base=0xFFFFFF8008080000,
        elf_va_to_ghidra=0x0, file_offset_to_ghidra=0xFFFFFF800807FE40,
        source_image_base=S_KALLSYMS, source_elf_slide=S_PT_LOAD,
        source_file_slide=S_PT_LOAD,
        text_elf_va=0xFFFFFF8008080000, text_file_offset=0x1C0,
        text_size=0x64E008,
        segments=((0x1C0, 0xFFFFFF8008080000, 0x64E008),),
    ),
    # Both av-cam ELFs are ET_EXEC at the same base; they differ only in where
    # the PT_LOAD starts in the file (see the module docstring).
    "av-cam-a6700.elf": Program(
        name="av-cam-a6700.elf", kind="elf64",
        path="artifacts/tools/ghidra-mcp/av-cam-a6700.elf",
        ghidra_project="a6700-headless", ghidra_port=8089,
        ghidra_image_base=AVCAM_BASE,
        elf_va_to_ghidra=0x0, file_offset_to_ghidra=0xFFFFFFC001000000,
        source_image_base=S_AVCAM, source_elf_slide=S_EXEC,
        source_file_slide=S_EXEC,
        segments=((0x0, 0xFFFFFFC001000000, 0xD2A768),),
        flat_base_ghidra=0xFFFFFFC001000078,
    ),
    "av-cam-a6700-v2.elf": Program(
        name="av-cam-a6700-v2.elf", kind="elf64",
        path="artifacts/tools/ghidra-mcp/av-cam-a6700-v2.elf",
        ghidra_project="a6700-headless", ghidra_port=8089,
        ghidra_image_base=AVCAM_BASE,
        elf_va_to_ghidra=0x0, file_offset_to_ghidra=0xFFFFFFC000FFF000,
        source_image_base=S_AVCAM, source_elf_slide=S_EXEC,
        source_file_slide=S_EXEC,
        segments=((0x1000, 0xFFFFFFC001000000, 0xD2A768),),
        flat_base_ghidra=0xFFFFFFC001000000,
    ),
}


# ---- conversion ------------------------------------------------------------

def ghidra_from_elf_va(program: Program | str, va: int) -> int:
    return _as_program(program).ghidra_from_elf_va(va)


def elf_va_from_ghidra(program: Program | str, addr: int) -> int:
    return _as_program(program).elf_va_from_ghidra(addr)


def ghidra_from_file_offset(program: Program | str, offset: int) -> int:
    return _as_program(program).ghidra_from_file_offset(offset)


def file_offset_from_ghidra(program: Program | str, addr: int) -> int:
    return _as_program(program).file_offset_from_ghidra(addr)


def ghidra_from_flat_offset(program: Program | str, offset: int) -> int:
    """Flat ``av-cam.bin`` run-input offset -> Ghidra address (av-cam ELFs)."""
    return _as_program(program).ghidra_from_flat(offset)


def flat_offset_from_ghidra(program: Program | str, addr: int) -> int:
    """Ghidra address -> flat ``av-cam.bin`` run-input offset (av-cam ELFs)."""
    return _as_program(program).flat_from_ghidra(addr)


def _as_program(program: Program | str) -> Program:
    return resolve(program) if isinstance(program, str) else program


# ---- lookup ----------------------------------------------------------------

def resolve(name: str) -> Program:
    """Return the table entry for ``name`` or derive one from usr_full.

    ``.so``/``.ko`` names are looked up in ``usr_full/lib`` and
    ``usr_full/kmod`` and imported at the project's ``0x100000`` base.
    Separators are refused so a caller cannot turn this into an arbitrary
    host-path reader.
    """
    key = name.strip()
    if not key or "/" in key or "\\" in key or key in (".", ".."):
        raise UnknownProgram(
            f"{name!r} is not a program name (use a basename such as dmm.ko)"
        )
    if key in PROGRAMS:
        return PROGRAMS[key]

    candidates = (
        PROJECT_ROOT / USR_FULL / "lib" / key,
        PROJECT_ROOT / USR_FULL / "kmod" / key,
        PROJECT_ROOT / USR_FULL / "bin" / key,
    )
    for candidate in candidates:
        if candidate.is_file():
            return _program_from_artifact(candidate)
    raise UnknownProgram(
        f"unknown program {key!r}; known: {', '.join(PROGRAM_ORDER)}"
    )


def _program_from_artifact(path: Path) -> Program:
    facts = _elf_facts(path)
    kind = "elf32" if facts.elf_class == 32 else "elf64"
    rel = facts.elf_type == "ET_REL"
    if facts.elf_type == "ET_EXEC":
        base = facts.min_vaddr
        s_base = S_EXEC
    else:
        base = 0x00100000
        s_base = S_CONVENTION
    elf_slide, file_slide, segments = _slides(facts, base, rel)
    return Program(
        name=path.name, kind=kind,
        path=str(path.relative_to(PROJECT_ROOT)),
        ghidra_project="a6700-headless", ghidra_port=8089,
        ghidra_image_base=base,
        elf_va_to_ghidra=elf_slide,
        file_offset_to_ghidra=file_slide,
        source_image_base=s_base,
        source_elf_slide=S_ET_REL if rel else S_PT_LOAD,
        source_file_slide=S_ET_REL if rel else S_PT_LOAD,
        et_rel=rel,
        text_elf_va=facts.text_addr, text_file_offset=facts.text_offset,
        text_size=facts.text_size,
        segments=segments,
    )


# ---- ELF derivation (pyelftools) ------------------------------------------

@dataclass(frozen=True)
class ElfFacts:
    elf_class: int
    elf_type: str
    segments: tuple[tuple[int, int, int], ...]  # (file offset, vaddr, filesize)
    sections: tuple[tuple[str, int, int, int, int, int], ...]
    # None for ELF images without section headers (the av-cam wrappers).
    text_addr: int | None
    text_offset: int | None
    text_size: int | None

    @property
    def min_vaddr(self) -> int:
        loaded = [vaddr for _off, vaddr, size in self.segments if size]
        if not loaded:
            return 0
        return min(loaded)


def _elf_facts(path: Path) -> ElfFacts:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as exc:  # pragma: no cover - depends on interpreter
        raise MissingDependency(
            "pyelftools is required to derive slides; run with "
            "$HOME/qemu-a6700-build/venv/bin/python"
        ) from exc
    if not path.is_file():
        raise MissingArtifact(f"missing artifact: {path}")
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        segments = tuple(
            (seg["p_offset"], seg["p_vaddr"], seg["p_filesz"])
            for seg in elf.iter_segments()
            if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]
        )
        sections = tuple(
            (sec.name, sec["sh_addr"], sec["sh_offset"], sec["sh_size"],
             sec["sh_addralign"], sec["sh_flags"])
            for sec in elf.iter_sections()
        )
        text = elf.get_section_by_name(".text") or elf.get_section_by_name(".kernel")
        if text is None and elf.num_sections() > 0:
            raise MissingArtifact(f"{path.name}: no .text/.kernel section")
        return ElfFacts(
            elf_class=elf.elfclass,
            elf_type=elf["e_type"],
            segments=segments,
            sections=sections,
            text_addr=text["sh_addr"] if text is not None else None,
            text_offset=text["sh_offset"] if text is not None else None,
            text_size=text["sh_size"] if text is not None else None,
        )


def _pack_alloc_sections(facts: ElfFacts, base: int) -> list[int]:
    """Replicate the Ghidra loader's placement of SHF_ALLOC sections."""
    placed: list[int] = []
    cursor = base
    for _name, _addr, _off, size, align, flags in facts.sections:
        if not flags & 0x2:  # SHF_ALLOC
            continue
        step = align or 1
        cursor = (cursor + step - 1) & ~(step - 1)
        placed.append(cursor)
        cursor += size
    return placed


def _text_index(facts: ElfFacts) -> int:
    index = 0
    for name, _addr, _off, _size, _align, flags in facts.sections:
        if not flags & 0x2:
            continue
        if name in (".text", ".kernel"):
            return index
        index += 1
    raise MissingArtifact("no allocated .text/.kernel section")


def _slides(facts: ElfFacts, base: int, rel: bool) -> tuple[int, int,
                                                         tuple[tuple[int, int, int], ...]]:
    if rel:
        placed = _pack_alloc_sections(facts, base)
        text_place = placed[_text_index(facts)]
        return text_place - facts.text_addr, text_place - facts.text_offset, ()
    if not facts.segments:
        raise MissingArtifact("no loadable ELF segment")
    elf_slide = base - facts.min_vaddr
    off, vaddr, _size = min(facts.segments, key=lambda seg: seg[0])
    return elf_slide, elf_slide + vaddr - off, facts.segments


@dataclass(frozen=True)
class Derived:
    elf_va_to_ghidra: int
    file_offset_to_ghidra: int
    segments: tuple[tuple[int, int, int], ...]


def derive_slides(program: Program | str) -> Derived:
    """Re-derive both slides from the artifact's ELF headers."""
    prog = _as_program(program)
    if prog.kind == "flat":
        raise AddressError(f"{prog.name}: flat image has no ELF headers")
    facts = _elf_facts(prog.absolute_path())
    kind = "elf32" if facts.elf_class == 32 else "elf64"
    if kind != prog.kind:
        raise AddressError(f"{prog.name}: table kind {prog.kind} but ELF is {kind}")
    rel = facts.elf_type == "ET_REL"
    if rel != prog.et_rel:
        raise AddressError(
            f"{prog.name}: table et_rel={prog.et_rel} but ELF is {facts.elf_type}"
        )
    elf_slide, file_slide, segments = _slides(facts, prog.ghidra_image_base, rel)
    return Derived(elf_slide, file_slide, segments)


# ---- drift check -----------------------------------------------------------

@dataclass(frozen=True)
class Check:
    name: str
    status: str  # PASS / FAIL / SKIP
    detail: str


def flat_status(prog: Program, flat_path: Path | None = None) -> tuple[str, str]:
    """Compare the flat ``av-cam.bin`` with the bytes an av-cam ELF holds.

    Returns ``(status, detail)``. The ELF bytes at the flat start (the file
    offset Ghidra maps to ``flat_base_ghidra``) must equal the whole flat image.
    A tail that the PT_LOAD does not map is reported in the detail, not as a
    pass for the Ghidra block.
    """
    if prog.flat_base_ghidra is None:
        return "SKIP", f"{prog.name}: no flat-image convention"
    flat = flat_path if flat_path is not None else PROJECT_ROOT / AVCAM_FLAT
    if not flat.is_file():
        return "SKIP", f"missing {AVCAM_FLAT}"
    if not prog.absolute_path().is_file():
        return "SKIP", f"missing {prog.path}"
    flat_bytes = flat.read_bytes()
    if len(flat_bytes) != AVCAM_FLAT_SIZE:
        return "FAIL", (f"flat size 0x{len(flat_bytes):x} != "
                        f"0x{AVCAM_FLAT_SIZE:x}")
    start = prog.file_offset_from_ghidra(prog.flat_base_ghidra)
    with prog.absolute_path().open("rb") as stream:
        stream.seek(start)
        elf_bytes = stream.read(len(flat_bytes))
    if elf_bytes != flat_bytes:
        first = next((i for i, (a, b) in enumerate(zip(elf_bytes, flat_bytes))
                      if a != b), min(len(elf_bytes), len(flat_bytes)))
        return "FAIL", (f"{prog.name}: flat byte 0x{first:x} differs from the "
                        f"ELF at file 0x{start + first:x}")
    mapped = next((seg_off + size - start
                   for seg_off, _vaddr, size in prog.segments
                   if seg_off <= start < seg_off + size), 0)
    detail = (f"flat matches file 0x{start:x}..0x{start + len(flat_bytes):x}; "
              f"PT_LOAD maps 0x{min(mapped, len(flat_bytes)):x} flat bytes")
    return "PASS", detail


def check_programs(programs: Iterable[Program] | None = None) -> list[Check]:
    checks: list[Check] = []
    for prog in (programs if programs is not None else PROGRAMS.values()):
        path = prog.absolute_path()
        if not path.is_file():
            checks.append(Check(prog.name, "SKIP", f"missing {prog.path}"))
            continue
        if prog.kind == "flat":
            size = path.stat().st_size
            if prog.image_size is not None and size != prog.image_size:
                checks.append(Check(
                    prog.name, "FAIL",
                    f"file size 0x{size:x} != table 0x{prog.image_size:x}",
                ))
            else:
                checks.append(Check(
                    prog.name, "PASS",
                    f"flat base 0x{prog.file_offset_to_ghidra:x} "
                    f"(from Ghidra/loader); {size} bytes",
                ))
            continue
        try:
            derived = derive_slides(prog)
        except (MissingArtifact, MissingDependency, AddressError) as exc:
            checks.append(Check(prog.name, "FAIL", str(exc)))
            continue
        problems: list[str] = []
        if derived.elf_va_to_ghidra != prog.elf_va_to_ghidra:
            problems.append(
                f"elf slide table 0x{prog.elf_va_to_ghidra:x} "
                f"derived 0x{derived.elf_va_to_ghidra:x}"
            )
        if derived.file_offset_to_ghidra != prog.file_offset_to_ghidra:
            problems.append(
                f"file slide table 0x{prog.file_offset_to_ghidra:x} "
                f"derived 0x{derived.file_offset_to_ghidra:x}"
            )
        if derived.segments != prog.segments:
            problems.append("PT_LOAD segments differ")
        flat_detail = ""
        if prog.flat_base_ghidra is not None:
            flat_state, flat_text = flat_status(prog)
            if flat_state == "FAIL":
                problems.append(flat_text)
            else:
                flat_detail = f"; {flat_text}"
        if problems:
            checks.append(Check(prog.name, "FAIL", "; ".join(problems)))
        else:
            checks.append(Check(
                prog.name, "PASS",
                f"elf 0x{derived.elf_va_to_ghidra:x} "
                f"file 0x{derived.file_offset_to_ghidra:x} "
                f"segments {len(derived.segments)}" + flat_detail,
            ))
    return checks


# ---- CLI -------------------------------------------------------------------

FROM_CHOICES = ("elf-va", "file-offset", "ghidra")


def _parse_int(text: str) -> int:
    try:
        return int(text, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from exc


def _fmt_table() -> str:
    header = (f"{'program':<22} {'kind':<6} {'ghidra base':<20} "
              f"{'text (va/off)':<29} {'elf slide':<12} {'file slide':<12} "
              f"project:port")
    lines = [header, "-" * len(header)]
    for name in PROGRAM_ORDER:
        prog = PROGRAMS[name]
        text = "-"
        if prog.text_elf_va is not None and prog.text_file_offset is not None:
            text = f"0x{prog.text_elf_va:x}/0x{prog.text_file_offset:x}"
        lines.append(
            f"{prog.name:<22} {prog.kind:<6} 0x{prog.ghidra_image_base:<18x} "
            f"{text:<29} 0x{prog.elf_va_to_ghidra:<10x} "
            f"0x{prog.file_offset_to_ghidra:<10x} "
            f"{prog.ghidra_project}:{prog.ghidra_port}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tools.research.a6700_address_map",
        description="Canonical a6700 ELF-VA / file-offset / Ghidra translation.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="print the canonical program table")

    convert = sub.add_parser("convert", help="convert one address")
    convert.add_argument("--program", required=True)
    convert.add_argument("--from", dest="source", required=True,
                         choices=FROM_CHOICES)
    convert.add_argument("--value", required=True, type=_parse_int)

    sub.add_parser("check", help="re-derive every slide from the artifacts")

    args = parser.parse_args(argv)

    if args.command == "list":
        print(_fmt_table())
        return 0

    if args.command == "convert":
        try:
            prog = resolve(args.program)
        except UnknownProgram as exc:
            parser.error(str(exc))
        value = args.value
        try:
            if args.source == "elf-va":
                result = prog.ghidra_from_elf_va(value)
            elif args.source == "file-offset":
                result = prog.ghidra_from_file_offset(value)
            else:
                result = prog.file_offset_from_ghidra(value)
        except AddressError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"{prog.name}: {args.source} 0x{value:x} -> "
              f"{'file-offset' if args.source == 'ghidra' else 'ghidra'} "
              f"0x{result:x}")
        return 0

    checks = check_programs()
    for check in checks:
        print(f"{check.status} {check.name}: {check.detail}")
    return 1 if any(check.status == "FAIL" for check in checks) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
