"""Lightweight pure-Python PE parser for MZ/PE files.

Never executes anything: only struct-decodes headers present in the bytes.
Malformed or truncated input yields whatever could be parsed, or None.
"""
from __future__ import annotations

import struct
from datetime import datetime, timezone


class Section:
    def __init__(self, name: str, virtual_size: int, virtual_address: int,
                 raw_size: int, raw_offset: int):
        self.name = name
        self.virtual_size = virtual_size
        self.virtual_address = virtual_address
        self.raw_size = raw_size
        self.raw_offset = raw_offset


class PeInfo:
    def __init__(self):
        self.machine_name = None
        self.subsystem = None
        self.compile_time = None
        self.compile_time_raw = None
        self.sections = []
        self.imported_dlls = []


MACHINE_NAMES = {
    0x14C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
    0x1C0: "arm",
    0x1C4: "armv7",
    0x200: "ia64",
}

# Subsystem IDs from the PE Optional Header (same offset in PE32 and PE32+).
SUBSYSTEMS = {
    0: "Unknown",
    1: "Native",
    2: "Windows GUI",
    3: "Windows Console",
    5: "OS/2 Console",
    7: "POSIX Console",
    8: "Native Windows",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows Boot Application",
}

# Optional header layout: (NumberOfRvaAndSizes offset, DataDirectory offset).
OPTIONAL_LAYOUT = {
    0x10B: (92, 96),    # PE32
    0x20B: (108, 112),  # PE32+
}


def _iso_utc(timestamp: int) -> str | None:
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _rva_to_offset(rva: int, sections) -> int | None:
    """Map an RVA to a file offset using section raw data extents."""
    for s in sections:
        if s.raw_size <= 0:
            continue
        if s.virtual_address <= rva < s.virtual_address + s.raw_size:
            return s.raw_offset + (rva - s.virtual_address)
    return None


def _cstring(data: bytes, offset: int | None) -> str | None:
    if offset is None or offset < 0 or offset >= len(data):
        return None
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("ascii", "replace")


def _parse_imports(data: bytes, info: PeInfo, opt_off: int, opt_size: int) -> None:
    """Read the import directory from DataDirectory[1] and collect DLL names."""
    if opt_off + 2 > len(data) or opt_size < 2:
        return
    magic = struct.unpack_from("<H", data, opt_off)[0]
    layout = OPTIONAL_LAYOUT.get(magic)
    if layout is None:
        return
    num_rva_off, dir_off = layout
    if opt_size < num_rva_off + 4 or opt_off + num_rva_off + 4 > len(data):
        return
    num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + num_rva_off)[0]
    if num_rva_and_sizes <= 1:
        return
    if opt_size < dir_off + 16 or opt_off + dir_off + 16 > len(data):
        return
    # DataDirectory[1] = Import Table; entry 0 is Export Table.
    import_rva, import_size = struct.unpack_from(
        "<II", data, opt_off + dir_off + 8)
    if import_rva == 0:
        return
    max_descriptors = 1024
    if import_size:
        max_descriptors = min(max_descriptors, import_size // 20 + 1)
    for i in range(max_descriptors):
        desc_off = _rva_to_offset(import_rva + i * 20, info.sections)
        if desc_off is None or desc_off + 20 > len(data):
            break
        orig_first_thunk, timestamp, forwarder, name_rva, first_thunk = (
            struct.unpack_from("<IIIII", data, desc_off))
        if (orig_first_thunk == 0 and timestamp == 0 and forwarder == 0
                and name_rva == 0 and first_thunk == 0):
            break
        if name_rva:
            name_off = _rva_to_offset(name_rva, info.sections)
            name = _cstring(data, name_off)
            if name and name not in info.imported_dlls:
                info.imported_dlls.append(name)


def parse_pe(data: bytes) -> PeInfo | None:
    info = PeInfo()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 4 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    coff_off = e_lfanew + 4
    if coff_off + 20 > len(data):
        return None
    machine, nsections, timestamp, _, _, opt_size, _ = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    info.compile_time_raw = timestamp
    info.compile_time = _iso_utc(timestamp)
    info.machine_name = MACHINE_NAMES.get(machine, hex(machine))
    opt_off = coff_off + 20
    sec_table_off = opt_off + opt_size
    for i in range(nsections):
        eo = sec_table_off + 40 * i
        if eo + 40 > len(data):
            break
        try:
            name = data[eo:eo + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, eo + 8)
        except struct.error:
            break
        info.sections.append(Section(name, vsize, vaddr, rsize, roff))
    # Subsystem is a uint16 at optional-header offset 68 for both PE32 and PE32+.
    if opt_off + 2 <= len(data) and opt_size >= 70:
        magic = struct.unpack_from("<H", data, opt_off)[0]
        if magic in (0x10B, 0x20B) and opt_off + 70 <= len(data):
            sub = struct.unpack_from("<H", data, opt_off + 68)[0]
            info.subsystem = SUBSYSTEMS.get(sub, f"Unknown ({sub})")
    _parse_imports(data, info, opt_off, opt_size)
    return info
