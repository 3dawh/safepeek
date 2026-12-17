import json
import math
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from safepeek import analyzer
from safepeek.rules import load_rules


def make_pe(nsections=1, machine=0x14C, subsystem=3, timestamp=0x5F000000):
    data = bytearray()
    data += b"MZ" + b"\x00" * 0x3A
    e_lfanew = len(data) + 4
    data += struct.pack("<I", e_lfanew) + b"PE\x00\x00"
    opt_size = 0xE0
    coff = struct.pack("<HHIIIHH", machine, nsections, timestamp, 0, 0, opt_size, 0x0102)
    data += coff
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x10B)  # PE32 magic
    # Subsystem sits at optional-header offset 68 (0x44) for PE32 and PE32+.
    struct.pack_into("<H", opt, 68, subsystem)
    data += opt
    # section table
    for i in range(nsections):
        name = f".text{i}".encode()[:8]
        name = name + b"\x00" * (8 - len(name))
        vsize, vaddr, rsize, roff = 0x1000, 0x1000, 0x200, 0x200
        sec = struct.pack("<8sIIII", name, vsize, vaddr, rsize, roff)
        sec += struct.pack("<II", 0x60000020, 0x200)
        data += sec
    # pad so the section table (40*nsections bytes at offset 312) is present
    need = 312 + 40 * nsections
    if len(data) < need:
        data += b"\x00" * (need - len(data))
    return bytes(data)


def test_detect_file_type():
    assert analyzer.detect_file_type(b"MZ....") == "pe"
    assert analyzer.detect_file_type(b"\x7fELF...") == "elf"
    assert analyzer.detect_file_type(b"%PDF-1.4...") == "pdf"
    assert analyzer.detect_file_type(b"PK\x03\x04...") == "zip"
    assert analyzer.detect_file_type(b"\x89PNG\r\n\x1a\n....") == "png"
    assert analyzer.detect_file_type(b"\xff\xd8\xff....") == "jpeg"
    assert analyzer.detect_file_type(b"GIF89a....") == "gif"
    assert analyzer.detect_file_type(b"\x1f\x8b....") == "gzip"
    assert analyzer.detect_file_type(b"#! /bin/bash") == "script"
    assert analyzer.detect_file_type(b"just text") is None


def test_extension_mismatch(tmp_path):
    p = tmp_path / "fake.jpg"
    p.write_bytes(b"MZ" + b"\x00" * 20)
    r = analyzer.analyze_file(str(p))
    assert r["file_type"] == "pe"
    assert any("fake.jpg" in m for m in r["extension_mismatch"])

    p2 = tmp_path / "double.pdf.exe"
    p2.write_bytes(b"MZ" + b"\x00" * 20)
    r2 = analyzer.analyze_file(str(p2))
    assert any("double.pdf" in m for m in r2["extension_mismatch"])

    p3 = tmp_path / "real.pdf"
    p3.write_bytes(b"%PDF-1.4 fake")
    r3 = analyzer.analyze_file(str(p3))
    assert not r3["extension_mismatch"]


def test_hashing(tmp_path):
    p = tmp_path / "h.bin"
    p.write_bytes(b"hello world")
    r = analyzer.analyze_file(str(p))
    import hashlib
    assert r["md5"] == hashlib.md5(b"hello world").hexdigest()
    assert r["sha1"] == hashlib.sha1(b"hello world").hexdigest()
    assert r["sha256"] == hashlib.sha256(b"hello world").hexdigest()


def test_entropy_high(tmp_path):
    p = tmp_path / "ent.bin"
    import random
    rnd = random.Random(0)
    p.write_bytes(rnd.randbytes(4096))
    r = analyzer.analyze_file(str(p))
    assert r["entropy"] > 7.0
    assert r["high_entropy"] is True
    # risk should flag via entropy rule
    ids = [i["id"] for i in r["indicators"]]
    assert "entropy-high" in ids


def test_entropy_low(tmp_path):
    p = tmp_path / "flat.bin"
    p.write_bytes(b"a" * 1000)
    r = analyzer.analyze_file(str(p))
    assert r["entropy"] < 1.0
    assert r["high_entropy"] is False


def test_strings_and_urls(tmp_path):
    p = tmp_path / "text.txt"
    content = "call http://evil.example.com/x now ip 1.2.3.4 end\npowershell -enc AAAA"
    p.write_text(content, encoding="ascii")
    r = analyzer.analyze_file(str(p))
    assert any("http://evil.example.com/x" in u for u in r["urls"])
    assert "1.2.3.4" in r["ipv4s"]
    assert any("powershell" in s for s in r["strings_ascii"])
    ids = [i["id"] for i in r["indicators"]]
    assert "ps-encoded" in ids or "ps-bypass" in ids


def test_ipv4_version_attributes_filtered(tmp_path):
    p = tmp_path / "manifest.txt"
    p.write_text(
        '<assembly version="5.1.0.0"><FileVersion>6.0.0.0</FileVersion>'
        ' ProductVersion="10.0.19041.1" host 203.0.113.9</assembly>',
        encoding="ascii",
    )
    r = analyzer.analyze_file(str(p))
    assert r["ipv4s"] == ["203.0.113.9"]


def test_double_extension_alert(tmp_path):
    p = tmp_path / "invoice.pdf.exe"
    p.write_bytes(b"MZ" + b"\x00" * 20)
    r = analyzer.analyze_file(str(p))
    assert any("double extension" in m for m in r["extension_mismatch"])
    assert r["risk_level"] in ("Medium", "High")
    assert any("ext-mismatch" in reason for reason in r["risk_reasons"])


def test_utf16_strings(tmp_path):
    p = tmp_path / "u.txt"
    txt = "hello powershell world".encode("utf-16-le")
    p.write_bytes(txt)
    r = analyzer.analyze_file(str(p))
    assert any("hello powershell world" in s for s in r["strings_utf16"])


def test_pe_parse(tmp_path):
    p = tmp_path / "tool.exe"
    p.write_bytes(make_pe(nsections=1))
    r = analyzer.analyze_file(str(p))
    assert r["file_type"] == "pe"
    assert r["pe"] is not None
    assert r["pe"]["machine"] == "x86"
    assert r["pe"]["subsystem"] == "Windows Console"
    assert r["pe"]["compile_time"] == "2020-07-04T04:05:20Z"
    assert r["pe"]["compile_time_raw"] == 0x5F000000
    assert r["pe"]["sections"][0]["name"] == ".text0"
    assert r["pe"]["sections"][0]["raw_size"] == 0x200
    assert r["pe"]["imported_dlls"] == []


def make_pe_with_import(dll_name="KERNEL32.dll", magic=0x10B, subsystem=2):
    """Synthetic PE whose section '.rdata' holds an import descriptor."""
    data = bytearray()
    data += b"MZ" + b"\x00" * 0x3A
    e_lfanew = len(data) + 4
    data += struct.pack("<I", e_lfanew) + b"PE\x00\x00"
    opt_size = 0xE0
    data += struct.pack("<HHIIIHH", 0x8664, 1, 0x5F000000, 0, 0, opt_size, 0x0102)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, magic)
    struct.pack_into("<H", opt, 68, subsystem)
    num_rva_off, dir_off = (92, 96) if magic == 0x10B else (108, 112)
    struct.pack_into("<I", opt, num_rva_off, 16)
    # DataDirectory[1] (imports): RVA 0x1000, size 40.
    struct.pack_into("<II", opt, dir_off + 8, 0x1000, 40)
    data += opt
    raw_off = 0x400
    sec = struct.pack("<8sIIII", b".rdata\x00\x00", 0x200, 0x1000, 0x200, raw_off)
    sec += struct.pack("<II", 0x40000040, 0)
    data += sec
    data += b"\x00" * (raw_off - len(data))
    raw = bytearray(0x200)
    # Import descriptor: Name RVA 0x1040, other fields zero.
    struct.pack_into("<IIIII", raw, 0, 0, 0, 0, 0x1040, 0)
    raw[0x40:0x40 + len(dll_name) + 1] = dll_name.encode() + b"\x00"
    data += raw
    return bytes(data)


def test_pe_imports_and_subsystem(tmp_path):
    p = tmp_path / "gui.exe"
    p.write_bytes(make_pe_with_import("KERNEL32.dll", subsystem=2))
    r = analyzer.analyze_file(str(p))
    assert r["pe"]["subsystem"] == "Windows GUI"
    assert r["pe"]["imported_dlls"] == ["KERNEL32.dll"]


def test_pe_imports_not_hardcoded_to_idata(tmp_path):
    # No section is named '.idata'; imports still resolve via DataDirectory[1].
    p = tmp_path / "x86.exe"
    p.write_bytes(make_pe_with_import("USER32.dll", magic=0x10B, subsystem=3))
    r = analyzer.analyze_file(str(p))
    assert r["pe"]["imported_dlls"] == ["USER32.dll"]


def test_truncated_pe_does_not_crash(tmp_path):
    p = tmp_path / "bad.exe"
    p.write_bytes(b"MZ" + b"\x00" * 30)
    r = analyzer.analyze_file(str(p))
    assert r["file_type"] == "pe"


def test_rules_custom(tmp_path):
    rf = tmp_path / "rules.json"
    rf.write_text(json.dumps({"rules": [
        {"id": "x", "kind": "regex", "description": "d", "pattern": "zzq", "score": 5}
    ]}))
    p = tmp_path / "a.txt"
    p.write_text("zzq here")
    r = analyzer.analyze_file(str(p), rules=load_rules(str(rf)))
    assert [i["id"] for i in r["indicators"]] == ["x"]
    assert r["risk_score"] == 5
    assert r["risk_level"] == "High"


def test_default_rules_load():
    rules = load_rules()
    ids = [r.id for r in rules]
    assert "ps-encoded" in ids
    assert "entropy-high" in ids


def test_directory_scan(tmp_path):
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.txt").write_text("hi")
    res = analyzer.analyze_path(str(d), recursive=False)
    assert len(res) == 1


def test_cli_json_md(tmp_path, capsys):
    from safepeek.cli import main
    d = tmp_path / "scan"
    d.mkdir()
    (d / "a.txt").write_text("hello world")
    outj = tmp_path / "r.json"
    outm = tmp_path / "r.md"
    rc = main([str(d), "--json", str(outj), "--md", str(outm)])
    assert rc == 0
    data = json.loads(outj.read_text())
    assert len(data) == 1
    assert "# safepeek report" in outm.read_text()
    assert "File: a.txt" in capsys.readouterr().out


def test_cli_min_str(tmp_path):
    from safepeek.cli import main
    d = tmp_path / "scan2"
    d.mkdir()
    (d / "a.txt").write_text("hi")
    rc = main([str(d), "--min-str", "10"])
    assert rc == 0


def test_entropy_of_bytes():
    b = b"ab"
    assert abs(analyzer.entropy_of_bytes(b) - 1.0) < 1e-9
    assert analyzer.entropy_of_bytes(b"") == 0.0
    assert abs(analyzer.entropy_of_bytes(b"a" * 4) - 0.0) < 1e-9
