"""Static analysis of files. Pure stdlib. Never executes anything."""
from __future__ import annotations

import hashlib
import math
import os
import re
import struct

from . import pe_parser
from .rules import load_rules

DEFAULT_MIN_STR = 4
CHUNK = 1 << 20

ASCII_RE = re.compile(rb"[\x20-\x7E]{2,}")
URL_RE = re.compile(r"(?:https?://|www\.)[^\s\"'<>]+")
IPV4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
# XML manifests embed dotted-quad versions such as version="5.1.0.0" or
# FileVersion="6.0.0.0". Skip a quad found right after a version attribute.
VERSION_ATTR_RE = re.compile(r"(?i)\b\w*version\s*(?:=\s*[\"']?|>)\s*$")

KNOWN_EXT = {
    ".exe", ".dll", ".sys", ".bin", ".drv", ".ico", ".elf",
    ".pdf", ".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
    ".png", ".jpg", ".jpeg", ".gif", ".gz", ".tgz",
}
TYPE_EXT = {
    "pe": {".exe", ".dll", ".sys", ".bin", ".drv", ".ico"},
    "elf": {".elf"},
    "pdf": {".pdf"},
    "zip": {".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"},
    "png": {".png"},
    "jpeg": {".jpg", ".jpeg"},
    "gif": {".gif"},
    "gzip": {".gz", ".tgz"},
}


def detect_file_type(data: bytes) -> str | None:
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:2] == b"PK":
        return "zip"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:2] == b"#!":
        return "script"
    return None


def detect_scripts(data: bytes) -> list[str]:
    kinds = []
    if data[:2] == b"#!":
        kinds.append("shebang")
    for kw in (b"powershell", b"cmd /c", b"bash", b"python", b"perl", b"node"):
        if kw in data[:4096]:
            kinds.append(kw.decode("ascii"))
            break
    return kinds


def extension_mismatches(name: str, fmt: str | None) -> list[str]:
    """Return mismatch descriptions for a path name vs detected format."""
    basename = os.path.basename(name)
    if fmt is None:
        return []
    parts = basename.split(".")
    exts = tuple("." + p for p in parts[1:]) if len(parts) > 1 else ()
    if not exts:
        return []
    bad = []
    allowed = TYPE_EXT.get(fmt, KNOWN_EXT)
    for idx, e in enumerate(exts):
        if e not in allowed:
            suffix = ""
            if len(exts) > 1 and idx == len(exts) - 2 and exts[-1] in allowed:
                suffix = f" (double extension before '{exts[-1]}')"
            bad.append(f"'{basename}': extension '{e}' does not match detected type '{fmt}'{suffix}")
    if len(exts) > 1:
        for a, b in zip(exts, exts[1:]):
            if a == b:
                bad.append(f"'{basename}': double extension '{a}'")
    return bad


def hash_file(path: str) -> dict[str, str]:
    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
    return {"md5": h_md5.hexdigest(), "sha1": h_sha1.hexdigest(),
            "sha256": h_sha256.hexdigest()}


def entropy_of_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    h = 0.0
    for c in counts:
        if c:
            p = c / total
            h += p * math.log2(1.0 / p)
    return h


def entropy_file(path: str) -> float:
    counts = [0] * 256
    total = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            for b in chunk:
                counts[b] += 1
            total += len(chunk)
    if total == 0:
        return 0.0
    h = 0.0
    for c in counts:
        if c:
            p = c / total
            h += p * math.log2(1.0 / p)
    return h


def extract_ascii_strings(data: bytes, min_len: int) -> list[str]:
    out = []
    for m in ASCII_RE.finditer(data):
        s = m.group().decode("ascii", "replace")
        if len(s) >= min_len:
            out.append(s)
    return out


def extract_utf16_strings(data: bytes, min_len: int) -> list[str]:
    strings = []
    cur = []
    i = 0
    n = len(data)
    while i + 1 < n:
        if 0x20 <= data[i] <= 0x7E and data[i + 1] == 0:
            cur.append(chr(data[i]))
            i += 2
        else:
            if len(cur) >= min_len:
                strings.append("".join(cur))
            cur = []
            i += 1
    if len(cur) >= min_len:
        strings.append("".join(cur))
    return strings


def extract_urls_ipv4(data: bytes) -> tuple[list[str], list[str]]:
    text = data.decode("utf-8", "replace")
    urls = list(dict.fromkeys(URL_RE.findall(text)))
    ips = []
    for m in IPV4_RE.finditer(text):
        start = m.start(1)
        prefix = text[max(0, start - 48):start]
        # Heuristic: dotted quads immediately after version=" / FileVersion=
        # in manifest/XML strings are software versions, not network hosts.
        if VERSION_ATTR_RE.search(prefix):
            continue
        ip = m.group(1)
        if ip not in ips:
            ips.append(ip)
    return urls, ips


def _parse_pe_sections_and_info(data: bytes):
    info = pe_parser.parse_pe(data)
    if info is None:
        return None
    secs = []
    for s in info.sections:
        ent = None
        if s.raw_size > 0 and s.raw_offset + s.raw_size <= len(data):
            ent = round(entropy_of_bytes(data[s.raw_offset:s.raw_offset + s.raw_size]), 3)
        secs.append({"name": s.name,
                      "virtual_size": s.virtual_size,
                      "virtual_address": s.virtual_address,
                      "raw_size": s.raw_size,
                      "entropy": ent})
    return {
        "machine": info.machine_name,
        "subsystem": info.subsystem,
        "compile_time": info.compile_time,
        "compile_time_raw": info.compile_time_raw,
        "sections": secs,
        "imported_dlls": info.imported_dlls,
    }


def analyze_file(path: str, rules=None, min_str: int = DEFAULT_MIN_STR) -> dict:
    if rules is None:
        rules = load_rules()
    result = {
        "path": path,
        "name": os.path.basename(path),
        "size": os.path.getsize(path),
        "file_type": None,
        "extension": None,
        "extension_mismatch": [],
        "sha1": None,
        "sha256": None,
        "md5": None,
        "vt_url": None,
        "entropy": None,
        "high_entropy": False,
        "scripts": [],
        "pe": None,
        "strings_ascii": [],
        "strings_utf16": [],
        "urls": [],
        "ipv4s": [],
        "text": "",
        "indicators": [],
        "risk_score": 0,
        "risk_level": "Low",
        "risk_reasons": [],
    }
    with open(path, "rb") as f:
        head = f.read(64)
    fmt = detect_file_type(head)
    result["file_type"] = fmt
    if fmt is not None:
        result["extension_mismatch"] = extension_mismatches(result["name"], fmt)
    hashes = hash_file(path)
    result["md5"] = hashes["md5"]
    result["sha1"] = hashes["sha1"]
    result["sha256"] = hashes["sha256"]
    if result["sha256"]:
        result["vt_url"] = f"https://www.virustotal.com/gui/file/{result['sha256']}"
    ent = entropy_file(path)
    result["entropy"] = round(ent, 3)
    result["high_entropy"] = ent > 7.0
    result["scripts"] = detect_scripts(head)
    with open(path, "rb") as f:
        data = f.read()
    result["strings_ascii"] = extract_ascii_strings(data, min_str)
    result["strings_utf16"] = extract_utf16_strings(data, min_str)
    urls, ips = extract_urls_ipv4(data)
    result["urls"] = urls
    result["ipv4s"] = ips
    result["text"] = " ".join(result["strings_ascii"] + result["strings_utf16"])
    if fmt == "pe":
        try:
            pe = _parse_pe_sections_and_info(data)
            if pe is not None:
                result["pe"] = pe
        except Exception:
            result["pe"] = None
    total = 0
    for rule in rules:
        matched, reason = rule.check(result)
        if matched:
            result["indicators"].append(
                {"id": rule.id, "description": rule.description,
                 "reason": reason})
            total += rule.score
            result["risk_reasons"].append(reason)
    result["risk_score"] = total
    if total >= 4:
        result["risk_level"] = "High"
    elif total > 0:
        result["risk_level"] = "Medium"
    else:
        result["risk_level"] = "Low"
    return result


def iter_files(path: str, recursive: bool):
    if os.path.isfile(path):
        yield path
        return
    if recursive:
        for root, _dirs, files in os.walk(path):
            for fn in sorted(files):
                yield os.path.join(root, fn)
    else:
        for fn in sorted(os.listdir(path)):
            full = os.path.join(path, fn)
            if os.path.isfile(full):
                yield full


def analyze_path(path: str, recursive: bool = False, rules=None, min_str: int = DEFAULT_MIN_STR) -> list[dict]:
    return [analyze_file(p, rules=rules, min_str=min_str) for p in iter_files(path, recursive)]
