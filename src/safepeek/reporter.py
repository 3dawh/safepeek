"""Report rendering: terminal text and Markdown."""
from __future__ import annotations

import json


def _maybe(colorize: bool):
    if colorize:
        return {
            "c": lambda s: f"\x1b[{s}m",
            "reset": "\x1b[0m",
        }
    return {"c": lambda s: s, "reset": ""}


def render_terminal(results: list, use_color: bool = None) -> str:
    import sys
    if use_color is None:
        use_color = bool(getattr(sys.stdout, "isatty", lambda: False)())
    c = _maybe(use_color)
    lines = []
    lines.append("safepeek 1.0.0 - static triage report")
    for r in results:
        lines.append("")
        lines.append("File: " + r["name"])
        lines.append("  path: " + r["path"])
        lines.append(f"  size: {r['size']} bytes")
        if r["file_type"]:
            lines.append(f"  detected type: {r['file_type']} (from magic bytes)")
        else:
            lines.append("  detected type: unknown")
        if r["extension_mismatch"]:
            lines.append("  extension mismatch:")
            for m in r["extension_mismatch"]:
                lines.append("    - " + m)
        lines.append(f"  entropy: {r['entropy']}")
        if r["high_entropy"]:
            lines.append("  entropy: HIGH (> 7.0, possibly compressed/encrypted/packed)")
        lines.append(f"  hashes: md5={r['md5']} sha1={r['sha1']} sha256={r['sha256']}")
        if r.get("vt_url"):
            lines.append(f"  virustotal: {r['vt_url']}")
        lines.append(f"  strings: {len(r['strings_ascii'])} ascii, {len(r['strings_utf16'])} utf16")
        if r["urls"]:
            lines.append("  urls: " + ", ".join(r["urls"]))
        if r["ipv4s"]:
            lines.append("  ipv4: " + ", ".join(r["ipv4s"]))
        if r["scripts"]:
            lines.append("  script indicators: " + ", ".join(r["scripts"]))
        if r["pe"]:
            pe = r["pe"]
            lines.append(f"  pe: machine={pe['machine']} subsystem={pe['subsystem']} "
                         f"compile_time={pe['compile_time'] or pe.get('compile_time_raw')}")
            if pe["sections"]:
                for s in pe["sections"]:
                    lines.append(f"    section {s['name']} vsize={s['virtual_size']} "
                                 f"rsize={s['raw_size']} entropy={s['entropy']}")
            if pe["imported_dlls"]:
                lines.append("  pe imported dlls: " + ", ".join(pe["imported_dlls"]))
        if r["indicators"]:
            lines.append("  indicators:")
            for i in r["indicators"]:
                lines.append(f"    - {i['id']}: {i['description']}")
                lines.append(f"      {i['reason']}")
        lines.append(f"  risk: {r['risk_level']} (score {r['risk_score']})")
        for reason in r["risk_reasons"]:
            lines.append("    reason: " + reason)
    return "\n".join(lines)


def render_markdown(results: list) -> str:
    lines = ["# safepeek report", ""]
    for r in results:
        lines.append(f"## {r['name']}")
        lines.append("")
        lines.append(f"- path: `{r['path']}`")
        lines.append(f"- size: {r['size']} bytes")
        lines.append(f"- detected type: {r['file_type'] or 'unknown'}")
        if r["extension_mismatch"]:
            lines.append("- extension mismatch: " + "; ".join(r["extension_mismatch"]))
        lines.append(f"- entropy: {r['entropy']}")
        if r["high_entropy"]:
            lines.append("- entropy: high (> 7.0)")
        lines.append(f"- hashes: md5 `{r['md5']}` sha1 `{r['sha1']}` sha256 `{r['sha256']}`")
        if r.get("vt_url"):
            lines.append(f"- virustotal: {r['vt_url']}")
        lines.append(f"- strings: {len(r['strings_ascii'])} ascii, {len(r['strings_utf16'])} utf16")
        if r["urls"]:
            lines.append("- urls: " + ", ".join(r["urls"]))
        if r["ipv4s"]:
            lines.append("- ipv4: " + ", ".join(r["ipv4s"]))
        if r["indicators"]:
            lines.append("- indicators:")
            for i in r["indicators"]:
                lines.append(f"  - **{i['id']}** ({i['description']}): {i['reason']}")
        lines.append(f"- risk: **{r['risk_level']}** (score {r['risk_score']})")
        lines.append("")
    return "\n".join(lines)


def write_json(results: list, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, default=str)


def write_markdown(results: list, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_markdown(results))
