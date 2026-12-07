#!/usr/bin/env python3
"""Multi-Page Forensic PDF 1.4 Report Builder (osint_pdf_builder.py)"""
import hashlib, textwrap
from datetime import datetime, timezone, timedelta
import os
from pathlib import Path

IST = timezone(timedelta(hours=5, minutes=30))
APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("AI_SEC_DATA_DIR", str(APP_DIR.parent / "data")))
REPORT_DIR = DATA_DIR / "osint_reports"

def _pdf_esc(s: str) -> str:
    clean = str(s).encode("ascii", "replace").decode("ascii")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

def build_multipage_pdf(title: str, subtitle: str, sections: list[tuple[str, str]]) -> tuple[bytes, str]:
    now_ist = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S IST")
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    raw_digest = f"{title}\n{subtitle}\n{now_utc}\n" + "\n".join(f"{h}\n{b}" for h, b in sections)
    sha256_hex = hashlib.sha256(raw_digest.encode("utf-8")).hexdigest()

    styled_lines: list[tuple[str, str]] = [
        ("META", f"Generated Timestamp : {now_ist} ({now_utc})"),
        ("META", f"Investigation Input : {subtitle[:95]}"),
        ("META", f"Forensic SHA-256    : {sha256_hex}"),
        ("SPACER", ""),
    ]
    for sec_title, sec_body in sections:
        styled_lines.append(("H", sec_title))
        body_str = (sec_body or "(No output recorded)").expandtabs(4)
        for raw_ln in body_str.splitlines():
            wrapped = textwrap.wrap(raw_ln, width=94, replace_whitespace=False, drop_whitespace=False) or [""]
            for wln in wrapped:
                styled_lines.append(("CODE", wln))
        styled_lines.append(("SPACER", ""))

    pages_cmds: list[bytes] = []
    idx, page_num = 0, 1
    while idx < len(styled_lines) or page_num == 1:
        cmds = [
            "0.07 0.14 0.28 rg 24 784 547 42 re f",
            f"BT /F2 11.5 Tf 1 1 1 rg 34 806 Td ({_pdf_esc(title[:76])}) Tj ET",
            f"BT /F1 8 Tf 0.80 0.88 1 rg 34 792 Td (AI AUTOMATION Security & OSINT Suite  |  Page {page_num}  |  SHA-256: {sha256_hex[:22]}...) Tj ET",
        ]
        y = 764
        while idx < len(styled_lines) and y > 44:
            kind, txt = styled_lines[idx]
            if kind == "H":
                if y < 72:
                    break
                y -= 4
                cmds.append(f"0.90 0.94 0.99 rg 24 {y - 3} 547 16 re f")
                cmds.append(f"BT /F2 9.2 Tf 0.08 0.18 0.38 rg 30 {y} Td ({_pdf_esc(txt[:88])}) Tj ET")
                y -= 16
            elif kind == "META":
                cmds.append(f"BT /F2 8.2 Tf 0.15 0.20 0.30 rg 30 {y} Td ({_pdf_esc(txt[:100])}) Tj ET")
                y -= 12
            elif kind == "CODE":
                cmds.append(f"BT /F3 7.3 Tf 0.10 0.12 0.16 rg 30 {y} Td ({_pdf_esc(txt[:100])}) Tj ET")
                y -= 10.2
            else:
                y -= 6
            idx += 1
        cmds.append("0.75 0.78 0.84 RG 24 32 m 571 32 l S")
        cmds.append(f"BT /F1 7 Tf 0.35 0.40 0.48 rg 30 20 Td (Forensic OSINT & Security Report  |  {now_ist}  |  Page {page_num}) Tj ET")
        pages_cmds.append("\n".join(cmds).encode("ascii"))
        page_num += 1
        if idx >= len(styled_lines):
            break

    n_pages = len(pages_cmds)
    page_obj_ids = [6 + 2 * i for i in range(n_pages)]
    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objs: list[bytes] = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        f"2 0 obj << /Type /Pages /Kids [{kids_str}] /Count {n_pages} >> endobj\n".encode("ascii"),
        b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n",
    ]
    for i, stream_bytes in enumerate(pages_cmds):
        p_id = 6 + 2 * i
        c_id = p_id + 1
        objs.append(
            f"{p_id} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
            f"/Contents {c_id} 0 R >> endobj\n".encode("ascii")
        )
        objs.append(f"{c_id} 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii") + stream_bytes + b"\nendstream endobj\n")

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for o in objs:
        offsets.append(len(out))
        out.extend(o)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(out), sha256_hex

def save_osint_pdf_report(target_label: str, query_text: str, sections: list[tuple[str, str]], copy_to_desktop: bool = True) -> dict:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    slug = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in (target_label or "osint"))[:32].strip("_") or "target"
    ts = datetime.now(IST).strftime("%Y%m%d_%H%M%S")
    fname = f"OSINT_Report_{slug}_{ts}.pdf"
    pdf_bytes, sha = build_multipage_pdf(
        title=f"OSINT & GEOLOCATION REPORT: {target_label}",
        subtitle=query_text,
        sections=sections,
    )
    out_path = REPORT_DIR / fname
    out_path.write_bytes(pdf_bytes)
    try:
        from anonymity_shield import load_anon_state, scrub_file_metadata
        if load_anon_state().get("auto_strip_metadata", True):
            ok_m, _ = scrub_file_metadata(out_path)
            if ok_m:
                pdf_bytes = out_path.read_bytes()
    except Exception:
        pass
    desk_path = ""
    if copy_to_desktop:
        desk = Path.home() / "Desktop"
        if desk.exists():
            dp = desk / fname
            dp.write_bytes(pdf_bytes)
            desk_path = str(dp)
    return {
        "filename": fname,
        "saved_path": str(out_path),
        "desktop_path": desk_path,
        "sha256": sha,
        "size_bytes": len(pdf_bytes),
        "pdf_bytes": pdf_bytes,
    }
