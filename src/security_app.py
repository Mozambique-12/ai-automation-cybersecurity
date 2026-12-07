#!/usr/bin/env python3
"""
AI AUTOMATION Security — Precision Rewritten 7-Tab Suite (:8502)
- Zero duplicate tool runs in OSINT Tab
- Never scans 'on' in Sherlock or 'gmail.com' in theHarvester/Nmap when given personal @gmail.com
- Live Embedded Google Maps Satellite/Hybrid Viewer + Google Earth 3D + 360 Street View + KML Download
- Automatic Multi-Page PDF OSINT Report + Auto-Save to Ubuntu Desktop
- Clickable Interactive Buttons across Chat, Pasted Output, Screenshot Image, and Script Windows
"""
import json, os, sys
from datetime import datetime, timezone, timedelta
from pathlib import Path
import streamlit as st
import streamlit.components.v1 as components

IST = timezone(timedelta(hours=5, minutes=30))
APP_DIR = Path(__file__).resolve().parent
SEC_DIR = Path(os.getenv("AI_SEC_DATA_DIR", str(APP_DIR.parent / "data")))
SEC_CFG = Path(os.getenv("AI_SEC_CONFIG_DIR", str(Path.home() / ".config/ai-automation-security"))) / "sec_model_params.json"

if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from model_pull_hub import ensure_dropdown_model_ready, spark_hw_summary
from arsenal_full_bridge import (
    auto_route_security_requirement, discover_installed_tools, run_container_cmd,
)
from osint_geo_bridge import run_full_osint_investigation, strip_ansi
from osint_pdf_builder import build_multipage_pdf, save_osint_pdf_report
from sentinel_engine import get_sentinel_status, run_sentinel_sweep, trigger_manual_countermeasure
from auto_script_studio import _discover_live_llm, generate_and_run_script
from anonymity_shield import check_public_and_tor_ip, load_anon_state, render_anonymity_and_forensic_tab
from extensions_hub import (
    render_direct_interactive_chat_tab,
    render_direct_model_download_tab,
    render_inbuilt_ubuntu_terminal_tab,
    scan_all_installed_llms,
)

def load_sec_cfg() -> dict:
    if SEC_CFG.exists():
        try:
            return json.loads(SEC_CFG.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"sec_model": "huihui-qwen3.8-27b-abliterated", "context_length": 16384, "temperature": 0.12}

def save_sec_ckpt(slug: str) -> str:
    d = SEC_DIR / "saved_states"
    d.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(IST).strftime("%Y%m%d_%H%M%S")
    snap = {
        k: str(v)[:500]
        for k, v in st.session_state.items()
        if not str(k).startswith(("Form", "ret_", "sav_", "chat_img", "chat_scr_up", "osint_pdf", "osint_inv"))
    }
    f = d / f"sec_{slug}_{ts}.json"
    f.write_text(json.dumps({"tab": slug, "ts": ts, "state": snap}, indent=2), encoding="utf-8")
    return f.name

st.set_page_config(page_title="AI AUTOMATION Security (:8502)", page_icon="🛡️", layout="wide")
st.title("🛡️ AI AUTOMATION Security — Cyber, OSINT (+PDF & Maps), Multimodal Chat & Terminal (`:8502`)")

TABS = [
    "🏠 0. Security Home",
    "🛡️ 1. CyberSecurity & Silent Defense",
    "🕵️ 2. OSINT, Maps & PDF Report",
    "🚀 3. Auto-Script Studio",
    "💬 4. Interactive LLM Chat (Debug Code & Screenshots)",
    "💻 5. Inbuilt Ubuntu Terminal",
    "🤗 6. Model Hub (HF / LM Studio / Unsloth)",
    "🕵️‍♂️ 7. Anonymity, IP/Wi-Fi Cloak & Anti-Forensic",
]

if "_next_sec_tab" in st.session_state:
    st.session_state["sec_tab"] = st.session_state.pop("_next_sec_tab")
if st.session_state.get("sec_tab") not in TABS:
    st.session_state["sec_tab"] = TABS[0]

nav = getattr(st, "segmented_control", None)
cur = (nav("SecNav", TABS, key="sec_tab", label_visibility="collapsed") or TABS[0]) if nav else st.radio("SecNav", TABS, key="sec_tab", horizontal=True, label_visibility="collapsed")

models, detected_ep = scan_all_installed_llms()
scfg = load_sec_cfg()
live_ep, live_mdl = _discover_live_llm(scfg["sec_model"])

def _nav_bar(slug: str, pos: str = "top"):
    c1, c2, c3 = st.columns([1.45, 1.15, 2.4])
    if c1.button("🏠 Save Work & Return Home", key=f"ret_{pos}_{slug}", type="primary" if pos == "top" else "secondary", use_container_width=True):
        save_sec_ckpt(slug)
        st.session_state["_next_sec_tab"] = TABS[0]
        st.rerun()
    if c2.button("💾 Save Progress", key=f"sav_{pos}_{slug}", use_container_width=True):
        st.toast(f"Saved: {save_sec_ckpt(slug)}")
    ep_lbl = f"`{live_mdl}` @ `{live_ep}`" if live_ep else f"`{models[0]}` (via `{detected_ep}`)"
    c3.caption(f"Live Engine: {ep_lbl} | Dropdown Synced: `{len(models)} LLMs`")

if cur == TABS[0]:
    hw, st_s = spark_hw_summary(), get_sentinel_status()
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Unified RAM Free", f"{hw['avail_ram_gib']} GiB", f"{hw['total_ram_gib']} GiB Total | {hw['arch']}")
    k2.metric("Synced Dropdown LLMs", len(models), live_mdl[:22] if live_ep else models[0][:22])
    k3.metric("Silent Integrity Sentinel", "MONITORING" if st_s.get("active") else "STANDBY", f"{len(st_s.get('incidents', []))} Attacks | {len(st_s.get('pilferage', []))} Pilferage")
    k4.metric("Auto-Corrections", len(st_s.get("healed", [])) + len(st_s.get("vulns_fixed", [])), f"{len(st_s.get('blocked_ips', []))} Contained IPs")

    q1, q2, q3, q4, q5 = st.columns(5)
    if q5.button("🕵️‍♂️ Anonymity & IP Cloak", type="primary", use_container_width=True):
        st.session_state["_next_sec_tab"] = TABS[7]; st.rerun()
    if q1.button("🕵️ OSINT + Maps + PDF", type="primary", use_container_width=True):
        st.session_state["_next_sec_tab"] = TABS[2]; st.rerun()
    if q2.button("💬 LLM Chat & Image/Code Debug", type="primary", use_container_width=True):
        st.session_state["_next_sec_tab"] = TABS[4]; st.rerun()
    if q3.button("💻 Inbuilt Ubuntu Terminal", type="primary", use_container_width=True):
        st.session_state["_next_sec_tab"] = TABS[5]; st.rerun()
    if q4.button("🤗 Multi-Hub Model Downloader", type="primary", use_container_width=True):
        st.session_state["_next_sec_tab"] = TABS[6]; st.rerun()

    with st.container(border=True):
        st.markdown("#### 🔒 Bind Default Security & Coding Model")
        b1, b2, b3 = st.columns([2.2, 1.0, 1.2])
        chosen = b1.selectbox("Default Security / Coding LLM:", models,
                              index=(models.index(scfg["sec_model"]) if scfg["sec_model"] in models else 0))
        ctx_w = b2.selectbox("Context:", [32768, 65536, 131072], index=1)
        if b3.button("🔒 Lock Default Model", type="primary", use_container_width=True):
            rid = ensure_dropdown_model_ready(chosen, ctx_w)
            SEC_CFG.parent.mkdir(parents=True, exist_ok=True)
            SEC_CFG.write_text(json.dumps({"sec_model": rid, "context_length": ctx_w, "temperature": 0.12}, indent=2), encoding="utf-8")
            st.success(f"Locked Default Security Model to '{rid}'!")
            st.rerun()

elif cur == TABS[1]:
    _nav_bar("cyber", "top")
    st.subheader("🛡️ CyberSecurity Audit & Silent Integrity & Perimeter Defense")
    st_s = get_sentinel_status()
    c_a, c_b = st.columns(2)
    with c_a:
        v_req = st.text_input("On-Demand Cyber Audit (Parrot WhatWeb + Kali Nmap Service Check):",
                              "Audit open ports and HTTP headers on 127.0.0.1", key="cyb_req")
        if st.button("⚡ Execute Cyber Audit (Parrot + Kali)", type="primary", use_container_width=True):
            with st.spinner("Running Parrot Security + Kali Linux audit..."):
                cyb_res = auto_route_security_requirement(v_req, force_os="dual")
                st.session_state["last_cyber_md"] = cyb_res["summary_md"]
                secs = [(f"{i}. {r['container']} -> {r['command']}", strip_ansi(r.get("output", ""))) for i, r in enumerate(cyb_res["runs"], 1)]
                st.session_state["last_cyber_pdf"] = build_multipage_pdf(f"CYBERSECURITY AUDIT: {cyb_res['target']}", v_req, secs)[0]
        if st.button("🔍 Run Immediate Vulnerability, Pilferage & Self-Heal Sweep", use_container_width=True):
            st.session_state["last_sweep_json"] = run_sentinel_sweep(auto_counter=True)
    with c_b:
        atk_ip = st.text_input("Active Counter-Defense Target IP (Contain + Tarpit + Parrot/Kali Attribution):", "", placeholder="e.g. 198.51.100.44")
        if atk_ip and st.button("🚨 Execute Automated Counter-Defense & Trace", use_container_width=True):
            st.session_state["last_counter_json"] = trigger_manual_countermeasure(atk_ip, "Operator active-defense trigger")

    if st.session_state.get("last_cyber_pdf"):
        st.download_button("📄 Download Cyber Audit Report (.PDF)", st.session_state["last_cyber_pdf"], "Cyber_Audit_Report.pdf", "application/pdf", type="primary")
    if st.session_state.get("last_cyber_md"):
        st.markdown(st.session_state["last_cyber_md"])
    if st.session_state.get("last_counter_json"):
        st.json(st.session_state["last_counter_json"])
    if st.session_state.get("last_sweep_json"):
        st.json(st.session_state["last_sweep_json"])

    with st.expander("📋 Live Silent Sentinel Log", expanded=True):
        st.json(st_s)
    _nav_bar("cyber", "bottom")

elif cur == TABS[2]:
    _nav_bar("osint", "top")
    st.subheader("🕵️ Precision OSINT, Google Earth/Maps Location & Automatic PDF Report")
    cl, cr = st.columns([1.42, 1.08])

    with cl:
        with st.container(border=True):
            os_m = st.selectbox("OS Routing:", ["auto", "parrot", "kali", "dual"])
            os_q = st.text_area(
                "Enter Phone Number, Email Address, Username, Domain, IP, or GPS Coords:",
                "Run OSINT and Sherlock on +919830000000 and security-demo@example.org",
                height=85,
            )
            b_run1, b_run2 = st.columns([1.5, 1.2])
            run_osint_clicked = b_run1.button("⚡ Execute OSINT, Locate on Map & Build PDF", type="primary", use_container_width=True)
            save_desk_auto = b_run2.checkbox("Auto-Save PDF to Desktop", value=True)

            if run_osint_clicked:
                with st.spinner("Running deduplicated Telecom Circle, Email, Handle, Geo & Parrot/Kali OSINT + generating PDF..."):
                    inv = run_full_osint_investigation(os_q, force_os=os_m)
                    pdf_pkg = save_osint_pdf_report(
                        target_label=inv["primary_target"],
                        query_text=os_q,
                        sections=inv["pdf_sections"],
                        copy_to_desktop=save_desk_auto,
                    )
                    st.session_state["osint_inv"] = inv
                    st.session_state["osint_pdf_pkg"] = pdf_pkg

        inv = st.session_state.get("osint_inv")
        pdf_pkg = st.session_state.get("osint_pdf_pkg")
        if inv and pdf_pkg:
            with st.container(border=True):
                st.success(
                    f"✅ **OSINT PDF Ready (`{pdf_pkg['filename']}`)** — `{len(inv['runs'])} Verified Modules` (Zero Duplicate Runs)"
                )
                if pdf_pkg.get("desktop_path"):
                    st.info(f"🖥️ Auto-saved PDF directly to your Ubuntu Desktop: `{pdf_pkg['desktop_path']}`")
                p_c1, p_c2 = st.columns(2)
                p_c1.download_button(
                    "📄 Download Full OSINT Report (.PDF)",
                    data=pdf_pkg["pdf_bytes"],
                    file_name=pdf_pkg["filename"],
                    mime="application/pdf",
                    type="primary",
                    use_container_width=True,
                )
                if p_c2.button("🖥️ Save Copy to Desktop Again", use_container_width=True):
                    dp = Path.home() / "Desktop" / pdf_pkg["filename"]
                    dp.write_bytes(pdf_pkg["pdf_bytes"])
                    st.success(f"Saved -> `{dp}`")

            if inv.get("geo"):
                g = inv["geo"]
                with st.container(border=True):
                    st.markdown(f"#### 🌍 Google Earth & Google Maps Location — `{g['label']}` (`{g['lat']:.5f}, {g['lon']:.5f}`)")
                    st.caption(g.get("details", ""))
                    g1, g2, g3, g4 = st.columns(4)
                    g1.link_button("🗺️ Open Google Maps", g["gmaps_url"], use_container_width=True)
                    g2.link_button("🌍 Google Earth 3D", g["gearth_url"], use_container_width=True)
                    g3.link_button("🚶 360° Street View", g["street_view"], use_container_width=True)
                    g4.download_button(
                        "📥 Google Earth (.KML)",
                        data=g["kml_bytes"],
                        file_name=Path(g["kml"]).name,
                        mime="application/vnd.google-earth.kml+xml",
                        use_container_width=True,
                    )
                    components.html(g["html_content"], height=465, scrolling=False)

            for idx_r, sr in enumerate(inv["runs"], 1):
                st.markdown(f"#### {idx_r}. 🔎 {sr['tool']} → `{sr['target']}` (`RC={sr['rc']}`)")
                st.code(sr["output"] or "Completed (0 hits)", language="text")

    with cr:
        with st.container(border=True):
            st.markdown("#### 🐧 Direct Parrot Security / Kali Linux Tool Runner")
            box = st.selectbox("Direct Container:", ["aisec-parrot-node (Parrot Security)", "aisec-kali-node (Kali Linux)"])
            rcmd = st.text_input("Tool Command (auto-installs missing tools):", "whois example.org")
            if st.button("▶️ Run Tool & Build PDF", type="primary", use_container_width=True):
                with st.spinner(f"Executing `{rcmd}` in `{box.split()[0]}`..."):
                    res = run_container_cmd(box, rcmd)
                    clean_out = strip_ansi(res.get("output", res.get("error", "")))
                    res["clean_output"] = clean_out
                    res["pdf_bytes"], _ = build_multipage_pdf(
                        f"DIRECT TOOL REPORT: {box.split()[0]}", rcmd,
                        [(f"{box} -> {rcmd} (RC={res.get('rc')})", clean_out)],
                    )
                    st.session_state["direct_tool_res"] = res

            dres = st.session_state.get("direct_tool_res")
            if dres:
                st.download_button("📄 Download Direct Tool Output (.PDF)", dres["pdf_bytes"], "Direct_Tool_Output.pdf", "application/pdf", use_container_width=True)
                st.code(dres["clean_output"], language="text")

            st.divider()
            if st.button("📦 Check All Installed Parrot & Kali Tools", use_container_width=True):
                st.json(discover_installed_tools())
    _nav_bar("osint", "bottom")

elif cur == TABS[3]:
    _nav_bar("studio", "top")
    st.subheader("🚀 Separate Workspace & Automated Script Studio (Large-B LLMs + Parrot/Kali)")
    with st.container(border=True):
        p1, p2, p3 = st.columns([1.2, 1.5, 1.1])
        proj = p1.text_input("Workspace Name:", "open-perimeter-defense")
        m_opts = [scfg["sec_model"]] + [m for m in models if m != scfg["sec_model"]]
        s_llm = p2.selectbox("🧠 Large Billion-Parameter LLM:", m_opts)
        do_ex = p3.checkbox("Auto-Run & Self-Debug", value=True)
        spec = st.text_area(
            "Describe the Automated Script to Build & Run:",
            "Write a Python script using run_parrot and run_kali from arsenal_full_bridge to run whatweb on http://127.0.0.1:8501 and nmap -Pn -F on 127.0.0.1, verify local dashboard ports 8502 and 1234, and print a SHA-256 JSON report.",
            height=95,
        )
        if st.button("🛠️ Write, AST-Verify, Self-Debug & Execute Script", type="primary", use_container_width=True):
            with st.spinner("Generating, AST-verifying, and executing script..."):
                st.session_state["last_studio_out"] = generate_and_run_script(proj, spec, s_llm, execute=do_ex)

        out = st.session_state.get("last_studio_out")
        if out:
            if out.get("ok"):
                st.success(f"Saved: `{out['script_path']}` | Engine: `{out.get('model_used')}` | Self-Repaired: `{out['repaired']}`")
                st.code(out["code"], language="python")
                st.download_button("📥 Download Script (.py)", out["code"].encode("utf-8"), Path(out["script_path"]).name)
                combined_io = (out.get("exec_stdout", "") + "\n" + out.get("exec_stderr", "")).strip()
                st.code(combined_io or "[Script finished with 0 output]", language="text")
            else:
                st.error(out.get("error", "Script generation failed"))
    _nav_bar("studio", "bottom")

elif cur == TABS[4]:
    _nav_bar("chat", "top")
    render_direct_interactive_chat_tab()
    _nav_bar("chat", "bottom")

elif cur == TABS[5]:
    _nav_bar("terminal", "top")
    render_inbuilt_ubuntu_terminal_tab()
    _nav_bar("terminal", "bottom")

elif cur == TABS[6]:
    _nav_bar("download", "top")
    render_direct_model_download_tab()
    _nav_bar("download", "bottom")

elif cur == TABS[7]:
    _nav_bar("anon", "top")
    render_anonymity_and_forensic_tab()
    _nav_bar("anon", "bottom")
