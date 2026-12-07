#!/usr/bin/env python3
"""
Automated Open-Source Smoke & Security Hygiene Test Suite (tests/test_smoke.py)
Verifies AST validity, PDF 1.4 multi-page report generation, OSINT parser accuracy,
Golden Baseline locking, and absence of hardcoded personal data across the repo.
"""
import ast, os, shutil, sys, tempfile, unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

class TestOpenSourceSecuritySuite(unittest.TestCase):
    def test_01_all_python_files_parse_cleanly(self):
        py_files = list(SRC_DIR.glob("*.py")) + list((REPO_ROOT / "models").glob("*.py"))
        self.assertGreaterEqual(len(py_files), 10)
        for pf in py_files:
            ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))

    def test_02_no_hardcoded_user_home_or_private_data(self):
        forbidden = ["/home/manjushri", "spark-615f", "9474184619", "workspaces/control-room"]
        for pf in SRC_DIR.glob("*.py"):
            txt = pf.read_text(encoding="utf-8").lower()
            for tok in forbidden:
                self.assertNotIn(tok.lower(), txt, f"Found private token '{tok}' in {pf.name}")

    def test_03_multipage_pdf_builder(self):
        from osint_pdf_builder import build_multipage_pdf
        long_body = "\n".join(f"Line {i}: Open-source forensic verification record" for i in range(130))
        pdf_bytes, sha = build_multipage_pdf(
            "OPEN SOURCE OSINT TEST REPORT",
            "example.org",
            [("1. DNS & TLS Summary", "A: 93.184.215.14"), ("2. Extended Log", long_body)],
        )
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertGreaterEqual(pdf_bytes.count(b"/Type /Page "), 2)
        self.assertEqual(len(sha), 64)

    def test_04_osint_entity_parser_and_kml_generation(self):
        # Mock container calls so unit tests pass offline without Docker running
        import arsenal_full_bridge as afb
        orig_p, orig_k = afb.run_parrot, afb.run_kali
        td = tempfile.mkdtemp()
        os.environ["AI_SEC_DATA_DIR"] = td
        try:
            afb.run_parrot = lambda cmd, timeout_s=30: {"rc": 0, "output": f"MOCK_PARROT {cmd}"}
            afb.run_kali = lambda cmd, timeout_s=30: {"rc": 0, "output": f"MOCK_KALI {cmd}"}
            import osint_geo_bridge as ogb
            ogb.GEO_DIR = Path(td) / "geo_exports"
            inv = ogb.run_full_osint_investigation("Run OSINT and Sherlock on +919830000000 and demo_handle@gmail.com")
            self.assertTrue(inv["ok"])
            # Ensure Sherlock NEVER scans stopword 'on' and instead pivots to 'demo_handle'
            targets = [r["target"] for r in inv["runs"]]
            self.assertNotIn("on", targets)
            self.assertNotIn("gmail.com", [r["target"] for r in inv["runs"] if "Nmap" in r["tool"]])
            self.assertIn("demo_handle", targets)
            self.assertTrue(inv["geo"].get("kml_bytes", b"").startswith(b"<?xml"))
        finally:
            afb.run_parrot, afb.run_kali = orig_p, orig_k
            shutil.rmtree(td, ignore_errors=True)

    def test_05_sentinel_baseline_lock(self):
        td = tempfile.mkdtemp()
        try:
            import sentinel_engine as se
            se.DATA_DIR = Path(td)
            se.BASELINE_FILE = Path(td) / "sentinel_baseline.json"
            se.STATE_FILE = Path(td) / "sentinel_status.json"
            res = se.reset_golden_baseline()
            self.assertGreaterEqual(len(res["files"]), 7)
        finally:
            shutil.rmtree(td, ignore_errors=True)


    def test_06_turbo_streaming_and_caching_enabled(self):
        eh_txt = (SRC_DIR / "extensions_hub.py").read_text(encoding="utf-8")
        self.assertIn("@st.cache_data(ttl=60", eh_txt)
        self.assertIn("def _stream_chat_completion(", eh_txt)
        self.assertIn('"stream": True', eh_txt)
        ash_txt = (SRC_DIR / "anonymity_shield.py").read_text(encoding="utf-8")
        self.assertIn('"tor_routing_enabled": False', ash_txt)

if __name__ == "__main__":
    unittest.main()
