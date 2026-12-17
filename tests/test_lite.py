#!/usr/bin/env python3
import json, os, subprocess, sys, tempfile, unittest
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.dirname(H)
INV = os.path.join(R, "examples", "sample-inventory.json")
class Lite(unittest.TestCase):
    def test_report_only_disks_and_addresses(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, "-I", os.path.join(R, "scripts", "analyze_inventory.py"), INV, "--out-dir", d, "--as-of", "2026-12-12T00:00:00Z"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(sorted(os.listdir(d)), ["report.md"])
            text = open(os.path.join(d, "report.md")).read()
            self.assertIn("Compute Engine VMs: not included in the free edition", text)
            self.assertIn("Snapshots: not included in the free edition", text)
            self.assertNotIn("storage_buckets", text)
            self.assertNotIn("Snapshots: 0", text)
    def test_collector_allowlist_is_two_commands(self):
        sys.path.insert(0, os.path.join(R, "scripts"))
        import collect_inventory as c
        self.assertEqual(len(c.ALLOWED_COMMANDS), 2)
        self.assertIn("Blocked", c.run_json(["gcloud", "compute", "instances", "list"])[1])
        self.assertIn("Blocked", c.run_json(["gcloud", "compute", "disks", "delete", "x"])[1])
if __name__ == "__main__": unittest.main()
