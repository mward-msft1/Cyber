import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import defense


AS_OF = datetime(2026, 11, 25, 12, tzinfo=timezone.utc)


class DefenseTests(unittest.TestCase):
    def setUp(self):
        self.config = defense.policy(defense.load(ROOT / "policy.example.json"))

    def fixture(self, name):
        return defense.read_events([str(ROOT / "fixtures" / f"{name}.jsonl")])

    def report(self, name):
        return defense.detect(self.fixture(name), self.config, AS_OF)

    def event(self, event_id="e1", **values):
        result = {"source": "web", "kind": "request", "timestamp": "2026-11-25T10:00:00Z",
                  "event_id": event_id, "asset": "demo-web", "source_ref": "client",
                  "method": "GET", "path": "/demo"}
        if values.get("source", "web") != "web":
            del result["method"], result["path"]
        result.update(values)
        return defense.normalized(result)

    def test_safe_fixture(self):
        report = self.report("safe")
        self.assertEqual(report["event_count"], 9)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["suppressed"], [])

    def test_suspicious_fixture_correlates_and_recommends(self):
        report = self.report("suspicious")
        self.assertEqual(report["event_count"], 20)
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["group"], "asset:demo-web")
        self.assertEqual(finding["status"], "containment_review")
        self.assertEqual(finding["confidence"], 100)
        self.assertEqual({item["id"] for item in finding["signals"]}, set(defense.WEIGHTS))
        self.assertEqual(len(finding["evidence"]), 20)
        for signal in finding["signals"]:
            self.assertTrue(signal["why"])
            self.assertTrue(signal["event_ids"])
        actions = {item["action_id"]: item for item in finding["actions"]}
        self.assertEqual(set(actions), set(defense.ACTIONS))
        self.assertTrue(all(item["mode"] == "dry-run" and not item["approved"] for item in actions.values()))
        self.assertTrue(actions["isolate_asset"]["requires_manual_approval"])
        self.assertFalse(actions["preserve_evidence"]["eligible_for_approval"])

    def test_weak_indicators_only_observe_without_actions(self):
        report = self.report("weak")
        self.assertEqual(len(report["findings"]), 2)
        for finding in report["findings"]:
            self.assertEqual(finding["status"], "observe")
            self.assertEqual(finding["confidence"], 8)
            self.assertEqual([signal["id"] for signal in finding["signals"]], ["weak_user_agent"])
            self.assertEqual(finding["actions"], [])

    def test_scanner_scope_expiry_and_endpoint_not_suppressed(self):
        report = self.report("allowlist")
        self.assertEqual(len(report["suppressed"]), 8)
        self.assertEqual([item["event_id"] for item in report["suppressed"]], [f"scan-{i}" for i in range(1, 9)])
        self.assertEqual({item["group"]: item["status"] for item in report["findings"]},
                         {"asset:demo-web": "review", "asset:other-web": "observe"})
        self.assertEqual([signal["id"] for signal in report["findings"][0]["signals"]], ["web_shell_parent"])
        policy = copy.deepcopy(self.config)
        policy["approved_scanners"][0]["expires"] = "2026-11-25T10:00:05Z"
        self.assertEqual(len(defense.detect(self.fixture("allowlist"), policy, AS_OF)["suppressed"]), 0)
        policy["approved_scanners"][0]["expires"] = "2099-01-01T00:00:00Z"
        policy["approved_scanners"][0]["approved"] = False
        self.assertEqual(len(defense.detect(self.fixture("allowlist"), policy, AS_OF)["suppressed"]), 0)

    def test_web_burst_requires_volume_variation_and_same_source(self):
        events = [self.event(f"e{i}", variant=f"v{i}") for i in range(8)]
        self.assertEqual(defense.detect(events, self.config, AS_OF)["findings"][0]["status"], "review")
        repeated = [self.event(f"e{i}", variant="v0") for i in range(8)]
        self.assertEqual(defense.detect(repeated, self.config, AS_OF)["findings"], [])
        split = [self.event(f"e{i}", variant=f"v{i}", source_ref=f"client-{i % 2}") for i in range(8)]
        self.assertEqual(defense.detect(split, self.config, AS_OF)["findings"], [])
        missing = [self.event(f"e{i}", variant=f"v{i}") for i in range(8)]
        for event in missing:
            del event["source_ref"]
        self.assertEqual(defense.detect(missing, self.config, AS_OF)["findings"], [])

    def test_window_is_inclusive_and_uses_latest_relevant_window(self):
        events = [self.event(f"e{i}", variant=f"v{i}", timestamp=f"2026-11-25T10:00:{i:02}Z") for i in range(8)]
        events.append(self.event("later", variant="later", timestamp="2026-11-25T10:05:00Z"))
        report = defense.detect(events, self.config, AS_OF)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["window_end"], "2026-11-25T10:05:00.000000Z")
        events[-1]["timestamp"] = "2026-11-25T10:05:01Z"
        self.assertEqual(len(defense.detect(events, self.config, AS_OF)["findings"]), 1)
        for event in events:
            event["timestamp"] = "2026-11-25T10:00:00Z"
        self.assertEqual(defense.detect(events, self.config, AS_OF)["findings"][0]["status"], "review")

    def test_identity_failures_and_privilege_are_independent(self):
        events = [self.event(f"i{i}", source="identity", kind="sign_in_failure", actor="demo-user",
                             outcome="failure") for i in range(5)]
        report = defense.detect(events, self.config, AS_OF)
        self.assertEqual(report["findings"][0]["status"], "observe")
        events.append(self.event("i5", source="identity", kind="privilege_change", actor="demo-user", privileged=True))
        report = defense.detect(events, self.config, AS_OF)
        self.assertEqual(report["findings"][0]["status"], "containment_review")
        self.assertEqual(report["findings"][0]["confidence"], 70)

    def test_group_selection_and_order_independence(self):
        events = self.fixture("suspicious")
        self.assertEqual(defense.detect(events, self.config, AS_OF), defense.detect(list(reversed(events)), self.config, AS_OF))
        self.assertEqual(defense.group_key(self.event("id", campaign="case-1", actor="user")), "campaign:case-1")
        self.assertEqual(defense.group_key({"actor": "user", "source_ref": "client"}), "actor:user")

    def test_manual_approval_never_executes(self):
        report = self.report("suspicious")
        self.assertTrue(all(not action["approved"] for action in report["findings"][0]["actions"]))
        defense.approve(report, "asset:demo-web", ["isolate_asset", "restrict_egress"], "INC-123", "analyst")
        actions = {item["action_id"]: item for item in report["findings"][0]["actions"]}
        self.assertTrue(actions["isolate_asset"]["approved"])
        self.assertTrue(actions["restrict_egress"]["approved"])
        self.assertFalse(actions["disable_identity"]["approved"])
        self.assertEqual(actions["isolate_asset"]["ticket"], "INC-123")
        self.assertEqual(actions["isolate_asset"]["approver"], "analyst")
        self.assertTrue(all(item["mode"] == "dry-run" for item in actions.values()))
        self.assertIn("no action executed", report["execution_mode"])

    def test_invalid_approval_and_low_confidence_refused(self):
        report = self.report("suspicious")
        for group, action_ids, ticket, approver in [
            ("asset:wrong", ["isolate_asset"], "INC-1", "analyst"),
            ("asset:demo-web", ["bad"], "INC-1", "analyst"),
            ("asset:demo-web", ["preserve_evidence"], "INC-1", "analyst"),
            ("asset:demo-web", ["isolate_asset", "isolate_asset"], "INC-1", "analyst"),
            ("asset:demo-web", ["isolate_asset"], "", "analyst"),
        ]:
            with self.subTest(group=group, action_ids=action_ids), self.assertRaises(defense.DataError):
                defense.approve(report, group, action_ids, ticket, approver)
        with self.assertRaisesRegex(defense.DataError, "threshold"):
            defense.approve(self.report("allowlist"), "asset:demo-web", ["isolate_asset"], "INC-1", "analyst")

    def test_invalid_input_and_policy_are_explicit(self):
        with self.assertRaisesRegex(defense.DataError, "unsupported fields"):
            self.event(raw_headers="secret")
        with self.assertRaisesRegex(defense.DataError, "query-free"):
            self.event(path="/demo?raw=value")
        with self.assertRaisesRegex(defense.DataError, "timezone"):
            self.event(timestamp="2026-11-25T10:00:00")
        with self.assertRaisesRegex(defense.DataError, "correlation"):
            defense.normalized({"source": "web", "kind": "request", "timestamp": "2026-11-25T10:00:00Z", "event_id": "e"})
        with self.assertRaisesRegex(defense.DataError, "duplicate"):
            defense.decode('{"id":1,"id":2}')
        with self.assertRaisesRegex(defense.DataError, "non-finite"):
            defense.decode('{"id":NaN}')
        invalid = copy.deepcopy(self.config)
        invalid["review_threshold"] = invalid["containment_threshold"]
        with self.assertRaisesRegex(defense.DataError, "thresholds"):
            defense.policy(invalid)
        invalid = copy.deepcopy(self.config)
        invalid["weights"]["web_burst"] = True
        with self.assertRaisesRegex(defense.DataError, "integer"):
            defense.policy(invalid)

    def test_windows_names_and_sanitized_paths(self):
        event = self.event("win", source="endpoint", kind="process", parent=r"C:\Windows\System32\w3wp.exe",
                           process=r"C:\Windows\System32\cmd.exe")
        self.assertEqual(defense.signal(event), "web_shell_parent")
        event = self.event("config", source="endpoint", kind="file_read", path="C:/site/web.config")
        self.assertEqual(defense.signal(event), "credential_file_read")
        event = self.event("generic", source="endpoint", kind="file_read", path="C:/site/config")
        self.assertIsNone(defense.signal(event))
        event = self.event("explicit", source="endpoint", kind="file_read", path="C:/site/config", sensitive=True)
        self.assertEqual(defense.signal(event), "credential_file_read")

    def test_documentation_local_links_and_primary_citation(self):
        root = ROOT.parent
        docs = [root / "README.md"] + sorted(ROOT.glob("*.md"))
        for doc in docs:
            content = doc.read_text(encoding="utf-8")
            for target in re.findall(r"\[[^\]]*\]\(([^)\s]+)\)", content):
                parsed = urlsplit(target)
                if not parsed.scheme and not parsed.netloc and parsed.path:
                    self.assertTrue((doc.parent / unquote(parsed.path)).exists(), f"{doc.name}: {target}")
        primary = "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/"
        self.assertIn(primary, (ROOT / "README.md").read_text())

    def test_cli_exit_codes_stdin_and_reject_live(self):
        base = [sys.executable, str(ROOT / "defense.py")]
        for fixture, code in (("safe", 0), ("weak", 0), ("suspicious", 1), ("allowlist", 1)):
            with self.subTest(fixture=fixture):
                proc = subprocess.run(base + ["detect", "--as-of", "2026-11-25T12:00:00Z", "--input",
                                             str(ROOT / "fixtures" / f"{fixture}.jsonl")], capture_output=True, text=True)
                self.assertEqual(proc.returncode, code, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["schema_version"], 1)
        proc = subprocess.run(base + ["plan", "--input", "-", "--group", "asset:demo-web", "--approve", "isolate_asset",
                                      "--ticket", "INC-1", "--approver", "analyst", "--dry-run"],
                              input=(ROOT / "fixtures" / "suspicious.jsonl").read_text(), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["findings"][0]["actions"][3]["approved"])
        proc = subprocess.run(base + ["plan", "--input", "-", "--execute"], input="{}", capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unrecognized arguments", proc.stderr)
        proc = subprocess.run(base + ["detect", "--input", "-"], input="{", capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            proc = subprocess.run(base + ["detect", "--input", str(ROOT / "fixtures" / "safe.jsonl"), "--output", str(output)],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(output.read_text())["findings"], [])
            proc = subprocess.run(base + ["detect", "--input", str(output), "--output", str(output)],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("cannot overwrite", proc.stderr)

    def test_duplicate_ids_across_files_rejected(self):
        path = str(ROOT / "fixtures" / "safe.jsonl")
        with self.assertRaisesRegex(defense.DataError, "duplicate event_id"):
            defense.read_events([path, path])


if __name__ == "__main__":
    unittest.main()
