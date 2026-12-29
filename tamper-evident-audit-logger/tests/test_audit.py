import copy
import concurrent.futures
import hashlib
import hmac
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from audit_logger import AuditError, AuditIOError, AuditIntegrityError, AuditLogger, Policy, VerificationError
from audit_logger.logger import GENESIS, REDACTED, canonical, hash_record


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.log = self.base / "audit.jsonl"
        self.policy = copy.deepcopy(Policy.load().data)
        self.policy["signing"]["enabled"] = False

    def tearDown(self):
        self.tmp.cleanup()

    def logger(self, **kwargs):
        return AuditLogger(self.log, policy=self.policy, **kwargs)

    def event(self, logger=None, **kwargs):
        values = {"agent": "agent", "session_id": "session", "tool": "lookup"}
        values.update(kwargs)
        return (logger or self.logger()).record(**values)

    def lines(self):
        return self.log.read_text().splitlines()

    def write_lines(self, lines):
        self.log.write_text("\n".join(lines) + ("\n" if lines else ""))

    def test_chain_genesis_sequence_canonical_and_private_permissions(self):
        logger = self.logger()
        first = self.event(logger, event_id="e1")
        second = self.event(logger, event_id="e2")
        self.assertEqual(first["previous_hash"], GENESIS)
        self.assertEqual(first["sequence"], 1)
        self.assertEqual(second["previous_hash"], first["hash"])
        self.assertEqual(second["sequence"], 2)
        self.assertEqual(first["hash"], hash_record(first))
        self.assertEqual(self.lines()[0], canonical(first))
        self.assertEqual(stat.S_IMODE(self.log.stat().st_mode), 0o600)
        self.assertTrue(logger.verify()["valid"])
        self.assertIn("No trusted checkpoint", logger.verify()["warnings"][0])

    def test_signed_chain_and_wrong_key_fail(self):
        key = b"synthetic-key-that-is-long-enough"
        logger = self.logger(key=key)
        first = self.event(logger)
        self.assertEqual(first["signature"], hmac.new(key, first["hash"].encode(), hashlib.sha256).hexdigest())
        self.assertTrue(self.logger(key=key).verify()["signed"])
        with self.assertRaises(VerificationError):
            self.logger(key=b"another-synthetic-key-long-enough").verify()
        with self.assertRaisesRegex(AuditError, "requires its HMAC key"):
            self.logger().verify()
        with self.assertRaises(VerificationError):
            self._unsigned_signature_check()

    def _unsigned_signature_check(self):
        lines = self.lines()
        data = json.loads(lines[0])
        del data["signature"]
        data["hash"] = hash_record(data)
        self.write_lines([canonical(data)])
        return self.logger(key=b"synthetic-key-that-is-long-enough").verify()

    def test_redaction_recursive_mandatory_and_text(self):
        event = self.event(requested_arguments={
            "nested": [{"API-Key": "raw-key", "password": "raw-password", "email": "person@example.test",
                        "items": {"token": "raw-token", "normal": "keep"}}],
            "text": "Bearer abcdefghijkl and email person@example.test", "count": 2})
        raw = self.log.read_text()
        for secret in ("raw-key", "raw-password", "raw-token", "person@example.test", "abcdefghijkl"):
            self.assertNotIn(secret, raw)
        self.assertEqual(event["requested_arguments"]["nested"][0]["API-Key"], REDACTED)
        self.assertEqual(event["requested_arguments"]["nested"][0]["items"]["normal"], "keep")
        self.assertEqual(event["requested_arguments"]["count"], 2)

    def test_custom_redaction_and_capture_results(self):
        self.policy["redact_fields"] = ["private_*"]
        self.policy["capture_results"] = False
        event = self.event(requested_arguments={"private_note": "hide"}, result={"password": "still-hidden"})
        self.assertEqual(event["requested_arguments"]["private_note"], REDACTED)
        self.assertNotIn("result", event)
        self.assertEqual(self.event(requested_arguments={"password": "mandatory"})["requested_arguments"]["password"], REDACTED)

    def test_run_tool_allow_deny_review_and_failure(self):
        logger = self.logger()
        calls = []
        allowed = logger.run_tool("lookup", lambda args: calls.append(args) or {"ok": True},
                                  agent="agent", session_id="session", decision="allow", reason="approved",
                                  arguments={"x": 1}, executed_arguments={"x": 2}, correlation_id="allow")
        self.assertEqual(calls, [{"x": 2}])
        self.assertTrue(allowed["executed"])
        for decision in ("deny", "review"):
            result = logger.run_tool("delete", lambda args: calls.append(args), agent="agent", session_id="session",
                                     decision=decision, reason="policy", arguments={"id": 1}, correlation_id=decision)
            self.assertFalse(result["executed"])
        def failure(args):
            raise RuntimeError("raw credential Bearer abcdefghijkl")
        with self.assertRaises(RuntimeError):
            logger.run_tool("lookup", failure, agent="agent", session_id="session", decision="allow",
                            reason="approved", correlation_id="failure")
        events = [json.loads(line) for line in self.lines()]
        self.assertEqual(len(events), 12)
        self.assertEqual([x["phase"] for x in events[:3]], ["decision", "attempt", "outcome"])
        self.assertFalse(events[1]["executed"])
        self.assertTrue(events[1]["execution_authorized"])
        self.assertTrue(events[2]["executed"])
        self.assertEqual(events[5]["outcome"], "not_executed")
        self.assertEqual(events[8]["outcome"], "not_executed")
        self.assertEqual(events[11]["outcome"], "failure")
        self.assertEqual(events[11]["error"]["type"], "RuntimeError")
        self.assertNotIn("abcdefghijkl", self.log.read_text())
        self.assertEqual(calls, [{"x": 2}])

    def test_fail_closed_before_tool_and_outcome_failure(self):
        logger = self.logger()
        called = []
        with mock.patch("audit_logger.logger.os.fsync", side_effect=OSError("disk failed")):
            with self.assertRaises(AuditIOError):
                logger.run_tool("lookup", lambda args: called.append(args), agent="a", session_id="s",
                                decision="allow", reason="approved")
        self.assertEqual(called, [])
        logger = self.logger()
        self.event(logger)
        original = logger.record
        def fail_outcome(**kwargs):
            if kwargs.get("phase") == "outcome":
                raise AuditIOError("outcome failure")
            return original(**kwargs)
        with mock.patch.object(logger, "record", side_effect=fail_outcome):
            with self.assertRaises(AuditIOError):
                logger.run_tool("lookup", lambda args: called.append(args), agent="a", session_id="s",
                                decision="allow", reason="approved")
        self.assertEqual(called, [{}])

    def test_checkpoint_detects_tail_truncation_and_insertion(self):
        logger = self.logger()
        self.event(logger, event_id="e1")
        self.event(logger, event_id="e2")
        checkpoint = logger.checkpoint()
        lines = self.lines()
        self.write_lines(lines[:1])
        with self.assertRaisesRegex(VerificationError, "missing"):
            logger.verify(checkpoint)
        self.write_lines(lines)
        self.assertTrue(logger.verify(checkpoint)["valid"])
        self.event(logger, event_id="e3")
        with self.assertRaisesRegex(VerificationError, "head differs"):
            logger.verify(checkpoint)
        self.assertTrue(logger.verify(checkpoint, allow_growth=True)["valid"])

    def test_tampering_reordering_duplicate_insertion_and_deletion(self):
        logger = self.logger()
        for event_id in ("a", "b", "c"):
            self.event(logger, event_id=event_id)
        lines = self.lines()
        checkpoint = logger.checkpoint()
        changed = json.loads(lines[1]); changed["tool"] = "changed"
        inserted = dict(json.loads(lines[0]), event_id="inserted", sequence=2)
        inserted["hash"] = hash_record(inserted)
        cases = ([lines[0], canonical(changed), lines[2]], [lines[1], lines[0], lines[2]],
                 [lines[0], lines[0], lines[2]], [lines[0], lines[2]], [lines[0], lines[1], "", lines[2]],
                 [lines[0], lines[1], lines[2][:-2]], [lines[0], canonical(inserted), lines[1], lines[2]])
        for case in cases:
            with self.subTest(case=case):
                self.write_lines(case)
                with self.assertRaises(VerificationError):
                    logger.verify(checkpoint)
        self.write_lines(lines)
        self.assertTrue(logger.verify(checkpoint)["valid"])
        self.log.write_bytes(self.log.read_bytes()[:-1])
        with self.assertRaisesRegex(VerificationError, "missing newline"):
            logger.verify(checkpoint)
        self.log.unlink()
        with self.assertRaisesRegex(VerificationError, "missing"):
            logger.verify(checkpoint)

    def test_concurrent_writers_are_serialized(self):
        logger = self.logger()
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(lambda index: self.event(logger, event_id=f"event-{index}"), range(18)))
        records = [json.loads(line) for line in self.lines()]
        self.assertEqual([r["sequence"] for r in records], list(range(1, 19)))
        self.assertEqual(len({r["event_id"] for r in records}), 18)
        self.assertTrue(logger.verify()["valid"])

    def test_partial_write_rolls_back_before_tool(self):
        logger = self.logger()
        self.event(logger, event_id="prior")
        original = os.write
        def partial(fd, data):
            original(fd, data[:5])
            raise OSError("synthetic partial write")
        with mock.patch("audit_logger.logger.os.write", side_effect=partial):
            with self.assertRaises(AuditIOError):
                self.event(logger, event_id="failed")
        self.assertEqual(len(self.lines()), 1)
        self.assertTrue(logger.verify()["valid"])

    def test_recomputed_chain_still_detected_by_checkpoint(self):
        logger = self.logger()
        self.event(logger, event_id="a")
        self.event(logger, event_id="b")
        checkpoint = logger.checkpoint()
        lines = [json.loads(line) for line in self.lines()]
        lines[0]["tool"] = "attacker"
        lines[0]["hash"] = hash_record(lines[0])
        lines[1]["previous_hash"] = lines[0]["hash"]
        lines[1]["hash"] = hash_record(lines[1])
        self.write_lines([canonical(item) for item in lines])
        self.assertTrue(logger.verify()["valid"])
        with self.assertRaisesRegex(VerificationError, "checkpoint"):
            logger.verify(checkpoint)

    def test_invalid_policy_and_invalid_record(self):
        for field, value in (("schema_version", True), ("file_mode", "0777"), ("max_depth", 0),
                             ("redact_fields", "password"), ("capture_results", "yes")):
            policy = copy.deepcopy(self.policy); policy[field] = value
            with self.subTest(field=field), self.assertRaises(AuditError):
                AuditLogger(self.log, policy=policy)
        logger = self.logger()
        with self.assertRaises(AuditError):
            self.event(logger, requested_arguments={"bad": float("nan")})
        with self.assertRaises(AuditError):
            self.event(logger, requested_arguments={1: "bad"})
        with self.assertRaises(AuditError):
            self.event(logger, phase=[])

    def test_checkpoint_refuses_overwrite_and_signed_key_config(self):
        logger = self.logger()
        self.event(logger)
        output = self.base / "checkpoint.json"
        logger.checkpoint(output)
        with self.assertRaises(AuditError):
            logger.checkpoint(output)
        logger.checkpoint(output, force=True)
        self.assertEqual(json.loads(output.read_text())["sequence"], 1)
        self.policy["signing"]["enabled"] = True
        with self.assertRaisesRegex(AuditError, "not set"):
            self.logger()
        with mock.patch.dict(os.environ, {"AUDIT_LOG_HMAC_KEY": "synthetic-key-that-is-long-enough"}):
            self.assertIsNotNone(self.logger().key)

    def test_key_file_and_cli_record_input(self):
        key = self.base / "key.txt"
        key.write_bytes(b"synthetic-key-that-is-long-enough\n")
        key.chmod(0o600)
        signed = self.logger(key_file=key)
        event = self.event(signed)
        self.assertIn("signature", event)
        self.assertTrue(self.logger(key_file=key).verify()["signed"])
        command = [sys.executable, "-m", "audit_logger"]
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        data = {"agent": "a", "session_id": "s", "tool": "lookup", "arguments": {"token": "synthetic-key"}}
        result = subprocess.run(command + ["record", "--log", str(self.log), "--key-file", str(key), "--input", "-"],
                                cwd=ROOT, env=env, input=json.dumps(data), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["requested_arguments"]["token"], REDACTED)
        self.assertTrue(self.logger(key_file=key).verify()["signed"])

    def test_cli_demo_verify_checkpoint_and_operational_exit(self):
        command = [sys.executable, "-m", "audit_logger"]
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        demo = subprocess.run(command + ["demo", "--log", str(self.log)], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(demo.returncode, 0, demo.stderr)
        self.assertTrue(json.loads(demo.stdout)["failure_audited"])
        checkpoint = self.base / "checkpoint.json"
        head = subprocess.run(command + ["checkpoint", "--log", str(self.log), "--output", str(checkpoint)], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(head.returncode, 0, head.stderr)
        verify = subprocess.run(command + ["verify", "--log", str(self.log), "--checkpoint", str(checkpoint)], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertTrue(json.loads(verify.stdout)["valid"])
        self.write_lines(self.lines()[:-1])
        tamper = subprocess.run(command + ["verify", "--log", str(self.log), "--checkpoint", str(checkpoint)], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(tamper.returncode, 1)
        missing = subprocess.run(command + ["verify", "--log", str(self.base / "missing")], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(missing.returncode, 2)

    def test_fixture_and_root_documentation_links(self):
        import re
        events = json.loads((ROOT / "fixtures/events.json").read_text())
        logger = self.logger()
        for event in events:
            logger.record(**event)
        self.assertEqual(len(self.lines()), 3)
        self.assertNotIn("synthetic-key", self.log.read_text())
        for doc in (ROOT / "README.md", ROOT / "CUSTOMER-INPUTS.md", ROOT / "LINKEDIN.md", ROOT.parent / "README.md"):
            for link in re.findall(r"\[[^\]]+\]\(([^)]+)\)", doc.read_text()):
                if "://" not in link and not link.startswith("#"):
                    self.assertTrue((doc.parent / link.split("#")[0]).exists(), link)


if __name__ == "__main__":
    unittest.main()
