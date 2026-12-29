import copy
import csv
import io
import json
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import shadow_detector as detector


ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config" / "customer-config.json"
FIXTURES = ROOT / "fixtures"


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.config = detector.load_config(CONFIG)
        self.config["_now"] = detector.timestamp("2026-01-15T12:00:00Z")

    def run_event(self, event, config=None, override=None):
        config = self.config if config is None else config
        event = detector.parse_event(event, config, override, 1)
        summary = detector.empty_summary()
        return detector.analyze(event, config, config["_now"], summary), summary

    def event(self, host="api.openai.com", source="gateway", model=None, **kwargs):
        event = {"source": source, "host": host, **kwargs}
        if model is not None:
            event["model"] = model
        return event

    def test_baseline_and_privacy(self):
        summary, findings, suppressed = detector.read_events([str(FIXTURES / "baseline.jsonl")], self.config, None)
        self.assertEqual(findings, [])
        self.assertEqual(summary["total_events"], 7)
        self.assertEqual(summary["approved_endpoint_events"], 5)
        self.assertEqual(summary["approved_model_events"], 3)
        self.assertEqual(summary["llm_events_without_model"], 2)
        self.assertEqual(summary["dns_llm_events"], 1)
        self.assertEqual(len(suppressed), 2)
        self.assertNotIn("DO-NOT-EXPORT", json.dumps([summary, findings, suppressed]))

    def test_alerts_are_deterministic_and_distinguish_model_visibility(self):
        path = str(FIXTURES / "alerts.jsonl")
        first = detector.read_events([path], self.config, None)
        self.assertEqual(first, detector.read_events([path], self.config, None))
        summary, findings, _ = first
        self.assertEqual(summary["total_events"], 9)
        self.assertEqual(summary["skipped_ip_only"], 1)
        self.assertEqual(summary["llm_events_without_model"], 2)
        self.assertEqual(summary["by_rule"], {"UNAPPROVED_ENDPOINT": 5, "UNKNOWN_EXTERNAL_ENDPOINT": 0,
                                               "DENIED_MODEL": 2, "UNAPPROVED_MODEL": 3})
        self.assertEqual([(item["event_id"], item["rule_id"]) for item in findings],
                         [("alert-1", "UNAPPROVED_ENDPOINT"), ("alert-2", "UNAPPROVED_ENDPOINT"),
                          ("alert-3", "UNAPPROVED_MODEL"), ("alert-4", "DENIED_MODEL"),
                          ("alert-5", "UNAPPROVED_ENDPOINT"), ("alert-5", "DENIED_MODEL"),
                          ("alert-6", "UNAPPROVED_ENDPOINT"), ("alert-6", "UNAPPROVED_MODEL"),
                          ("alert-7", "UNAPPROVED_ENDPOINT"), ("alert-7", "UNAPPROVED_MODEL")])
        self.assertNotIn("DO-NOT-EXPORT", json.dumps(findings))

    def test_allowlist_is_scoped_and_expires(self):
        summary, findings, suppressed = detector.read_events([str(FIXTURES / "allowlist.jsonl")], self.config, None)
        self.assertEqual(summary["suppressed_findings"], 4)
        self.assertEqual([item["event_id"] for item in findings], ["allow-2", "allow-3", "allow-4"])
        self.assertEqual(suppressed[0]["allowlist_id"], "example-approved-pilot")
        self.assertEqual(suppressed[1]["allowlist_id"], "example-approved-pilot-model")
        self.assertEqual(summary["findings"], 3)
        self.config["_now"] = detector.timestamp("2030-01-01T00:00:00Z")
        summary, findings, suppressed = detector.read_events([str(FIXTURES / "allowlist.jsonl")], self.config, None)
        self.assertEqual(summary["suppressed_findings"], 0)
        self.assertEqual(summary["findings"], 7)

    def test_explicit_unknown_external_policy_and_internal_host(self):
        active, _ = self.run_event(self.event("random.example.net", "proxy"))
        self.assertEqual(active, ([], []))
        config = copy.deepcopy(self.config)
        config["flag_unknown_external_hosts"] = True
        active, _ = self.run_event(self.event("random.example.net", "proxy"), config)
        self.assertEqual(active[0][0]["rule_id"], "UNKNOWN_EXTERNAL_ENDPOINT")
        active, _ = self.run_event(self.event("portal.internal.example", "proxy"), config)
        self.assertEqual(active, ([], []))
        active, _ = self.run_event(self.event("random.example.net", model="observed-model"), config)
        self.assertEqual([item["rule_id"] for item in active[0]],
                         ["UNKNOWN_EXTERNAL_ENDPOINT", "UNAPPROVED_MODEL"])

    def test_dns_never_infers_model_even_from_explicit_field(self):
        active, summary = self.run_event(self.event(source="dns", model="unsafe-model"))
        self.assertEqual(active, ([], []))
        self.assertEqual(summary["llm_events_without_model"], 1)
        self.assertEqual(summary["model_visible_events"], 0)

    def test_field_mapping_override_and_url_host_agreement(self):
        config = copy.deepcopy(self.config)
        config["fields"]["source"] = "telemetry.kind"
        config["fields_by_source"] = {"gateway": {"host": "request.destination", "model": "request.model"}}
        active, _ = self.run_event({"telemetry": {"kind": "gateway"}, "request": {"destination": "api.openai.com:443",
                                 "model": "gpt-4o-mini"}}, config)
        self.assertEqual(active, ([], []))
        active, _ = self.run_event({"host": "api.openai.com"}, config, "proxy")
        self.assertEqual(active, ([], []))
        with self.assertRaisesRegex(ValueError, "disagree"):
            detector.parse_event({"telemetry": {"kind": "gateway"}, "request": {"destination": "api.openai.com"},
                                   "url": "https://api.groq.com/path"}, config, None, 1)

    def test_url_path_never_output_and_alias_applies(self):
        event = self.event("your-resource.openai.azure.com", "gateway",
                           url="https://your-resource.openai.azure.com/openai/deployments/my-mini-deployment/chat?token=DO-NOT-EXPORT")
        active, summary = self.run_event(event)
        self.assertEqual(active, ([], []))
        self.assertEqual(summary["approved_model_events"], 1)
        parsed = detector.parse_event(event, self.config, None, 1)
        self.assertEqual(parsed["path"], "/openai/deployments/my-mini-deployment/chat")
        self.assertEqual(detector.extract_model(parsed, self.config["approved_provider_endpoints"][2]), "gpt-4o-mini")
        self.assertNotIn("DO-NOT-EXPORT", json.dumps(detector.finding("UNAPPROVED_MODEL", parsed, None)))

    def test_wildcards_exact_matches_and_aws_false_positive(self):
        active, _ = self.run_event(self.event("s3.us-east-1.amazonaws.com", "proxy"))
        self.assertEqual(active, ([], []))
        active, _ = self.run_event(self.event("bedrock-runtime.us-east-1.amazonaws.com", "proxy"))
        self.assertEqual(active[0][0]["rule_id"], "UNAPPROVED_ENDPOINT")
        active, _ = self.run_event(self.event("child.claude.ai", "proxy"))
        self.assertEqual(active[0][0]["rule_id"], "UNAPPROVED_ENDPOINT")
        active, _ = self.run_event(self.event("evilclaude.ai", "proxy"))
        self.assertEqual(active, ([], []))

    def test_policy_fail_closed_and_per_provider_denied(self):
        config = copy.deepcopy(self.config)
        config["approved_provider_endpoints"][0]["allowed_models"] = []
        active, _ = self.run_event(self.event(model="new-model"), config)
        self.assertEqual(active[0][0]["rule_id"], "UNAPPROVED_MODEL")
        config["allow_unlisted_models"] = True
        active, _ = self.run_event(self.event(model="new-model"), config)
        self.assertEqual(active, ([], []))
        config["approved_provider_endpoints"][0]["denied_models"] = ["new-model"]
        active, _ = self.run_event(self.event(model="new-model"), config)
        self.assertEqual(active[0][0]["rule_id"], "DENIED_MODEL")

    def test_missing_destination_and_explicit_ip(self):
        active, summary = self.run_event({"source": "proxy"})
        self.assertEqual(active, ([], []))
        self.assertEqual(summary["skipped_no_destination"], 1)
        active, summary = self.run_event(self.event("192.0.2.10", "proxy"))
        self.assertEqual(active, ([], []))
        self.assertEqual(summary["skipped_ip_only"], 1)
        config = copy.deepcopy(self.config)
        config["known_llm_endpoints"].append({"provider": "Explicit IP", "hosts": ["192.0.2.10"]})
        active, _ = self.run_event(self.event("192.0.2.10", "proxy"), config)
        self.assertEqual(active[0][0]["rule_id"], "UNAPPROVED_ENDPOINT")

    def test_invalid_inputs_and_config(self):
        for event in ([], self.event(source="invalid"), self.event(host="https://api.openai.com"),
                      self.event(timestamp="2026-01-15T11:00:00"), self.event(model="bad model")):
            with self.subTest(event=event), self.assertRaises(ValueError):
                detector.parse_event(event, self.config, None, 1)
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config = json.loads(CONFIG.read_text())
            config["allowlist"][0]["expires_at"] = "2030-01-01"
            config_path.write_text(json.dumps(config))
            with self.assertRaisesRegex(detector.ConfigError, "timezone"):
                detector.load_config(config_path)

    def test_csv_escapes_formula_values(self):
        output = io.StringIO()
        detector.write_csv(output, [{"event_id": "=formula", "rule_id": "UNAPPROVED_ENDPOINT"}])
        row = next(csv.DictReader(io.StringIO(output.getvalue())))
        self.assertEqual(row["event_id"], "'=formula")

    def test_duplicate_keys_and_deep_json_are_rejected_without_raw_input(self):
        for raw, message in [
            ('{"source":"proxy","source":"dns","prompt":"DO-NOT-EXPORT"}', "duplicate JSON object key"),
            ('{"source":"proxy","nested":{"a":1,"a":2},"prompt":"DO-NOT-EXPORT"}', "duplicate JSON object key"),
            ('{"source":"proxy","nested":' + "[" * 1200 + "0" + "]" * 1200 + '}', "JSON nesting too deep"),
        ]:
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "bad.jsonl"
                path.write_text(raw)
                with self.assertRaisesRegex(detector.InputError, message) as raised:
                    detector.read_events([str(path)], self.config, None)
                self.assertNotIn("DO-NOT-EXPORT", str(raised.exception))
        self.assertEqual(detector.decode_json('{"value":"[escaped \\" quote and ] bracket"}'),
                         {"value": '[escaped " quote and ] bracket'})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text('{"organization":"one","organization":"two"}')
            with self.assertRaisesRegex(detector.ConfigError, "duplicate JSON object key"):
                detector.load_config(path)

    def test_record_limits_include_utf8_bytes_and_preserve_next_line(self):
        event = json.dumps(self.event(), separators=(",", ":"))
        padding = " " * (detector.MAX_EVENT_BYTES - len(event.encode()) - 1)
        valid = event + padding + "\n" + event + "\n"
        handle = io.StringIO(valid)
        summary = detector.empty_summary()
        self.assertEqual(list(detector.handle_events(handle, self.config, None, summary, [], [], 0)), [1, 2])
        self.assertEqual(summary["total_events"], 2)
        oversized = event + " " * (detector.MAX_EVENT_BYTES - len(event)) + "\n"
        with self.assertRaisesRegex(detector.InputError, "exceeds 65536 bytes"):
            list(detector.handle_events(io.StringIO(oversized), self.config, None, detector.empty_summary(), [], [], 0))
        multibyte = json.dumps({"source": "proxy", "padding": "é" * 33000}, ensure_ascii=False)
        with self.assertRaisesRegex(detector.InputError, "exceeds 65536 bytes"):
            list(detector.handle_events(io.StringIO(multibyte), self.config, None, detector.empty_summary(), [], [], 0))
        with self.assertRaisesRegex(ValueError, "invalid UTF-8"):
            detector.bounded_text("\udcff", 10, "JSONL record")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.json"
            path.write_text(" " * (detector.MAX_CONFIG_BYTES + 1))
            with self.assertRaisesRegex(detector.ConfigError, "exceeds 1048576 bytes"):
                detector.load_config(path)

    def test_invalid_utf8_is_redacted_and_explicit_invalid_source_is_not_overridden(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.jsonl"
            path.write_bytes(b'{"source":"proxy","prompt":"SECRET\xff"}\n')
            with self.assertRaisesRegex(detector.InputError, "invalid UTF-8") as raised:
                detector.read_events([str(path)], self.config, None)
            self.assertNotIn("SECRET", str(raised.exception))
            self.assertNotIn("0xff", str(raised.exception))
        with self.assertRaisesRegex(detector.InputError, "source must"):
            detector.parse_event({"source": 0, "host": "api.openai.com"}, self.config, "proxy", 1)

    def test_url_userinfo_and_wildcard_ip_rejected(self):
        with self.assertRaisesRegex(ValueError, "absolute http"):
            detector.parse_event(self.event(url="https://user:DO-NOT-EXPORT@api.openai.com/path"), self.config, None, 1)
        with self.assertRaisesRegex(ValueError, "IP literals cannot use wildcard"):
            detector.host_pattern("*.192.0.2.1")
        active, _ = self.run_event(self.event("aiplatform.googleapis.com", "proxy"))
        self.assertEqual(active, ([], []))

    def test_alias_collision_and_optional_path_capture(self):
        config = copy.deepcopy(self.config)
        provider = config["approved_provider_endpoints"][2]
        provider["model_aliases"]["ALIAS"] = "model-a"
        provider["model_aliases"]["alias"] = "model-b"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "collision.json"
            serializable = json.loads(CONFIG.read_text())
            serializable["approved_provider_endpoints"][2]["model_aliases"].update(provider["model_aliases"])
            path.write_text(json.dumps(serializable))
            with self.assertRaisesRegex(detector.ConfigError, "conflicting"):
                detector.load_config(path)
        provider["model_path_patterns"] = [re.compile(r"^/optional(?:/(?P<model>[^/]+))?$"),
                                           re.compile(r"^/fallback/(?P<model>[^/]+)")]
        parsed = detector.parse_event(self.event("your-resource.openai.azure.com", path="/optional"), config, None, 1)
        self.assertIsNone(detector.extract_model(parsed, provider))
        parsed["path"] = "/fallback/my-mini-deployment"
        self.assertEqual(detector.extract_model(parsed, provider), "gpt-4o-mini")

    def test_analysis_makes_no_network_calls(self):
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError("network prohibited")), \
                patch.object(socket, "socket", side_effect=AssertionError("network prohibited")), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            result = detector.main(["--as-of", "2026-01-15T12:00:00Z", "--input",
                                    str(FIXTURES / "alerts.jsonl")])
        self.assertEqual(result, 1)

    def test_documentation_links_and_json_examples_are_valid(self):
        for doc in ROOT.glob("*.md"):
            content = doc.read_text()
            for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", content):
                if "://" not in target and not target.startswith("#"):
                    self.assertTrue((doc.parent / target.split("#", 1)[0]).exists(), (doc.name, target))
            for block in re.findall(r"```json\n(.*?)\n```", content, re.DOTALL):
                parsed = json.loads(block)
                if doc.name == "README.md":
                    event = detector.parse_event(parsed, self.config, None, 1)
                    self.assertEqual(event["model"], "gpt-4o-mini")
                elif doc.name == "CUSTOMER-INPUTS.md":
                    policy = json.loads(CONFIG.read_text())
                    policy["allowlist"] = [parsed]
                    with tempfile.TemporaryDirectory() as directory:
                        path = Path(directory) / "policy.json"
                        path.write_text(json.dumps(policy))
                        loaded = detector.load_config(path)
                    self.assertEqual(loaded["allowlist"][0]["id"], parsed["id"])

    def test_cli_exit_codes_and_output(self):
        def run(*args, stdin=None):
            return subprocess.run([sys.executable, str(ROOT / "shadow_detector.py"), *args],
                                  text=True, input=stdin, capture_output=True, check=False)
        baseline = run("--as-of", "2026-01-15T12:00:00Z", "--input", str(FIXTURES / "baseline.jsonl"))
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        self.assertEqual(json.loads(baseline.stdout)["summary"]["suppressed_findings"], 2)
        alerts = run("--as-of", "2026-01-15T12:00:00Z", "--input", str(FIXTURES / "alerts.jsonl"))
        self.assertEqual(alerts.returncode, 1, alerts.stderr)
        self.assertEqual(json.loads(alerts.stdout)["summary"]["findings"], 10)
        invalid = run("--input", "-", stdin="{invalid json\n")
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("invalid JSON", invalid.stderr)
        self.assertEqual(invalid.stdout, "")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "findings.csv"
            result = run("--input", str(FIXTURES / "alerts.jsonl"), "--format", "csv", "--output", str(output))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout, "")
            with output.open() as handle:
                self.assertEqual(len(list(csv.DictReader(handle))), 10)

    def test_cli_rejects_malformed_and_oversized_without_partial_output(self):
        def run(*args, stdin=None):
            return subprocess.run([sys.executable, str(ROOT / "shadow_detector.py"), *args],
                                  text=True, input=stdin, capture_output=True, check=False)
        valid = json.dumps(self.event("api.groq.com")) + "\n"
        for invalid, message in [("{invalid JSON\n", "invalid JSON"),
                                 ('{"source":"proxy","source":"dns"}\n', "duplicate JSON object key"),
                                 (" " * (detector.MAX_EVENT_BYTES + 1) + "\n", "exceeds 65536 bytes")]:
            result = run("--input", "-", stdin=valid + invalid)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertIn(message, result.stderr)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "same.jsonl"
            path.write_text(valid)
            result = run("--input", str(path), "--output", str(path))
            self.assertEqual(result.returncode, 2)
            self.assertEqual(path.read_text(), valid)


if __name__ == "__main__":
    unittest.main()
