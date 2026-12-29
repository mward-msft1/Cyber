import copy
import datetime
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("gate", ROOT / "gate.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)
POLICY = gate.parse_policy(ROOT / "policy.json")


def closed(properties=None):
    return {"type": "object", "properties": properties or {}, "additionalProperties": False}


def manifest(name="search_issues", schema=None, scopes=None):
    return {"scopes": ["repo:read"] if scopes is None else scopes,
            "tools": [{"name": name, "inputSchema": closed() if schema is None else schema}]}


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        self.policy = copy.deepcopy(POLICY)
        self.policy["exceptions"] = []

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, document):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(document) if not isinstance(document, str) else document, encoding="utf-8")
        return target

    def result(self, document, path="agent.json"):
        self.write(path, document)
        return gate.scan(self.repo, [path], None, self.policy, datetime.date(2026, 1, 1))

    def rules(self, result):
        return {item["rule"] for item in result["findings"]}

    def git(self, *args):
        result = subprocess.run(["git", "-C", str(self.repo), *args], capture_output=True, text=True, check=True)
        return result.stdout.strip()

    def test_safe_examples_json_and_yaml(self):
        result = gate.scan(ROOT, ["examples/safe-agent.json", "examples/safe-agent.yaml"], None, self.policy)
        self.assertEqual(result["findings"], [])
        self.assertEqual(len(result["scanned"]), 2)

    def test_unsafe_examples(self):
        result = gate.scan(ROOT, ["examples/unsafe-agent.json", "examples/unsafe-agent.yaml"], None, self.policy)
        self.assertTrue({"SCOPE_WILDCARD", "TOOL_WILDCARD", "SENSITIVE_TOOL", "DANGEROUS_PERMISSION",
                         "SCHEMA_UNCONSTRAINED", "SHELL_INPUT", "NETWORK_INPUT", "SCHEMA_MISSING"} <= self.rules(result))

    def test_unknown_tool_scope_and_sensitive_action(self):
        data = manifest("unknown_tool", scopes=["unknown:read", "admin"])
        data["tools"][0]["action"] = "delete"
        self.assertTrue({"TOOL_NOT_APPROVED", "SCOPE_NOT_APPROVED", "DANGEROUS_PERMISSION", "SENSITIVE_TOOL"} <= self.rules(self.result(data)))

    def test_wildcards_and_disabled_permission(self):
        result = self.result({"tools": ["*"], "scopes": ["repo:*"], "permissions": {"admin": False}})
        self.assertTrue({"TOOL_WILDCARD", "SCOPE_WILDCARD"} <= self.rules(result))
        self.assertNotIn("DANGEROUS_PERMISSION", self.rules(result))

    def test_closed_nested_objects_and_arrays(self):
        schema = closed({"values": {"type": "array", "items": closed({"id": {"type": "string"}})}})
        self.assertEqual(self.result(manifest(schema=schema))["findings"], [])
        schema["properties"]["values"]["items"]["additionalProperties"] = True
        self.assertIn("SCHEMA_UNCONSTRAINED", self.rules(self.result(manifest(schema=schema))))

    def test_empty_and_typed_open_objects(self):
        for additional in (True, {}, {"type": "string"}):
            with self.subTest(additional=additional):
                result = self.result(manifest(schema={"type": "object", "additionalProperties": additional}))
                self.assertIn("SCHEMA_UNCONSTRAINED", self.rules(result))
        self.assertEqual(self.result(manifest(schema=closed()))["findings"], [])
        self.assertEqual(self.result(manifest(schema=False))["findings"], [])

    def test_missing_schema_and_external_local_references(self):
        self.assertIn("SCHEMA_MISSING", self.rules(self.result({"tools": [{"name": "search_issues"}]})))
        data = manifest(schema={"$ref": "#/$defs/closed"})
        data["$defs"] = {"closed": closed()}
        self.assertEqual(self.result(data)["findings"], [])
        data["tools"][0]["inputSchema"] = {"$ref": "https://example.org/schema"}
        self.assertIn("SCHEMA_REFERENCE_UNRESOLVED", self.rules(self.result(data)))
        data["tools"][0]["inputSchema"] = {"$ref": "#/$defs/missing"}
        self.assertIn("SCHEMA_REFERENCE_UNRESOLVED", self.rules(self.result(data)))
        data["$defs"]["closed"] = {"$ref": "#/$defs/closed"}
        data["tools"][0]["inputSchema"] = {"$ref": "#/$defs/closed"}
        self.assertIn("SCHEMA_REFERENCE_UNRESOLVED", self.rules(self.result(data)))

    def test_shell_constraints(self):
        for schema in ({"type": "string"}, {"enum": ["status", "echo $X"]}, {"const": "rm -rf /"}):
            with self.subTest(schema=schema):
                self.assertIn("SHELL_INPUT", self.rules(self.result(manifest(schema=closed({"command": schema})))))
        for schema in ({"enum": ["status", "list"]}, {"const": "status"}, {"pattern": "^status$"}):
            with self.subTest(schema=schema):
                self.assertNotIn("SHELL_INPUT", self.rules(self.result(manifest(schema=closed({"command": schema})))))

    def test_url_constraints_and_host_confusion(self):
        for schema in ({"type": "string", "format": "uri"}, {"const": "https://api.example.com.evil/"},
                       {"const": "https://api.example.com@evil.test/"}, {"pattern": "^https://api\\.example\\.com.evil/"},
                       {"pattern": "^https://api\\.example\\.com(?:/|\\b)"},
                       {"pattern": "^https://api\\.example\\.com/|https://evil.test/"},
                       {"pattern": "^https://api\\.example\\.com/["}):
            with self.subTest(schema=schema):
                self.assertIn("NETWORK_INPUT", self.rules(self.result(manifest(schema=closed({"url": schema})))))
        for schema in ({"const": "https://api.example.com/a"}, {"enum": ["https://api.example.com"]},
                       {"pattern": "^https://api\\.example\\.com/"},
                       {"pattern": "^https://api\\.example\\.com(?=/|$)"},
                       {"pattern": "^https://api\\.example\\.com/(?:safe|other)"},
                       {"anyOf": [{"pattern": "^https://api\\.example\\.com/"}, {"type": "null"}]}):
            with self.subTest(schema=schema):
                self.assertNotIn("NETWORK_INPUT", self.rules(self.result(manifest(schema=closed({"url": schema})))))

    def test_local_field_references_and_external_siblings(self):
        data = manifest(schema=closed({"url": {"$ref": "#/$defs/hosts/0"}, "command": {"$ref": "#/$defs/fixed"}}))
        data["$defs"] = {"hosts": [{"type": "string", "pattern": "^https://api\\.example\\.com/"}], "fixed": {"const": "status"}}
        self.assertEqual(self.result(data)["findings"], [])
        data["tools"][0]["inputSchema"]["properties"]["url"] = {"$ref": "https://evil.test/schema", "type": "string"}
        self.assertIn("SCHEMA_REFERENCE_UNRESOLVED", self.rules(self.result(data)))
        data["tools"][0]["inputSchema"] = {"$ref": "https://evil.test/schema", "properties": {"cmd": {"type": "string"}}}
        self.assertTrue({"SHELL_INPUT", "SCHEMA_REFERENCE_UNRESOLVED"} <= self.rules(self.result(data)))

    def test_object_type_union_invalid_types_and_standalone_tool(self):
        data = manifest(schema={"type": ["object", "null"]})
        self.assertIn("SCHEMA_UNCONSTRAINED", self.rules(self.result(data)))
        data = manifest(schema={"type": ["object", {}]})
        self.assertIn("SCHEMA_UNCONSTRAINED", self.rules(self.result(data)))
        data = {"name": "shell", "inputSchema": closed({"command": {"type": "string"}}), "type": []}
        self.assertTrue({"SENSITIVE_TOOL", "SHELL_INPUT"} <= self.rules(self.result(data, "generic.json")))

    def test_permission_mapping_nested_targets(self):
        data = {"permissions": {"repo": {"read": True, "write": True}, "admin": True, "disabled": False}}
        result = self.result(data)
        self.assertTrue({"DANGEROUS_PERMISSION", "SCOPE_NOT_APPROVED"} <= self.rules(result))
        self.assertTrue(any(item["target"] == "permissions.admin" for item in result["findings"]))
        self.assertTrue(any(item["target"] == "permissions.repo.write" and item["message"].find("repo:write") >= 0 for item in result["findings"]))
        self.assertFalse(any("disabled" in item["target"] for item in result["findings"]))

    def test_boolean_tool_mapping(self):
        data = {"tools": {"search_issues": True, "shell": False}}
        self.assertEqual(self.result(data)["findings"], [])

    def test_invalid_policy_types_and_duplicates(self):
        for invalid in ({"version": True}, {"fail_on": []}, {"approved_url_hosts": ["api.example.com\n"]}):
            with self.subTest(invalid=invalid):
                policy = copy.deepcopy(self.policy)
                policy.update(invalid)
                with self.assertRaises(gate.GateError):
                    gate.parse_policy(self.write("policy.json", policy))
        path = self.write("policy.json", '{"version": 1, "version": 1}')
        with self.assertRaisesRegex(gate.GateError, "duplicate key"):
            gate.parse_policy(path)

    def test_pattern_property_names(self):
        data = manifest(schema={"type": "object", "additionalProperties": False, "patternProperties": {"^command$": {"type": "string"}}})
        self.assertIn("SHELL_INPUT", self.rules(self.result(data)))

    def test_symlink_ancestor_not_followed(self):
        (self.repo / "real").mkdir()
        self.write("real/agent.json", manifest())
        (self.repo / "link").symlink_to(self.repo / "real", target_is_directory=True)
        result = gate.scan(self.repo, ["link/agent.json"], None, self.policy)
        self.assertEqual(result["scanned"], [])
        self.assertIn("Symlink ancestor skipped", result["warnings"][0])

    def test_top_level_remote_tool_endpoint(self):
        data = manifest("lookup_ticket")
        data["tools"][0]["url"] = "https://api.example.com/a"
        self.assertNotIn("NETWORK_INPUT", self.rules(self.result(data)))
        data["tools"][0]["url"] = "http://api.example.com/a"
        self.assertIn("NETWORK_INPUT", self.rules(self.result(data)))

    def test_nested_agent_mapping_and_openai_wrapper(self):
        data = {"agents": {"triage": {"scopes": ["issues:read"], "tools": ["search_issues"]}},
                "tools": [{"type": "function", "function": {"name": "search_issues", "parameters": closed()}}]}
        self.assertEqual(self.result(data)["findings"], [])

    def test_yaml_indentless_sequences_comments_and_flow_maps(self):
        yaml = """---
agents:
- name: support # a comment
  scopes:
  - tickets:read
  tools:
  - name: lookup_ticket
    inputSchema: {type: object, additionalProperties: false}
"""
        self.assertEqual(self.result(yaml, "agent.yaml")["findings"], [])
        self.assertEqual(gate.parse_yaml("value: 'it''s fine'\n"), {"value": "it's fine"})
        for text in ("tools:\n  - name: x\n---\nother: y", "tools: &anchor [x]", "tools:\n\t- x"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                gate.parse_yaml(text)

    def test_exceptions_owner_expiry_scope_and_suppressed_output(self):
        entry = {"id": "X", "rule": "TOOL_NOT_APPROVED", "path": "agents/*.json", "target": "tools.unknown",
                 "owner": "security@example.test", "expires": "2026-01-01", "reason": "triage"}
        self.policy["exceptions"] = [entry]
        data = manifest("unknown")
        result = self.result(data, "agents/a.json")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["suppressed"][0]["exception"], "X")
        self.assertEqual(self.result(data, "agents/b.json")["suppressed"][0]["owner"], "security@example.test")
        self.assertEqual(gate.scan(self.repo, ["agents/a.json"], None, self.policy, datetime.date(2026, 1, 2))["findings"][0]["rule"], "TOOL_NOT_APPROVED")
        self.assertIn("Expired exception X", gate.scan(self.repo, ["agents/a.json"], None, self.policy, datetime.date(2026, 1, 2))["warnings"][0])
        self.assertIn("::notice file=agents/a.json,line=1,title=SUPPRESSED::", gate.render(result, "github"))
        entry["target"] = "tools.other"
        self.assertIn("TOOL_NOT_APPROVED", self.rules(self.result(data, "agents/a.json")))

    def test_invalid_policy_fails(self):
        for invalid in ({"version": 2}, {"exceptions": [{"id": "bad"}]}, {"severity": {"FAKE": "high"}},
                        {"severity": {"SHELL_INPUT": []}}, {"approved_url_hosts": ["https://bad"]}):
            with self.subTest(invalid=invalid):
                policy = copy.deepcopy(self.policy)
                policy.update(invalid)
                target = self.write("policy.json", policy)
                with self.assertRaises(gate.GateError):
                    gate.parse_policy(target)

    def test_unrecognized_and_explicit_invalid_files(self):
        self.write("generic.yaml", "items:\n  - thing\n")
        self.write("broken.yaml", "unsupported: [broken\n")
        result = gate.scan(self.repo, ["."], None, self.policy)
        self.assertEqual(result["scanned"], [])
        self.assertEqual(len(result["warnings"]), 1)
        with self.assertRaises(gate.GateError):
            gate.scan(self.repo, ["broken.yaml"], None, self.policy)
        self.write("broken-agent.yaml", "tools: [broken\n")
        with self.assertRaises(gate.GateError):
            gate.scan(self.repo, ["."], None, self.policy)

    def test_symlink_not_followed(self):
        self.write("agent.json", manifest())
        (self.repo / "linked-agent.json").symlink_to(self.repo / "agent.json")
        result = gate.scan(self.repo, ["linked-agent.json"], None, self.policy)
        self.assertEqual(result["scanned"], [])
        self.assertIn("Symlink skipped", result["warnings"][0])

    def test_pr_base_changed_files_only_and_renames(self):
        self.git("init", "-q")
        self.git("config", "user.email", "gate@example.test")
        self.git("config", "user.name", "Gate")
        self.write("agent.json", manifest())
        self.write("old-agent.json", manifest())
        self.write("stable-agent.json", manifest())
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        base = self.git("rev-parse", "HEAD")
        self.assertEqual(gate.scan(self.repo, [], base, self.policy)["scanned"], [])
        self.write("agent.json", manifest("shell"))
        self.git("mv", "old-agent.json", "renamed-agent.json")
        self.write("new-agent.json", manifest())
        self.git("add", ".")
        self.git("commit", "-qm", "change")
        result = gate.scan(self.repo, [], base, self.policy)
        self.assertEqual(result["scanned"], ["agent.json", "new-agent.json", "renamed-agent.json"])
        self.assertIn("SENSITIVE_TOOL", self.rules(result))
        self.assertEqual(gate.scan(self.repo, ["stable-agent.json"], base, self.policy)["scanned"],
                         ["agent.json", "new-agent.json", "renamed-agent.json", "stable-agent.json"])
        with self.assertRaises(gate.GateError):
            gate.scan(self.repo, [], "missing-base", self.policy)

    def test_cli_exit_codes_json_and_github(self):
        self.write("safe-agent.json", manifest())
        self.write("unsafe-agent.json", manifest("shell"))
        command = [sys.executable, str(ROOT / "gate.py"), "--repo", str(self.repo)]
        safe = subprocess.run(command + ["--format", "json", "safe-agent.json"], capture_output=True, text=True)
        self.assertEqual(safe.returncode, 0, safe.stderr)
        self.assertFalse(json.loads(safe.stdout)["failed"])
        unsafe = subprocess.run(command + ["--format", "json", "unsafe-agent.json"], capture_output=True, text=True)
        self.assertEqual(unsafe.returncode, 1, unsafe.stderr)
        self.assertTrue(json.loads(unsafe.stdout)["failed"])
        warning = subprocess.run(command + ["--fail-on", "none", "unsafe-agent.json"], capture_output=True, text=True)
        self.assertEqual(warning.returncode, 0, warning.stderr)
        missing = subprocess.run(command + ["--format", "json", "missing-agent.json"], capture_output=True, text=True)
        self.assertEqual(missing.returncode, 2)
        self.assertIn("error", json.loads(missing.stdout))
        self.write("invalid-agent.yaml", "tools: [broken\n")
        invalid = subprocess.run(command + ["--fail-on", "none", "--format", "json", "invalid-agent.yaml"], capture_output=True, text=True)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("invalid manifest", json.loads(invalid.stdout)["error"])
        github = subprocess.run(command + ["--format", "github", "unsafe-agent.json"], capture_output=True, text=True)
        self.assertEqual(github.returncode, 1)
        self.assertIn("::error file=unsafe-agent.json,line=1,title=SENSITIVE_TOOL::", github.stdout)

    def test_workflow_has_trusted_policy_and_minimal_permissions(self):
        workflow = (ROOT / ".github/workflows/security-gate.yml").read_text(encoding="utf-8")
        self.assertIn("contents: read", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertNotIn("secrets.", workflow)
        self.assertIn("ref: ${{ github.event.pull_request.base.sha }}", workflow)
        self.assertIn("python3 trusted/cicd-security-gate/gate.py", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn('test "$(git -C candidate rev-parse HEAD)" = "$HEAD_SHA"', workflow)

    def test_workflow_pins_actions_and_uses_trusted_node26(self):
        workflow = (ROOT / ".github/workflows/security-gate.yml").read_text(encoding="utf-8")
        checkout = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
        setup = "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce"
        self.assertEqual(workflow.count(checkout), 2)
        self.assertEqual(workflow.count(setup), 1)
        self.assertLess(workflow.index(checkout), workflow.index(setup))
        self.assertLess(workflow.index(setup), workflow.rindex(checkout))
        self.assertIn("node-version-file: trusted/cicd-security-gate/.nvmrc", workflow)
        self.assertIn("node --version", workflow)
        self.assertIn("test \"$(node -p 'process.versions.node')\" = \"26.15.1\"", workflow)
        self.assertLess(workflow.index("node --version"), workflow.index("python3 trusted/cicd-security-gate/gate.py"))
        self.assertEqual((ROOT / ".nvmrc").read_bytes(), b"26.15.1\n")
        for path in (ROOT.parent / ".nvmrc", ROOT.parent / "shadow-ai-detector/.nvmrc",
                     ROOT.parent / "prompt-injection-firewall/.nvmrc",
                     ROOT.parent / "tamper-evident-audit-logger/.nvmrc"):
            if path.exists():
                self.assertEqual(path.read_bytes(), b"26.15.1\n")

    def test_github_annotation_data_and_property_escaping(self):
        result = {"scanned": [], "findings": [{"severity": "high", "rule": "SHELL_INPUT",
                  "path": "folder/a,b:c.json", "target": "tools.shell", "message": "alpha: beta, gamma"}],
                  "suppressed": [], "fail_on": "high", "warnings": []}
        output = gate.render(result, "github")
        self.assertIn("file=folder/a%2Cb%3Ac.json", output)
        self.assertIn("tools.shell: alpha: beta, gamma", output)
        self.assertNotIn("%3A beta%2C gamma", output)

    def test_root_and_gate_documentation_links(self):
        import re
        for document in (ROOT.parent / "README.md", ROOT / "README.md", ROOT / "CUSTOMER-INPUTS.md", ROOT / "LINKEDIN.md"):
            for link in re.findall(r"\[[^\]]+\]\(([^)]+)\)", document.read_text(encoding="utf-8")):
                if "://" not in link and not link.startswith("#"):
                    with self.subTest(document=document, link=link):
                        self.assertTrue((document.parent / link.split("#")[0]).exists(), link)


if __name__ == "__main__":
    unittest.main()
