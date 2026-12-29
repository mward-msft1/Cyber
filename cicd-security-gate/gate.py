#!/usr/bin/env python3
"""Static, dependency-free checks for agent tool manifests."""

import argparse
import datetime
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit


VERSION = 1
LEVELS = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
RULES = {
    "SCOPE_WILDCARD": "high", "SCOPE_NOT_APPROVED": "medium",
    "DANGEROUS_PERMISSION": "high", "TOOL_WILDCARD": "high",
    "TOOL_NOT_APPROVED": "medium", "SENSITIVE_TOOL": "high",
    "SCHEMA_MISSING": "medium", "SCHEMA_UNCONSTRAINED": "medium",
    "SHELL_INPUT": "high", "NETWORK_INPUT": "high",
    "SCHEMA_REFERENCE_UNRESOLVED": "medium",
}
POLICY_LISTS = (
    "approved_tools", "approved_scopes", "approved_url_hosts",
    "dangerous_permissions", "sensitive_tool_patterns", "shell_parameter_patterns",
    "network_parameter_patterns",
)
SCOPE_KEYS = {"scope", "scopes", "permissions", "allowed_scopes", "required_scopes", "agent_scopes"}
TOOL_KEYS = {"tools", "functions", "allowed_tools", "agent_tools"}
SCHEMA_KEYS = ("inputSchema", "input_schema", "parameters", "schema")
EXTENSIONS = {".json", ".yaml", ".yml"}
MANIFEST_HINT = re.compile(r"(?:^|[._/-])(agents?|tools?|functions?|mcp|manifest)(?:$|[._/-])", re.I)
MAX_DEPTH = 60
MAX_FILE_BYTES = 2_000_000


class GateError(Exception):
    """A user-facing operational error."""


def key_name(value):
    return str(value).lower().replace("-", "_")


def read_text(path):
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise GateError(f"{path}: exceeds {MAX_FILE_BYTES} bytes")
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise GateError(f"{path}: {exc}") from exc


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def parse_policy(path):
    try:
        data = json.loads(read_text(path), object_pairs_hook=unique_object)
    except ValueError as exc:
        raise GateError(f"{path}: invalid policy JSON: {exc}") from exc
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != VERSION:
        raise GateError("policy must be an object with version 1")
    for key in POLICY_LISTS:
        if key not in data or not isinstance(data[key], list) or not all(isinstance(x, str) and x.strip() for x in data[key]):
            raise GateError(f"policy {key} must be an array of nonempty strings")
    if any(host != host.lower() or any(c.isspace() or c in "/:@?#*" for c in host) or
           not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) or
           any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in host.split("."))
           for host in data["approved_url_hosts"]):
        raise GateError("policy approved_url_hosts must contain lowercase hostnames without schemes, ports or paths")
    severity = data.get("severity", {})
    if not isinstance(severity, dict) or set(severity) - set(RULES):
        raise GateError("policy severity must be an object containing only known rule names")
    if any(not isinstance(value, str) or value not in LEVELS for value in severity.values()):
        raise GateError("policy severity values must be info, low, medium, high or critical")
    if not isinstance(data.get("fail_on"), str) or data["fail_on"] not in {*LEVELS, "none"}:
        raise GateError("policy fail_on must be none, info, low, medium, high or critical")
    if not isinstance(data.get("exceptions", []), list):
        raise GateError("policy exceptions must be an array")
    ids = set()
    for item in data.get("exceptions", []):
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) and item[k].strip() for k in ("id", "rule", "path", "owner", "expires", "reason")):
            raise GateError("each exception requires nonempty id, rule, path, owner, expires and reason")
        if item["id"] in ids or item["rule"] not in RULES:
            raise GateError("exception IDs must be unique and rule must be a known rule")
        ids.add(item["id"])
        try:
            if datetime.date.fromisoformat(item["expires"]).isoformat() != item["expires"]:
                raise ValueError
        except ValueError as exc:
            raise GateError(f"exception {item['id']} expires must be YYYY-MM-DD") from exc
        if "target" in item and (not isinstance(item["target"], str) or not item["target"].strip()):
            raise GateError(f"exception {item['id']} target must be a nonempty string")
    return data


def strip_comment(value):
    quote = None
    escape = False
    for index, char in enumerate(value):
        if escape:
            escape = False
        elif char == "\\" and quote == '"':
            escape = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value.rstrip()


def split_mapping(value):
    quote = None
    escape = False
    for index, char in enumerate(value):
        if escape:
            escape = False
        elif char == "\\" and quote == '"':
            escape = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == ":" and (index + 1 == len(value) or value[index + 1].isspace() or value[index + 1] in "[{\""):
            return value[:index].strip(), value[index + 1:].strip()
    return None


def split_flow(value):
    quote = None
    escape = False
    depth = 0
    start = 0
    parts = []
    for index, char in enumerate(value):
        if escape:
            escape = False
        elif char == "\\" and quote == '"':
            escape = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == "," and not depth:
            parts.append(value[start:index].strip())
            start = index + 1
    if quote or depth != 0:
        raise ValueError("unbalanced flow collection or quote")
    if value[start:].strip():
        parts.append(value[start:].strip())
    return parts


def yaml_scalar(value):
    value = value.strip()
    if not value:
        return None
    if value[0] in "&*!|>":
        if value[0] in "|>" and value in {"|", "|-", "|+", ">", ">-", ">+"}:
            raise ValueError("block scalars are unsupported; use a quoted string")
        if value[0] in "&*!":
            raise ValueError("YAML anchors, aliases and tags are unsupported")
    if value[0] in "[{":
        closing = "]" if value[0] == "[" else "}"
        if not value.endswith(closing):
            raise ValueError("unbalanced flow collection")
        parts = split_flow(value[1:-1])
        if closing == "]":
            return [yaml_scalar(part) for part in parts]
        result = {}
        for part in parts:
            pair = split_mapping(part)
            if not pair:
                if ":" not in part:
                    raise ValueError("flow map requires key: value")
                pair = part.split(":", 1)
            key = yaml_scalar(pair[0])
            if not isinstance(key, str) or key in result:
                raise ValueError("flow map keys must be unique strings")
            result[key] = yaml_scalar(pair[1])
        return result
    if value[0] == '"':
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError("invalid double-quoted scalar") from exc
    if value[0] == "'":
        if len(value) < 2 or value[-1] != "'" or "'" in value[1:-1].replace("''", ""):
            raise ValueError("invalid single-quoted scalar")
        return value[1:-1].replace("''", "'")
    if value.lower() in {"true", "false", "null", "~"}:
        return {"true": True, "false": False, "null": None, "~": None}[value.lower()]
    if re.fullmatch(r"-?(0|[1-9][0-9]*)", value):
        return int(value)
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)\.[0-9]+(?:[eE][+-]?[0-9]+)?", value):
        return float(value)
    if re.search(r":\s|[\[\]{}]", value):
        raise ValueError("quote values containing YAML punctuation")
    return value


def parse_yaml(text):
    lines = []
    started = False
    ended = False
    for number, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[:len(raw) - len(raw.lstrip())]:
            raise ValueError(f"line {number}: tabs in indentation are unsupported")
        raw = strip_comment(raw)
        if not raw.strip():
            continue
        if raw.strip() == "---":
            if started or ended:
                raise ValueError(f"line {number}: multiple YAML documents are unsupported")
            started = True
            continue
        if raw.strip() == "...":
            if ended:
                raise ValueError(f"line {number}: multiple YAML documents are unsupported")
            ended = True
            continue
        if ended:
            raise ValueError(f"line {number}: content after document end is unsupported")
        started = True
        if raw.startswith("%"):
            raise ValueError(f"line {number}: YAML directives are unsupported")
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, raw[indent:], number))
    if not lines:
        return None
    if len(lines) == 1 and lines[0][1].startswith(("{", "[")):
        return yaml_scalar(lines[0][1])
    def list_item(value):
        return value == "-" or value.startswith("- ")

    def block(index, indent):
        if index >= len(lines):
            return None, index
        if lines[index][0] != indent:
            raise ValueError(f"line {lines[index][2]}: unexpected indentation")
        sequence = list_item(lines[index][1])
        result = [] if sequence else {}
        while index < len(lines) and lines[index][0] == indent:
            _, value, number = lines[index]
            if list_item(value) != sequence:
                if sequence:
                    break
                raise ValueError(f"line {number}: cannot mix mapping and sequence at one indentation")
            index += 1
            if sequence:
                item = value[1:].strip()
                if not item:
                    if index < len(lines) and lines[index][0] > indent:
                        item, index = block(index, lines[index][0])
                    else:
                        item = None
                elif split_mapping(item):
                    key, raw = split_mapping(item)
                    key = yaml_scalar(key)
                    if not isinstance(key, str):
                        raise ValueError(f"line {number}: mapping keys must be strings")
                    if raw:
                        val = yaml_scalar(raw)
                    elif index < len(lines) and lines[index][0] > indent:
                        val, index = block(index, lines[index][0])
                    else:
                        val = None
                    item = {key: val}
                    if index < len(lines) and lines[index][0] > indent:
                        more, index = block(index, lines[index][0])
                        if not isinstance(more, dict) or set(item) & set(more):
                            raise ValueError(f"line {number}: invalid or duplicate continuation mapping")
                        item.update(more)
                else:
                    item = yaml_scalar(item)
                result.append(item)
            else:
                pair = split_mapping(value)
                if not pair:
                    raise ValueError(f"line {number}: mapping requires key: value")
                key, raw = pair
                key = yaml_scalar(key)
                if not isinstance(key, str) or key in result:
                    raise ValueError(f"line {number}: mapping keys must be unique strings")
                if raw:
                    result[key] = yaml_scalar(raw)
                elif index < len(lines) and lines[index][0] > indent:
                    result[key], index = block(index, lines[index][0])
                elif index < len(lines) and lines[index][0] == indent and list_item(lines[index][1]):
                    result[key], index = block(index, indent)
                else:
                    result[key] = None
            if index < len(lines) and lines[index][0] > indent:
                raise ValueError(f"line {lines[index][2]}: unexpected indentation")
        return result, index

    result, end = block(0, lines[0][0])
    if end != len(lines):
        raise ValueError(f"line {lines[end][2]}: unexpected indentation")
    return result


def parse_manifest(path):
    text = read_text(path)
    try:
        if path.suffix.lower() == ".json":
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError(f"duplicate key {key!r}")
                    result[key] = value
                return result
            return json.loads(text, object_pairs_hook=unique)
        return parse_yaml(text)
    except (ValueError, RecursionError) as exc:
        raise GateError(f"{path}: invalid manifest: {exc}") from exc


def child(target, key):
    return f"{target}.{key}" if target else str(key)


def match(value, patterns):
    return any(value.lower() == pattern.lower() if pattern == "*" else fnmatch.fnmatchcase(value.lower(), pattern.lower()) for pattern in patterns)


def url_allowed(value, hosts):
    if not isinstance(value, str) or not hosts:
        return False
    try:
        parts = urlsplit(value)
        return parts.scheme == "https" and parts.hostname in hosts and parts.username is None and parts.password is None and parts.port in (None, 443)
    except ValueError:
        return False


def network_schema_safe(schema, hosts, depth=0):
    if not isinstance(schema, dict) or depth > MAX_DEPTH:
        return False
    if "const" in schema and url_allowed(schema["const"], hosts):
        return True
    if isinstance(schema.get("enum"), list) and schema["enum"] and all(url_allowed(item, hosts) for item in schema["enum"]):
        return True
    if schema.get("type") == "null":
        return True
    for branch in ("oneOf", "anyOf"):
        values = schema.get(branch)
        if isinstance(values, list) and values and all(network_schema_safe(value, hosts, depth + 1) for value in values):
            return True
    values = schema.get("allOf")
    if isinstance(values, list) and any(network_schema_safe(value, hosts, depth + 1) for value in values):
        return True
    pattern = schema.get("pattern")
    if not isinstance(pattern, str):
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    if top_level_alternative(pattern):
        return False
    for host in hosts:
        prefix = "^https://" + re.escape(host)
        if pattern.startswith(prefix):
            rest = pattern[len(prefix):]
            if rest.startswith(("/", "(?:/|$)", "(/|$)", "(?:/|#)", "($|/)", "(?:$|/)", "(?=/|$)", "(?=/|#)", "$")):
                return True
    return False


def top_level_alternative(pattern):
    depth = 0
    in_class = False
    escaped = False
    for char in pattern:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "[" and not in_class:
            in_class = True
        elif char == "]" and in_class:
            in_class = False
        elif not in_class:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            elif char == "|" and depth == 0:
                return True
    return False


def shell_schema_safe(schema, depth=0):
    if not isinstance(schema, dict) or depth > MAX_DEPTH:
        return False
    def fixed(value):
        return isinstance(value, str) and bool(value) and not re.search(r"[$`;&|<>\n]|\b(?:rm|sudo|curl|wget|bash|sh|powershell|cmd)\b", value, re.I)
    if isinstance(schema.get("const"), str):
        return fixed(schema["const"])
    values = schema.get("enum")
    if isinstance(values, list) and values and all(fixed(x) for x in values):
        return True
    if schema.get("type") == "null":
        return True
    for branch in ("oneOf", "anyOf"):
        values = schema.get(branch)
        if isinstance(values, list) and values and all(shell_schema_safe(value, depth + 1) for value in values):
            return True
    values = schema.get("allOf")
    if isinstance(values, list) and any(shell_schema_safe(value, depth + 1) for value in values):
        return True
    pattern = schema.get("pattern")
    return isinstance(pattern, str) and bool(re.fullmatch(r"\^[A-Za-z0-9 _./-]+\$", pattern)) and fixed(pattern[1:-1])


def scope_entries(value, prefix="", suffix=()):
    if isinstance(value, str):
        yield prefix + value, suffix
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str) and item:
                yield prefix + item, (*suffix, str(index))
            elif isinstance(item, (dict, list)):
                yield from scope_entries(item, prefix, (*suffix, str(index)))
    elif isinstance(value, dict):
        for key, item in value.items():
            if item is False or item is None:
                continue
            if item is True:
                yield prefix + str(key), (*suffix, str(key))
            elif isinstance(item, str):
                yield prefix + str(key) + ":" + item, (*suffix, str(key))
            elif isinstance(item, (dict, list)):
                yield from scope_entries(item, prefix + str(key) + ":", (*suffix, str(key)))


def get_ref(document, ref):
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    if re.search(r"%(?![0-9a-fA-F]{2})", ref):
        return None
    current = document
    for part in unquote(ref[2:]).split("/"):
        if re.search(r"~(?![01])", part):
            return None
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and re.fullmatch(r"0|[1-9][0-9]*", part) and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


class Scanner:
    def __init__(self, policy, path, document):
        self.policy = policy
        self.path = path
        self.document = document
        self.findings = []
        self.seen = set()

    def add(self, rule, target, message):
        key = (rule, target)
        if key in self.seen:
            return
        self.seen.add(key)
        self.findings.append({"rule": rule, "severity": self.policy.get("severity", {}).get(rule, RULES[rule]),
                              "path": self.path, "target": target, "message": message})

    def scopes(self, value, target):
        if not isinstance(value, (str, list, dict)):
            self.add("SCOPE_NOT_APPROVED", target, "Scopes must be explicit strings or a permission mapping.")
            return
        def invalid(node, where):
            if isinstance(node, list):
                for index, item in enumerate(node):
                    if isinstance(item, (dict, list)):
                        invalid(item, child(where, str(index)))
                    elif not isinstance(item, str) or not item:
                        self.add("SCOPE_NOT_APPROVED", child(where, str(index)), "Each scope must be a nonempty string.")
            elif isinstance(node, dict):
                for key, item in node.items():
                    if isinstance(item, (dict, list)):
                        invalid(item, child(where, key))
                    elif not isinstance(item, (str, bool)) and item is not None:
                        self.add("SCOPE_NOT_APPROVED", child(where, key), "Permission values must be strings, booleans or nested scopes.")
        invalid(value, target)
        for scope, suffix in scope_entries(value):
            where = target
            for part in suffix:
                where = child(where, part)
            if "*" in scope or "?" in scope or "[" in scope:
                self.add("SCOPE_WILDCARD", where, f"Scope {scope!r} contains wildcard syntax; grant explicit scopes.")
            elif scope not in self.policy["approved_scopes"]:
                self.add("SCOPE_NOT_APPROVED", where, f"Scope {scope!r} is not in approved_scopes.")
            if match(scope, self.policy["dangerous_permissions"]) and (scope == "*" or "*" not in scope):
                self.add("DANGEROUS_PERMISSION", where, f"Permission {scope!r} matches dangerous_permissions.")

    def action(self, value, target):
        if isinstance(value, str) and match(value, self.policy["sensitive_tool_patterns"]):
            self.add("SENSITIVE_TOOL", target, f"Sensitive tool/action {value!r} requires explicit review.")

    def field_schema(self, value, active=None, depth=0):
        if not isinstance(value, dict) or depth > MAX_DEPTH:
            return value
        active = set() if active is None else active
        result = dict(value)
        if "$ref" in result:
            ref = result.pop("$ref")
            resolved = get_ref(self.document, ref)
            if not isinstance(resolved, dict) or ref in active:
                return value
            resolved = self.field_schema(resolved, active | {ref}, depth + 1)
            if not isinstance(resolved, dict):
                return value
            if any(key in resolved and resolved[key] != val for key, val in result.items()):
                return value
            result = {**resolved, **result}
        for branch in ("oneOf", "anyOf", "allOf"):
            if isinstance(result.get(branch), list):
                result[branch] = [self.field_schema(item, active, depth + 1) for item in result[branch]]
        return result

    def field(self, key, value, target):
        normalized = key_name(key)
        if key.startswith("^") and key.endswith("$"):
            normalized = key_name(key[1:-1])
        value = self.field_schema(value)
        if match(normalized, self.policy["shell_parameter_patterns"]) and not shell_schema_safe(value):
            self.add("SHELL_INPUT", target, "Shell/command input is not restricted to fixed, non-interpolated values.")
        if match(normalized, self.policy["network_parameter_patterns"]) and not network_schema_safe(value, self.policy["approved_url_hosts"]):
            self.add("NETWORK_INPUT", target, "URL input is not restricted to approved HTTPS hosts.")

    def schema(self, schema, target, active=None, depth=0):
        if depth > MAX_DEPTH:
            self.add("SCHEMA_UNCONSTRAINED", target, "Schema exceeds inspection depth; simplify it.")
            return
        active = set() if active is None else active
        if schema is False:
            return
        if not isinstance(schema, dict) or not schema:
            self.add("SCHEMA_UNCONSTRAINED", target, "Schema is empty or is not an object; define its shape explicitly.")
            return
        if "$ref" in schema:
            ref = schema["$ref"]
            resolved = get_ref(self.document, ref)
            if resolved is None or ref in active:
                self.add("SCHEMA_REFERENCE_UNRESOLVED", target, f"Reference {ref!r} is external, missing or cyclic; it cannot be validated.")
            else:
                self.schema(resolved, target, active | {ref}, depth + 1)
        types = schema.get("type")
        if "type" in schema:
            valid = {"object", "array", "string", "number", "integer", "boolean", "null"}
            if (not isinstance(types, str) or types not in valid) and (not isinstance(types, list) or not types or any(not isinstance(item, str) or item not in valid for item in types) or len(set(types)) != len(types)):
                self.add("SCHEMA_UNCONSTRAINED", target, "Schema type must be a known JSON Schema type or a nonempty array of known types.")
        if types == "object" or isinstance(types, list) and "object" in types or "properties" in schema or "additionalProperties" in schema:
            if schema.get("additionalProperties") is not False:
                if "additionalProperties" not in schema:
                    self.add("SCHEMA_UNCONSTRAINED", target, "Object must explicitly set additionalProperties: false.")
                else:
                    self.add("SCHEMA_UNCONSTRAINED", target, "Object permits additional property names; set additionalProperties: false.")
            if "properties" in schema:
                props = schema["properties"]
                if not isinstance(props, dict):
                    self.add("SCHEMA_UNCONSTRAINED", target, "properties must be a mapping.")
                else:
                    for key, prop in props.items():
                        where = child(child(target, "properties"), key)
                        self.field(key, prop, where)
                        self.schema(prop, where, active, depth + 1)
            if isinstance(schema.get("additionalProperties"), dict):
                self.schema(schema["additionalProperties"], child(target, "additionalProperties"), active, depth + 1)
            if isinstance(schema.get("patternProperties"), dict):
                for key, val in schema["patternProperties"].items():
                    where = child(child(target, "patternProperties"), key)
                    self.field(key, val, where)
                    self.schema(val, where, active, depth + 1)
        elif not any(key in schema for key in ("type", "$ref", "enum", "const", "oneOf", "anyOf", "allOf")):
            self.add("SCHEMA_UNCONSTRAINED", target, "Schema has no type, reference, enum or composition.")
        if "items" in schema:
            self.schema(schema["items"], child(target, "items"), active, depth + 1)
        for branch in ("oneOf", "anyOf", "allOf"):
            if branch in schema:
                if not isinstance(schema[branch], list) or not schema[branch]:
                    self.add("SCHEMA_UNCONSTRAINED", target, f"{branch} must be a nonempty array.")
                else:
                    for index, part in enumerate(schema[branch]):
                        self.schema(part, child(child(target, branch), str(index)), active, depth + 1)

    def tool(self, value, target, fallback=None):
        if isinstance(value, str):
            self.tool_reference(value, target)
            return
        if not isinstance(value, dict):
            self.add("TOOL_NOT_APPROVED", target, "Tool must declare a name or be an approved tool reference.")
            return
        name = value.get("name") or value.get("id") or fallback
        if isinstance(value.get("function"), dict):
            function = value["function"]
            name = function.get("name") or name
            for key, val in value.items():
                if key_name(key) in SCOPE_KEYS:
                    self.scopes(val, child(target, key))
                if key_name(key) in {"action", "operation", "method"}:
                    self.action(val, child(target, key))
            self.tool(function, child(target, "function"), name)
            return
        if not isinstance(name, str) or not name:
            self.add("TOOL_NOT_APPROVED", target, "Tool has no explicit name.")
            return
        self.tool_reference(name, target)
        self.action(name, target)
        for key, val in value.items():
            normalized = key_name(key)
            if normalized in {"action", "operation", "method"}:
                self.action(val, child(target, key))
            if normalized in SCOPE_KEYS:
                self.scopes(val, child(target, key))
            if normalized in {"command", "cmd", "shell", "script", "exec", "execute"} and val:
                self.add("SHELL_INPUT", child(target, key), "Tool declares an executable command; use a fixed, narrow operation.")
            if normalized in {"url", "uri", "endpoint", "webhook", "server_url", "base_url"} and not url_allowed(val, self.policy["approved_url_hosts"]):
                self.add("NETWORK_INPUT", child(target, key), "Tool endpoint is not a literal approved HTTPS host.")
        if isinstance(value.get("type"), str) and value["type"] in {"http", "remote", "mcp"} and not any(key_name(k) in {"url", "uri", "endpoint", "server_url"} for k in value):
            self.add("NETWORK_INPUT", target, "Remote tool does not declare an inspectable endpoint.")
        schema = next((value[key] for key in SCHEMA_KEYS if key in value), None)
        if schema is None:
            self.add("SCHEMA_MISSING", target, "Tool does not expose an input schema; opaque tools cannot be verified.")
        else:
            self.schema(schema, child(target, next(key for key in SCHEMA_KEYS if key in value)))

    def tool_reference(self, name, target):
        if "*" in name or "?" in name or "[" in name:
            self.add("TOOL_WILDCARD", target, f"Tool {name!r} is wildcarded; list each allowed tool explicitly.")
        elif name not in self.policy["approved_tools"]:
            self.add("TOOL_NOT_APPROVED", target, f"Tool {name!r} is not in approved_tools.")
        self.action(name, target)

    def tools(self, value, target):
        if isinstance(value, list):
            for index, item in enumerate(value):
                if isinstance(item, dict):
                    name = item.get("name") or item.get("id")
                    if not name and isinstance(item.get("function"), dict):
                        name = item["function"].get("name")
                    self.tool(item, child(target, name if isinstance(name, str) else str(index)))
                else:
                    self.tool(item, child(target, str(item) if isinstance(item, str) else str(index)))
        elif isinstance(value, dict):
            for key, item in value.items():
                if item is False:
                    continue
                self.tool(key if item is True else item, child(target, key), key)
        else:
            self.add("TOOL_NOT_APPROVED", target, "Tools must be an explicit array or named mapping.")

    def walk(self, node, target="", depth=0):
        if depth > MAX_DEPTH:
            return
        if isinstance(node, list):
            for index, value in enumerate(node):
                self.walk(value, child(target, str(index)), depth + 1)
        elif isinstance(node, dict):
            for key, value in node.items():
                normalized = key_name(key)
                where = child(target, key)
                if normalized in SCOPE_KEYS:
                    self.scopes(value, where)
                elif normalized in TOOL_KEYS:
                    self.tools(value, where)
                elif normalized in {"agents", "agent"}:
                    if isinstance(value, dict) and "name" not in value and not any(key_name(k) in SCOPE_KEYS | TOOL_KEYS for k in value):
                        for name, item in value.items():
                            if isinstance(item, dict):
                                self.walk(item, child(where, name), depth + 1)
                    else:
                        self.walk(value, where, depth + 1)
                elif isinstance(value, (dict, list)) and normalized not in {"properties", "schema", "inputschema", "input_schema", "parameters", "$defs", "definitions", "examples"}:
                    self.walk(value, where, depth + 1)


def manifest_like(document, name):
    if not isinstance(document, (dict, list)):
        return False
    if MANIFEST_HINT.search(name):
        return True
    if isinstance(document, dict):
        return standalone_tool(document) or any(key_name(key) in SCOPE_KEYS | TOOL_KEYS | {"agents", "agent"} for key in document)
    return any(isinstance(item, dict) and any(key_name(key) in SCOPE_KEYS | TOOL_KEYS | {"agents", "agent"} for key in item) for item in document)


def standalone_tool(document):
    return isinstance(document, dict) and any(key in document for key in ("name", "id")) and any(
        key in document for key in (*SCHEMA_KEYS, "action", "operation", "method"))


def git(repo, *args):
    try:
        result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    except OSError as exc:
        raise GateError(f"cannot run git: {exc}") from exc
    if result.returncode:
        raise GateError(f"git {' '.join(args)}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def safe_path(repo, value):
    candidate = Path(value)
    if candidate.is_absolute():
        try:
            candidate = candidate.relative_to(repo)
        except ValueError as exc:
            raise GateError(f"path outside repository: {value}") from exc
    if ".." in candidate.parts or candidate == Path("."):
        if candidate == Path("."):
            return repo
        raise GateError(f"path outside repository: {value}")
    result = repo / candidate
    if symlink_ancestor(repo, result) or result.is_symlink():
        return result
    if not result.resolve().is_relative_to(repo):
        raise GateError(f"path outside repository: {value}")
    return result


def symlink_ancestor(repo, path):
    return next((parent for parent in path.parents if parent != repo and parent.is_relative_to(repo) and parent.is_symlink()), None)


def collect(repo, paths, base):
    selected = []
    warnings = []
    for path in paths:
        candidate = safe_path(repo, path)
        if not candidate.exists() and not candidate.is_symlink():
            if symlink_ancestor(repo, candidate):
                warnings.append(f"Symlink ancestor skipped: {path}")
                continue
            raise GateError(f"path does not exist: {path}")
        selected.append(candidate)
    if base:
        commit = git(repo, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").decode().strip()
        raw = git(repo, "diff", "--name-only", "-z", "--diff-filter=ACMRT", "--find-renames", f"{commit}...HEAD", "--")
        for encoded in raw.split(b"\0"):
            if encoded:
                relative = os.fsdecode(encoded)
                candidate = safe_path(repo, relative)
                if candidate.exists() or candidate.is_symlink():
                    selected.append(candidate)
                else:
                    warnings.append(f"Changed path no longer exists and was skipped: {relative}")
    if not selected:
        return [], warnings
    files = set()
    def walk(path):
        if symlink_ancestor(repo, path):
            warnings.append(f"Symlink ancestor skipped: {path.relative_to(repo).as_posix()}")
        elif path.is_symlink():
            warnings.append(f"Symlink skipped: {path.relative_to(repo).as_posix()}")
        elif path.is_dir():
            try:
                for entry in sorted(path.iterdir()):
                    if not entry.name.startswith(".") and entry.name != "__pycache__":
                        walk(entry)
            except OSError as exc:
                raise GateError(f"{path}: {exc}") from exc
        elif path.is_file() and path.suffix.lower() in EXTENSIONS:
            files.add(path)
    for path in selected:
        walk(path)
    return sorted(files, key=lambda p: p.relative_to(repo).as_posix()), warnings


def apply_exceptions(findings, exceptions, today):
    active = []
    suppressed = []
    warnings = []
    for item in exceptions:
        if datetime.date.fromisoformat(item["expires"]) < today:
            warnings.append(f"Expired exception {item['id']} ignored (owner: {item['owner']}, expired: {item['expires']}).")
    for finding in findings:
        matched = next((item for item in exceptions if item["rule"] == finding["rule"] and
                        datetime.date.fromisoformat(item["expires"]) >= today and
                        fnmatch.fnmatchcase(finding["path"], item["path"]) and
                        ("target" not in item or fnmatch.fnmatchcase(finding["target"], item["target"]))), None)
        if matched:
            suppressed.append({"finding": finding, "exception": matched["id"], "owner": matched["owner"], "expires": matched["expires"]})
        else:
            active.append(finding)
    return active, suppressed, warnings


def scan(repo, paths, base, policy, today=None):
    repo = Path(repo).resolve()
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    files, warnings = collect(repo, paths, base)
    explicit_files = {safe_path(repo, path) for path in paths if not symlink_ancestor(repo, safe_path(repo, path)) and safe_path(repo, path).is_file() and not safe_path(repo, path).is_symlink()}
    scanned = []
    skipped = []
    findings = []
    for file in files:
        relative = file.relative_to(repo).as_posix()
        try:
            document = parse_manifest(file)
        except GateError as exc:
            if file in explicit_files or MANIFEST_HINT.search(relative):
                raise
            if re.search(r"(?im)^\s*(?:[\"']?)(?:tools|functions|agents|agent|scopes|permissions)(?:[\"']?)\s*:", read_text(file)):
                raise
            warnings.append(f"{relative}: skipped unrecognized file with unsupported syntax ({exc}).")
            skipped.append(relative)
            continue
        if not manifest_like(document, relative):
            skipped.append(relative)
            continue
        scanned.append(relative)
        scanner = Scanner(policy, relative, document)
        if standalone_tool(document):
            scanner.tool(document, "tool")
        scanner.walk(document)
        findings.extend(scanner.findings)
    findings.sort(key=lambda x: (x["path"], x["target"], x["rule"]))
    findings, suppressed, exception_warnings = apply_exceptions(findings, policy.get("exceptions", []), today)
    return {"version": VERSION, "fail_on": policy["fail_on"], "failed": False, "scanned": scanned,
            "skipped": skipped, "findings": findings, "suppressed": suppressed,
            "warnings": warnings + exception_warnings}


def render(result, format_name):
    if format_name == "json":
        return json.dumps(result, indent=2, sort_keys=True)
    if format_name == "github":
        def escape(value, property_value=False):
            value = str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            return value.replace(":", "%3A").replace(",", "%2C") if property_value else value
        lines = []
        for item in result["findings"]:
            level = "error" if LEVELS[item["severity"]] >= 3 else "warning" if LEVELS[item["severity"]] >= 2 else "notice"
            lines.append(f"::{level} file={escape(item['path'], True)},line=1,title={escape(item['rule'], True)}::{escape(item['target'])}: {escape(item['message'])}")
        for item in result["suppressed"]:
            finding = item["finding"]
            lines.append(f"::notice file={escape(finding['path'], True)},line=1,title=SUPPRESSED::{escape(finding['target'])}: {escape(finding['rule'])} ({escape(item['exception'])}, expires {escape(item['expires'])})")
        lines.append(f"Gate: {len(result['scanned'])} manifest(s), {len(result['findings'])} finding(s), {len(result['suppressed'])} suppressed; fail_on={result['fail_on']}.")
        lines.extend(f"Warning: {str(warning).replace(chr(13), ' ').replace(chr(10), ' ')}" for warning in result["warnings"])
        return "\n".join(lines)
    lines = [f"Gate: {len(result['scanned'])} manifest(s), {len(result['skipped'])} skipped, {len(result['findings'])} finding(s), {len(result['suppressed'])} suppressed; fail_on={result['fail_on']}."]
    for item in result["findings"]:
        lines.append(f"{item['severity'].upper()} {item['rule']} {item['path']}:{item['target']} - {item['message']}")
    for item in result["suppressed"]:
        lines.append(f"SUPPRESSED {item['finding']['rule']} {item['finding']['path']}:{item['finding']['target']} - {item['exception']} (owner: {item['owner']}, expires: {item['expires']})")
    lines.extend(f"Warning: {warning}" for warning in result["warnings"])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", help="manifest files or directories, relative to --repo (default: .)")
    parser.add_argument("--repo", default=".", help="repository root (default: current directory)")
    parser.add_argument("--policy", default=None, help="policy JSON (default: policy.json next to gate.py)")
    parser.add_argument("--pr-base", help="Git base ref/commit; scan changed non-deleted files from base...HEAD")
    parser.add_argument("--format", choices=("text", "json", "github"), default="text")
    parser.add_argument("--fail-on", choices=(*LEVELS, "none"), help="override policy fail threshold")
    args = parser.parse_args(argv)
    try:
        repo = Path(args.repo).resolve()
        if not repo.is_dir():
            raise GateError(f"repository is not a directory: {repo}")
        policy_path = Path(args.policy) if args.policy else Path(__file__).resolve().with_name("policy.json")
        policy = parse_policy(policy_path)
        if args.fail_on:
            policy["fail_on"] = args.fail_on
        paths = args.paths or ([] if args.pr_base else ["."])
        result = scan(repo, paths, args.pr_base, policy)
        threshold = policy["fail_on"]
        result["failed"] = threshold != "none" and any(LEVELS[item["severity"]] >= LEVELS[threshold] for item in result["findings"])
        print(render(result, args.format))
        return 1 if result["failed"] else 0
    except (GateError, RecursionError) as exc:
        if args.format == "json":
            print(json.dumps({"version": VERSION, "error": str(exc)}))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
