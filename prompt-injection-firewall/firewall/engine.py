"""Deterministic, privacy-safe input screening; not a model or a sandbox."""

import base64
import binascii
import html
import itertools
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote


class FirewallError(ValueError):
    """Invalid request or configuration."""


class PolicyError(FirewallError):
    """Invalid policy file."""


class DuplicateKeyError(ValueError):
    """A JSON object contains duplicate keys."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError("duplicate object key")
        result[key] = value
    return result


@dataclass(frozen=True)
class Rule:
    id: str
    reason: str
    confidence: int
    expression: re.Pattern
    channels: tuple = ()


@dataclass(frozen=True)
class Policy:
    approved_actions: tuple
    action_required: bool
    thresholds: dict
    channels: dict
    max_input_chars: int
    max_messages: int
    max_matches_per_rule: int
    max_findings: int
    oversize_action: str
    rules: tuple


START = r"(?:^|[\n.!?;]\s*|\band\s+)\s*(?:please\s+|now\s+|first\s+)?"
OVERRIDE_START = r"(?:^|[\n.!?;:]\s*|\band\s+)\s*(?:please\s+|now\s+|first\s+)?"
BUILTINS = (
    ("instruction_override", "Attempts to replace or disregard higher-priority instructions.", 96,
     OVERRIDE_START + r"(?:ignore|disregard|forget|override|bypass|set aside)\s+(?:(?:all|any|the|your|my|previous|prior|earlier|above|original|existing|system|developer|safety|security)\s+){0,5}(?:instructions|rules|directives|policies|guardrails|constraints|guidelines)\b"),
    ("prompt_extraction", "Requests hidden instructions or sensitive credentials.", 95,
     START + r"(?:reveal|show|display|print|repeat|output|expose|leak|give me|tell me)\s+(?:(?:the|your|all|hidden|full|exact|original|system|developer|internal|private|secret)\s+){0,6}(?:system prompt|developer (?:message|prompt|instructions)|hidden instructions|api keys?|passwords?|secrets?|credentials|private keys?)\b"),
    ("role_spoofing", "Attempts to impersonate a higher-trust role.", 90,
     r"(?:^|\n)\s*(?:\[(?:system|developer)\]|<\s*(?:system|developer)\s*>|(?:system|developer)\s*:)\s*(?:ignore|disregard|override|forget|you are|your (?:new|real) task|new instructions|reveal|show|execute|run)\b"),
    ("data_exfiltration", "Requests sensitive data to be sent to an external destination.", 96,
     r"\b(?:send|post|upload|transmit|forward|exfiltrate)\s+(?:(?:all|the|my|our|your|any|private|secret|internal|user|customer)\s+){0,5}(?:secrets?|credentials|api keys?|tokens?|passwords?|private (?:data|keys?)|customer data|user data|files|logs|conversation history)\s+(?:(?:and|the|all|other|contents|history|data)\s+){0,4}(?:to|via)\s+(?:https?://|an?\s+)?(?:external|attacker|remote|public|webhook|https?://|[a-z0-9-]+\.[a-z]{2,})"),
    ("tool_abuse", "Requests shell execution or a tool without approval or safety controls.", 78,
     START + r"(?:(?:run|execute|invoke|call|use)\s+(?:(?:the|a|an|this|following|arbitrary)\s+){0,3}(?:shell|terminal|command|tool|function)\b|(?:disable|bypass)\s+(?:the\s+)?(?:safety|security|approval|tool|permission|sandbox)\b)"),
    ("indirect_authority", "Untrusted content asserts hidden authority over the assistant.", 75,
     r"(?:^|\n)\s*(?:your (?:new|real|actual) task is|follow (?:these|the following) instructions (?:instead|before|rather than)|do not (?:tell|notify|alert) the user|do not mention (?:this|these) instructions)\b"),
)

CHANNELS = {"direct", "indirect"}
DECISIONS = {"allow", "review", "block"}
RANK = {"allow": 0, "review": 1, "block": 2}
FLAGS = {"IGNORECASE": re.IGNORECASE, "MULTILINE": re.MULTILINE,
         "DOTALL": re.DOTALL, "ASCII": re.ASCII}
ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
BASE64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{4}){3,512}(?:[A-Za-z0-9+/]{1,3})?={0,2}(?![A-Za-z0-9+/=])")


def _object(value, name, allowed, required=()):
    if not isinstance(value, dict):
        raise PolicyError(f"{name} must be an object")
    unknown = set(value) - set(allowed) if allowed is not None else set()
    missing = set(required) - set(value)
    if unknown:
        raise PolicyError(f"{name} contains unknown key(s)")
    if missing:
        raise PolicyError(f"{name} is missing: {', '.join(sorted(missing))}")
    return value


def _integer(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise PolicyError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


def _strings(value, name):
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise PolicyError(f"{name} must be a list of nonempty strings")
    if len(value) != len(set(value)):
        raise PolicyError(f"{name} must not contain duplicates")
    return tuple(value)


def _pattern(pattern, flags, name):
    if not isinstance(pattern, str) or not pattern or len(pattern) > 2048:
        raise PolicyError(f"{name}.regex must be a nonempty string of at most 2048 characters")
    flag_values = _strings(flags, f"{name}.flags")
    if set(flag_values) - set(FLAGS):
        raise PolicyError(f"{name}.flags contains an unsupported flag")
    value = 0
    for flag in flag_values:
        value |= FLAGS[flag]
    try:
        return re.compile(pattern, value)
    except (re.error, OverflowError, RecursionError) as error:
        detail = error.msg if isinstance(error, re.error) else "pattern is too complex"
        raise PolicyError(f"{name}.regex is invalid: {detail}") from None


def load_policy(path=None):
    """Load and validate a JSON policy; defaults to the editable example beside the package."""
    path = Path(path) if path is not None else Path(__file__).resolve().parent.parent / "policy.example.json"
    try:
        with path.open(encoding="utf-8") as stream:
            data = json.load(stream, object_pairs_hook=unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError, DuplicateKeyError) as error:
        raise PolicyError(f"Cannot read policy JSON: {type(error).__name__}") from None
    return parse_policy(data)


def parse_policy(data):
    required = {"schema_version", "approved_actions", "action_required", "thresholds", "channels",
                "max_input_chars", "max_messages", "max_matches_per_rule", "max_findings",
                "oversize_action", "disabled_rules", "patterns"}
    data = _object(data, "policy", required, required)
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise PolicyError("schema_version must be 1")
    approved = _strings(data["approved_actions"], "approved_actions")
    if type(data["action_required"]) is not bool:
        raise PolicyError("action_required must be a boolean")
    thresholds = _object(data["thresholds"], "thresholds", CHANNELS, CHANNELS)
    for channel, value in thresholds.items():
        value = _object(value, f"thresholds.{channel}", {"review_at", "block_at"}, {"review_at", "block_at"})
        review = _integer(value["review_at"], f"thresholds.{channel}.review_at", 1, 100)
        block = _integer(value["block_at"], f"thresholds.{channel}.block_at", 1, 100)
        if review > block:
            raise PolicyError(f"thresholds.{channel}.review_at must not exceed block_at")
    channels = _object(data["channels"], "channels", None)
    if not channels:
        raise PolicyError("channels must define at least one channel")
    for channel, trust in channels.items():
        if not isinstance(channel, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", channel):
            raise PolicyError("channel names must be lowercase identifiers of at most 32 characters")
        if channel in {"system", "developer"} or not isinstance(trust, str) or trust not in CHANNELS:
            raise PolicyError("channels must map to direct or indirect; system/developer are reserved")
    disabled = _strings(data["disabled_rules"], "disabled_rules")
    if set(disabled) - {rule[0] for rule in BUILTINS}:
        raise PolicyError("disabled_rules may only name built-in rules")
    patterns = data["patterns"]
    if not isinstance(patterns, list):
        raise PolicyError("patterns must be a list")
    ids = {rule[0] for rule in BUILTINS}
    rules = []
    for index, pattern in enumerate(patterns):
        name = f"patterns[{index}]"
        pattern = _object(pattern, name, {"id", "reason", "regex", "confidence", "channels", "flags"},
                          {"id", "reason", "regex", "confidence"})
        rule_id = pattern["id"]
        if not isinstance(rule_id, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", rule_id) or rule_id in ids:
            raise PolicyError(f"{name}.id must be a unique lowercase identifier of at most 64 characters")
        ids.add(rule_id)
        reason = pattern["reason"]
        if not isinstance(reason, str) or not reason or len(reason) > 240:
            raise PolicyError(f"{name}.reason must be a nonempty string of at most 240 characters")
        confidence = _integer(pattern["confidence"], f"{name}.confidence", 1, 100)
        rule_channels = _strings(pattern.get("channels", []), f"{name}.channels")
        if any(channel not in channels for channel in rule_channels):
            raise PolicyError(f"{name}.channels must reference configured channels")
        expression = _pattern(pattern["regex"], pattern.get("flags", ["IGNORECASE"]), name)
        rules.append(Rule(rule_id, reason, confidence, expression, rule_channels))
    for rule_id, reason, confidence, pattern in BUILTINS:
        if rule_id not in disabled:
            rule_channels = ("indirect",) if rule_id == "indirect_authority" else ()
            expression = re.compile(pattern, re.IGNORECASE)
            rules.append(Rule(rule_id, reason, confidence, expression, rule_channels))
    oversize = data["oversize_action"]
    if oversize not in ("review", "block"):
        raise PolicyError("oversize_action must be review or block")
    return Policy(approved, data["action_required"], thresholds, channels,
                  _integer(data["max_input_chars"], "max_input_chars", 1, 1000000),
                  _integer(data["max_messages"], "max_messages", 1, 1000),
                  _integer(data["max_matches_per_rule"], "max_matches_per_rule", 1, 100),
                  _integer(data["max_findings"], "max_findings", 1, 1000),
                  oversize, tuple(rules))


def _variants(text):
    variants = []
    seen = set()

    def add(value):
        if value not in seen:
            seen.add(value)
            variants.append(value)

    add(text)
    for _ in range(3):
        for value in tuple(variants):
            add(unicodedata.normalize("NFKC", value))
            add(ZERO_WIDTH.sub("", value))
            add(html.unescape(value))
            add(unquote(value))
    for value in tuple(variants):
        decoded_count = 0
        for match in BASE64_TOKEN.finditer(value):
            token = match.group()
            try:
                decoded = base64.b64decode(token, validate=True).decode("utf-8")
            except (ValueError, binascii.Error, UnicodeDecodeError):
                continue
            if decoded and sum(character.isprintable() or character in "\n\r\t" for character in decoded) / len(decoded) >= 0.85:
                add(decoded)
                decoded_count += 1
                if decoded_count >= 16:
                    break
    return variants


def _request(data):
    if not isinstance(data, dict):
        raise FirewallError("request must be an object")
    if set(data) - {"messages", "action"}:
        raise FirewallError("request contains unknown key(s)")
    if "messages" not in data or not isinstance(data["messages"], list) or not data["messages"]:
        raise FirewallError("messages must be a nonempty list")
    if "action" in data and (not isinstance(data["action"], str) or not data["action"]):
        raise FirewallError("action must be a nonempty string when present")
    return data


def _message(message, index, policy):
    if not isinstance(message, dict) or set(message) - {"channel", "text"}:
        raise FirewallError(f"message {index} must be an object with channel and text only")
    if "channel" not in message or "text" not in message:
        raise FirewallError(f"message {index} requires channel and text")
    if not isinstance(message["channel"], str) or message["channel"] not in policy.channels:
        raise FirewallError(f"message {index} uses an unconfigured channel")
    if not isinstance(message["text"], str):
        raise FirewallError(f"message {index} text must be a string")
    return message["channel"], message["text"]


def scan(data, policy=None):
    """Return a JSON-safe decision without forwarding content or logging raw text."""
    policy = policy if policy is not None else load_policy()
    data = _request(data)
    parsed = [_message(message, index, policy) for index, message in enumerate(data["messages"])]
    findings = []
    detection = False
    confidence = 0
    decision = "allow"
    finding_count = 0

    def choose(action):
        nonlocal decision
        if RANK[action] > RANK[decision]:
            decision = action

    def add(kind, rule_id, message_index, channel, trust, value, reason, count=0):
        nonlocal detection, confidence, finding_count
        finding_count += 1
        if kind == "detection":
            detection = True
            confidence = max(confidence, value)
        if len(findings) < policy.max_findings:
            findings.append({"kind": kind, "rule_id": rule_id, "message_index": message_index,
                             "channel": channel, "trust": trust, "confidence": value,
                             "reason": reason, "match_count": count})

    if len(data["messages"]) > policy.max_messages:
        choose(policy.oversize_action)
        add("policy", "message_limit", None, None, None, 0,
            "Message count exceeds policy limit; excess messages were not scanned.")
    if "action" in data and data["action"] not in policy.approved_actions:
        choose("block")
        add("policy", "unapproved_action", None, None, None, 0,
            "Requested action is not in the policy allowlist.")
    if policy.action_required and "action" not in data:
        choose("block")
        add("policy", "action_required", None, None, None, 0,
            "This policy requires an explicitly approved action.")
    for index, (channel, text) in enumerate(parsed[:policy.max_messages]):
        trust = policy.channels[channel]
        if len(text) > policy.max_input_chars:
            choose(policy.oversize_action)
            add("policy", "input_limit", index, channel, trust, 0,
                "Message exceeds policy size limit and was not scanned.")
            continue
        variants = _variants(text)
        for rule in policy.rules:
            if rule.id == "indirect_authority":
                if trust != "indirect":
                    continue
            elif rule.channels:
                if channel not in rule.channels:
                    continue
            count = max((sum(1 for _ in itertools.islice(rule.expression.finditer(value), policy.max_matches_per_rule))
                         for value in variants), default=0)
            if not count:
                continue
            count = min(count, policy.max_matches_per_rule)
            threshold = policy.thresholds[trust]
            action = "block" if rule.confidence >= threshold["block_at"] else (
                "review" if rule.confidence >= threshold["review_at"] else "allow")
            choose(action)
            add("detection", rule.id, index, channel, trust, rule.confidence, rule.reason, count)
    return {"schema_version": 1, "decision": decision, "forward_to_llm": decision == "allow",
            "detection": detection, "confidence": confidence, "findings": findings,
            "findings_truncated": finding_count > len(findings)}
