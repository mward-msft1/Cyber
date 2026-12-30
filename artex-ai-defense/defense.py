#!/usr/bin/env python3
"""Offline defensive ARTEX behavior correlation and dry-run action planning."""

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


WEIGHTS = {
    "web_burst": "Machine-speed requests with diverse route/variant shapes",
    "weak_user_agent": "Default ARTEX-associated user agent; weak and mutable",
    "web_shell_parent": "A web-server process spawned a shell",
    "web_script_change": "A script was created or modified in a web-accessible location",
    "credential_file_read": "A sensitive credential or key file was read",
    "outbound_connection": "A server made an unexpected outbound connection",
    "identity_failures": "A burst of failed identity sign-ins",
    "credential_addition": "A credential was added to an identity or application",
    "privilege_change": "A privileged role or permission changed",
    "cloud_signal": "A cloud control-plane or secret-access signal was observed",
}
KINDS = {
    "web": {"request"},
    "endpoint": {"process", "file_change", "file_read", "outbound"},
    "identity": {"sign_in_failure", "credential_addition", "privilege_change"},
    "cloud": {"control_plane", "secret_access", "permission_mapping"},
}
WEB_PARENTS = {"w3wp.exe", "php-fpm", "httpd", "apache2", "nginx", "java", "java.exe", "tomcat", "tomcat.exe"}
SHELLS = {"sh", "sh.exe", "bash", "bash.exe", "dash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
WEB_EXTENSIONS = {".php", ".jsp", ".jspx", ".asp", ".aspx", ".ashx"}
SENSITIVE_NAMES = {"shadow", ".env", "id_rsa", "id_ed25519", "authorized_keys", "credentials", "web.config", "appsettings.json"}
METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"}
ACTIONS = {
    "preserve_evidence": ((), "Preserve logs, EDR timelines and identity/cloud audit exports under evidence custody."),
    "review_waf": (("web_burst",), "Review WAF rules and rate limits; use detection mode until tuning is validated."),
    "restrict_egress": (("outbound_connection",), "Have network operations restrict unexpected server egress after impact review."),
    "isolate_asset": (("web_shell_parent",), "Have EDR operations isolate the affected asset after incident-command approval."),
    "disable_identity": (("identity_failures", "credential_addition", "privilege_change"), "Have identity operations revoke sessions or disable the affected account after impact review."),
    "review_cloud": (("cloud_signal",), "Have cloud operations investigate and restrict implicated permissions after approval."),
}
MAX_BYTES = 1024 * 1024
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}$")


class DataError(ValueError):
    """Invalid user-supplied input or policy."""


def timestamp(value):
    if not isinstance(value, str):
        raise DataError("timestamp must be an ISO-8601 string with timezone")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise DataError("timestamp must be an ISO-8601 string with timezone") from None


def utc(value):
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def identifier(value, name):
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
        raise DataError(f"{name} must be a safe identifier (1-128 ASCII characters)")
    return value


def text(value, name, limit=160):
    if not isinstance(value, str) or not value or len(value) > limit or any(
            ord(char) < 32 or ord(char) == 127 for char in value):
        raise DataError(f"{name} must be printable text of at most {limit} characters")
    return value


def boolean(value, name):
    if type(value) is not bool:
        raise DataError(f"{name} must be a boolean")
    return value


def integer(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise DataError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DataError("duplicate JSON object key")
        result[key] = value
    return result


def decode(value):
    try:
        if len(value.encode("utf-8")) > MAX_BYTES:
            raise DataError("JSON exceeds 1 MiB")
        return json.loads(value, object_pairs_hook=object_pairs, parse_constant=lambda _: (_ for _ in ()).throw(
            DataError("non-finite JSON number")))
    except (UnicodeError, RecursionError, json.JSONDecodeError):
        raise DataError("invalid UTF-8 or JSON") from None


def load(path):
    try:
        return decode(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        raise DataError(f"cannot read {path}: {exc.strerror if isinstance(exc, OSError) else 'invalid UTF-8'}") from None


def fields(value, allowed, required, name):
    if not isinstance(value, dict):
        raise DataError(f"{name} must be an object")
    if set(value) - set(allowed):
        raise DataError(f"{name} contains unsupported fields; export only sanitized fields")
    if set(required) - set(value):
        raise DataError(f"{name} missing required fields: {', '.join(sorted(set(required) - set(value)))}")


def policy(value):
    required = {"organization", "environment", "owner", "window_seconds", "web_min_requests",
                "web_min_variations", "identity_min_failures", "review_threshold", "containment_threshold",
                "confidence_cap", "weights", "approved_scanners"}
    fields(value, required, required, "policy")
    for key in ("organization", "environment", "owner"):
        text(value[key], key)
    integer(value["window_seconds"], "window_seconds", 1, 86400)
    for key in ("web_min_requests", "web_min_variations", "identity_min_failures"):
        integer(value[key], key, 1, 100000)
    if value["web_min_variations"] > value["web_min_requests"]:
        raise DataError("web_min_variations cannot exceed web_min_requests")
    for key in ("review_threshold", "containment_threshold", "confidence_cap"):
        integer(value[key], key, 1, 100)
    if value["review_threshold"] >= value["containment_threshold"] or value["containment_threshold"] > value["confidence_cap"]:
        raise DataError("thresholds must satisfy review < containment <= confidence_cap")
    fields(value["weights"], WEIGHTS, WEIGHTS, "weights")
    for key, weight in value["weights"].items():
        integer(weight, key, 0, 100)
    if not isinstance(value["approved_scanners"], list):
        raise DataError("approved_scanners must be an array")
    scanner_ids = set()
    for scanner in value["approved_scanners"]:
        fields(scanner, {"id", "approved", "source_ref", "assets", "expires", "ticket"},
               {"id", "approved", "source_ref", "assets", "expires", "ticket"}, "scanner")
        scanner_id = identifier(scanner["id"], "scanner id")
        if scanner_id in scanner_ids:
            raise DataError("duplicate scanner id")
        scanner_ids.add(scanner_id)
        boolean(scanner["approved"], "scanner approved")
        identifier(scanner["source_ref"], "scanner source_ref")
        text(scanner["ticket"], "scanner ticket")
        timestamp(scanner["expires"])
        if not isinstance(scanner["assets"], list):
            raise DataError("scanner assets must be an array")
        for asset in scanner["assets"]:
            identifier(asset, "scanner asset")
    return value


def normalized(value):
    if not isinstance(value, dict):
        raise DataError("event must be an object")
    source = value.get("source")
    if not isinstance(source, str) or source not in KINDS:
        raise DataError("event source must be web, endpoint, identity or cloud")
    common = {"source", "kind", "timestamp", "event_id", "campaign", "asset", "actor", "source_ref"}
    specific = {
        "web": {"method", "path", "variant", "user_agent", "status"},
        "endpoint": {"parent", "process", "path", "location", "sensitive", "destination", "expected"},
        "identity": {"outcome", "privileged", "credential_type"},
        "cloud": {"operation", "sensitive"},
    }[source]
    fields(value, common | specific, {"source", "kind", "timestamp", "event_id"}, "event")
    if not isinstance(value["kind"], str) or value["kind"] not in KINDS[source]:
        raise DataError("unsupported kind for source")
    identifier(value["event_id"], "event_id")
    timestamp(value["timestamp"])
    for key in ("campaign", "asset", "actor", "source_ref"):
        if key in value:
            identifier(value[key], key)
    if not any(key in value for key in ("campaign", "asset", "actor", "source_ref")):
        raise DataError("event requires campaign, asset, actor or source_ref for correlation")
    for key in ("variant", "user_agent", "parent", "process", "location", "destination", "credential_type", "operation"):
        if key in value:
            text(value[key], key)
    if source == "web":
        if "method" in value and (not isinstance(value["method"], str) or value["method"].upper() not in METHODS):
            raise DataError("web method must be a recognized HTTP method")
        if "method" in value:
            value["method"] = value["method"].upper()
        if "status" in value:
            integer(value["status"], "web status", 100, 599)
    if source == "identity" and value["kind"] == "sign_in_failure" and "outcome" in value:
        if value["outcome"] != "failure":
            raise DataError("sign_in_failure outcome must be failure when supplied")
    if "path" in value:
        path = text(value["path"], "path", 240)
        rooted = path.startswith("/") or (source == "endpoint" and re.match(r"^[A-Za-z]:/", path))
        if not rooted or any(char in path for char in ("?", "#", "\\", "%")):
            raise DataError("path must be a query-free sanitized path; do not include raw payloads")
    for key in ("sensitive", "expected", "privileged"):
        if key in value:
            boolean(value[key], key)
    return value


def group_key(event):
    for key in ("campaign", "asset", "actor", "source_ref"):
        if key in event:
            return f"{key}:{event[key]}"
    return ""


def read_events(paths):
    events = []
    seen = set()
    for path in paths:
        try:
            if path == "-":
                lines = sys.stdin
            else:
                with open(path, "rb") as stream:
                    if len(stream.read(MAX_BYTES + 1)) > MAX_BYTES:
                        raise DataError(f"{path}: input exceeds 1 MiB")
                lines = open(path, encoding="utf-8")
            try:
                total = 0
                for line_number, line in enumerate(lines, 1):
                    total += len(line.encode("utf-8"))
                    if total > MAX_BYTES:
                        raise DataError(f"{path}:{line_number}: input exceeds 1 MiB")
                    if not line.strip():
                        continue
                    try:
                        event = normalized(decode(line))
                        if event["event_id"] in seen:
                            raise DataError("duplicate event_id")
                        seen.add(event["event_id"])
                        events.append(event)
                    except DataError as exc:
                        raise DataError(f"{path}:{line_number}: {exc}") from None
            finally:
                if path != "-":
                    lines.close()
        except (OSError, UnicodeError) as exc:
            raise DataError(f"cannot read {path}: {exc.strerror if isinstance(exc, OSError) else 'invalid UTF-8'}") from None
    return events


def scanner_match(event, config, as_of):
    if event["source"] != "web" or "source_ref" not in event:
        return None
    for scanner in config["approved_scanners"]:
        if (scanner["approved"] and scanner["source_ref"] == event["source_ref"] and
                timestamp(scanner["expires"]) > timestamp(event["timestamp"]) and
                timestamp(scanner["expires"]) > as_of and
                (not scanner["assets"] or event.get("asset") in scanner["assets"])):
            return scanner["id"]
    return None


def file_name(path):
    return re.split(r"[/\\]", path)[-1].lower()


def web_parent(name):
    return name in WEB_PARENTS or bool(re.fullmatch(r"php-fpm(?:\d+(?:\.\d+)*)?", name))


def signal(event):
    source, kind = event["source"], event["kind"]
    if source == "web":
        agent = event.get("user_agent", "").lower()
        if agent.startswith(("artex-enrich/", "norma/")):
            return "weak_user_agent"
    elif source == "endpoint":
        if kind == "process" and web_parent(file_name(event.get("parent", ""))) and file_name(event.get("process", "")) in SHELLS:
            return "web_shell_parent"
        if kind == "file_change":
            name = file_name(event.get("path", ""))
            suffix = "." + name.rsplit(".", 1)[-1] if "." in name else ""
            if (event.get("location") == "web" or "/www/" in event.get("path", "") or
                    event.get("path", "").startswith(("/var/www/", "/srv/www/", "/uploads/"))) and (
                    suffix in WEB_EXTENSIONS):
                return "web_script_change"
        if kind == "file_read":
            name = file_name(event.get("path", ""))
            if event.get("sensitive") is True or name in SENSITIVE_NAMES or name.endswith((".pem", ".key")) or (
                    "/.ssh/" in event.get("path", "") or "/.aws/" in event.get("path", "")):
                return "credential_file_read"
        if kind == "outbound" and event.get("expected") is False:
            return "outbound_connection"
    elif source == "identity":
        if kind == "credential_addition":
            return "credential_addition"
        if kind == "privilege_change" and event.get("privileged") is True:
            return "privilege_change"
    elif source == "cloud" and (kind in {"control_plane", "secret_access"} or event.get("sensitive") is True):
        return "cloud_signal"
    return None


def digest(events):
    return hashlib.sha256("\n".join(sorted(event["event_id"] for event in events)).encode("ascii")).hexdigest()[:16]


def evidence(events):
    return [{"event_id": event["event_id"], "source": event["source"], "kind": event["kind"],
             "timestamp": utc(timestamp(event["timestamp"])), **{key: event[key] for key in
             ("asset", "actor", "source_ref", "method", "path", "variant", "user_agent", "parent", "process",
              "location", "sensitive", "destination", "expected", "privileged", "operation", "status",
              "outcome", "credential_type") if key in event}}
            for event in sorted(events, key=lambda item: (timestamp(item["timestamp"]), item["event_id"]))]


def evaluate(window, config):
    by_signal = defaultdict(list)
    web = defaultdict(list)
    failures = []
    for event in window:
        if event["source"] == "web" and "source_ref" in event:
            web[event["source_ref"]].append(event)
        if event["source"] == "identity" and event["kind"] == "sign_in_failure":
            failures.append(event)
        rule = signal(event)
        if rule:
            by_signal[rule].append(event)
    for requests in web.values():
        if len(requests) >= config["web_min_requests"]:
            shapes = {(e.get("method", ""), e.get("path", ""), e.get("variant", "")) for e in requests}
            if len(shapes) >= config["web_min_variations"] and shapes != {("", "", "")}:
                if "web_burst" not in by_signal or len(requests) > len(by_signal["web_burst"]):
                    by_signal["web_burst"] = requests
    if len(failures) >= config["identity_min_failures"]:
        by_signal["identity_failures"] = failures
    score = min(config["confidence_cap"], sum(config["weights"][key] for key in by_signal))
    return score, by_signal


def status(score, config):
    if score >= config["containment_threshold"]:
        return "containment_review"
    if score >= config["review_threshold"]:
        return "review"
    return "observe"


def actions(signals, disposition):
    if disposition == "observe":
        return []
    candidates = [key for key, (triggers, _) in ACTIONS.items() if not triggers or set(triggers) & set(signals)]
    return [{"action_id": key, "description": ACTIONS[key][1], "mode": "dry-run",
             "requires_manual_approval": True, "approved": False,
             "eligible_for_approval": disposition == "containment_review" and key != "preserve_evidence"}
            for key in candidates]


def detect(events, config, as_of):
    groups = defaultdict(list)
    suppressed = []
    for event in events:
        scanner = scanner_match(event, config, as_of)
        if scanner:
            suppressed.append({"event_id": event["event_id"], "allowlist_id": scanner, "scope": "web only"})
            continue
        groups[group_key(event)].append(event)
    findings = []
    for key, group in sorted(groups.items()):
        group.sort(key=lambda event: (timestamp(event["timestamp"]), event["event_id"]))
        best = None
        for index, event in enumerate(group):
            end = timestamp(event["timestamp"])
            start = end - timedelta(seconds=config["window_seconds"])
            window = [item for item in group[:index + 1] if timestamp(item["timestamp"]) >= start]
            score, signals = evaluate(window, config)
            if not signals:
                continue
            current = (score, len(signals), len(window))
            if best is None or current > best[0]:
                best = (current, window, signals)
        if best is None:
            continue
        (score, _, _), window, signals = best
        disposition = status(score, config)
        details = [{"id": name, "why": WEIGHTS[name], "weight": config["weights"][name],
                    "event_ids": [event["event_id"] for event in evidence(signals[name])]}
                   for name in sorted(signals)]
        findings.append({"group": key, "group_id": digest(window), "confidence": score, "status": disposition,
                         "window_start": utc(timestamp(window[0]["timestamp"])),
                         "window_end": utc(timestamp(window[-1]["timestamp"])), "signals": details,
                         "evidence": evidence(window), "actions": actions(signals, disposition),
                         "why": "Correlated behavioral evidence; no single IOC proves ARTEX attribution."})
    findings.sort(key=lambda finding: (-finding["confidence"], finding["group"]))
    return {"schema_version": 1, "organization": config["organization"], "environment": config["environment"],
            "as_of": utc(as_of), "event_count": len(events), "group_count": len(groups),
            "findings": findings, "suppressed": sorted(suppressed, key=lambda item: item["event_id"]),
            "confidence_note": "Heuristic score, not a probability or attribution; overlapping tools and benign activity can look similar.",
            "execution_mode": "offline; no network or live actions"}


def approve(report, group, action_ids, ticket, approver):
    if not group and not action_ids and not ticket and not approver:
        return report
    if not (group and action_ids and ticket and approver):
        raise DataError("approval requires --group, --approve, --ticket and --approver together")
    identifier(group, "group")
    text(ticket, "ticket")
    text(approver, "approver")
    if len(set(action_ids)) != len(action_ids):
        raise DataError("duplicate approval action")
    finding = next((item for item in report["findings"] if item["group"] == group), None)
    if not finding:
        raise DataError("approval group has no finding")
    if finding["status"] != "containment_review":
        raise DataError("group has not reached the containment review threshold")
    for action_id in action_ids:
        action = next((item for item in finding["actions"] if item["action_id"] == action_id), None)
        if action is None or not action["eligible_for_approval"]:
            raise DataError("action is not eligible for this group")
    for action in finding["actions"]:
        if action["action_id"] in action_ids:
            action.update(approved=True, ticket=ticket, approver=approver)
    report["execution_mode"] = "dry-run only; approval recorded in output, no action executed"
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("detect", "plan"))
    parser.add_argument("--config", default=str(Path(__file__).with_name("policy.example.json")))
    parser.add_argument("--input", action="append", required=True, help="JSONL path; repeatable, or - for stdin")
    parser.add_argument("--as-of", help="UTC reference for scanner expiry; default current time")
    parser.add_argument("--output", default="-", help="JSON output path; default stdout")
    parser.add_argument("--dry-run", action="store_true", help="explicitly select dry-run (always enforced)")
    parser.add_argument("--group", help="exact finding group to approve (plan only)")
    parser.add_argument("--approve", action="append", default=[], help="exact action ID to approve; repeatable (plan only)")
    parser.add_argument("--ticket", help="incident change ticket for manual approval (plan only)")
    parser.add_argument("--approver", help="named human approver (plan only)")
    args = parser.parse_args(argv)
    try:
        if args.command == "detect" and (args.group or args.approve or args.ticket or args.approver):
            raise DataError("approval flags are only valid for plan")
        config = policy(load(args.config))
        as_of = timestamp(args.as_of) if args.as_of else datetime.now(timezone.utc)
        if args.input.count("-") > 1:
            raise DataError("stdin may only be supplied once")
        if args.output != "-" and Path(args.output).resolve() in {Path(path).resolve() for path in args.input + [args.config] if path != "-"}:
            raise DataError("output cannot overwrite an input or policy")
        report = detect(read_events(args.input), config, as_of)
        if args.command == "plan":
            approve(report, args.group, args.approve, args.ticket, args.approver)
        rendered = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
        if args.output == "-":
            sys.stdout.write(rendered)
        else:
            Path(args.output).write_text(rendered, encoding="utf-8")
        return 1 if any(item["status"] != "observe" for item in report["findings"]) else 0
    except (DataError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
