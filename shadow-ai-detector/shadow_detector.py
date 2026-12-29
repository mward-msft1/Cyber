#!/usr/bin/env python3
"""Offline, privacy-conscious LLM endpoint and model telemetry detector."""

import argparse
import csv
import ipaddress
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


SOURCES = {"proxy", "dns", "gateway"}
RULES = {
    "UNAPPROVED_ENDPOINT": ("high", "Unapproved LLM endpoint",
                            "Destination matches a known LLM endpoint but is not approved.",
                            "Verify the owner and business approval; investigate or block according to policy."),
    "UNKNOWN_EXTERNAL_ENDPOINT": ("medium", "Unknown external endpoint",
                                  "Destination is external and not in an approved or known LLM list.",
                                  "Classify the destination with the owner; this rule is not proof of LLM usage."),
    "DENIED_MODEL": ("high", "Explicitly denied model",
                     "Observed model matches an explicitly denied model or alias.",
                     "Verify model visibility and owner; stop use and investigate according to policy."),
    "UNAPPROVED_MODEL": ("medium", "Unapproved model",
                         "Observed model is not approved for this endpoint, or the endpoint is unapproved.",
                         "Verify model/alias and owner; approve explicitly or investigate according to policy."),
}
FIELDS = ("source", "timestamp", "event_id", "source_id", "environment", "host", "url", "path", "model")
CSV_FIELDS = ("rule_id", "severity", "title", "reason", "recommendation", "event_id", "timestamp",
              "source", "source_id", "environment", "host", "provider", "model", "allowlist_id")
HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
MODEL_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
MAX_EVENT_BYTES = 64 * 1024
MAX_CONFIG_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 128


class ConfigError(ValueError):
    pass


class InputError(ValueError):
    pass


class DuplicateKeyError(ValueError):
    pass


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError("duplicate JSON object key")
        result[key] = value
    return result


def decode_json(value):
    depth = 0
    in_string = False
    escaped = False
    for character in value:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting too deep")
        elif character in "]}":
            depth -= 1
    try:
        return json.loads(value, object_pairs_hook=unique_object)
    except DuplicateKeyError:
        raise
    except json.JSONDecodeError:
        raise ValueError("invalid JSON") from None
    except RecursionError:
        raise ValueError("JSON nesting too deep") from None
    except ValueError:
        raise ValueError("invalid JSON value") from None


def bounded_text(value, limit, label):
    try:
        byte_length = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError(f"{label} contains invalid UTF-8") from None
    if len(value) > limit or byte_length > limit:
        raise ValueError(f"{label} exceeds {limit} bytes")
    return value


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("must be an ISO-8601 timestamp with timezone")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("must be an ISO-8601 timestamp with timezone") from None


def text(value, label, max_length=300):
    if not isinstance(value, str) or not value.strip() or len(value) > max_length or any(
            ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError(f"{label} must be a nonempty string of at most {max_length} printable characters")
    return value.strip()


def string_list(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label} must be an array")
    return [text(item, label) for item in value]


def hostname(value):
    value = text(value, "host", 253).lower()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if value.endswith("."):
        value = value[:-1]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if (len(value) > 253 or not all(HOST_LABEL.fullmatch(label) for label in value.split("."))):
        raise ValueError("host must be a DNS hostname or IP literal, without scheme, path or port")
    return value


def host_from_field(value):
    value = text(value, "host", 253)
    if ":" in value and not value.startswith("["):
        try:
            ipaddress.ip_address(value)
        except ValueError:
            if value.count(":") == 1:
                host, port = value.rsplit(":", 1)
                if port.isascii() and port.isdigit() and 0 < int(port) < 65536:
                    return hostname(host)
    if value.startswith("[") and "]:" in value:
        host, port = value.rsplit(":", 1)
        if port.isascii() and port.isdigit() and 0 < int(port) < 65536:
            return hostname(host)
    return hostname(value)


def from_url(value):
    value = text(value, "url", 4096)
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or "@" in parsed.netloc:
            raise ValueError
        if parsed.port is not None and not 0 < parsed.port < 65536:
            raise ValueError
        return hostname(parsed.hostname), parsed.path
    except (ValueError, UnicodeError):
        raise ValueError("url must be an absolute http(s) URL with a valid host and port") from None


def host_pattern(value):
    value = text(value, "host pattern", 253).lower()
    wildcard = value.startswith("*.")
    host = hostname(value[2:] if wildcard else value)
    if wildcard:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("IP literals cannot use wildcard host patterns")
    return ("*." if wildcard else "") + host


def host_matches(host, patterns):
    if not host:
        return False
    for pattern in patterns:
        if pattern.startswith("*."):
            suffix = pattern[2:]
            if host.endswith("." + suffix):
                return True
        elif host == pattern:
            return True
    return False


def internal_host_matches(host, patterns):
    return host_matches(host, patterns) or any(
        host == pattern or host.endswith("." + pattern)
        for pattern in patterns if not pattern.startswith("*."))


def model_name(value):
    value = text(value, "model", 200)
    if not MODEL_PATTERN.fullmatch(value):
        raise ValueError("model must contain only letters, digits, dots, underscores, slashes, colons or hyphens")
    return value


def normalized_model(value):
    return value.casefold()


def compile_patterns(value):
    patterns = []
    for pattern in string_list(value, "model_path_patterns"):
        try:
            compiled = re.compile(pattern)
        except re.error:
            raise ValueError("model_path_patterns contains an invalid regular expression") from None
        if "model" not in compiled.groupindex:
            raise ValueError("model_path_patterns entries need a named (?P<model>...) capture")
        patterns.append(compiled)
    return patterns


def load_config(path):
    try:
        with open(path, encoding="utf-8") as handle:
            config = decode_json(bounded_text(handle.read(MAX_CONFIG_BYTES + 1), MAX_CONFIG_BYTES, "config"))
    except UnicodeError:
        raise ConfigError("cannot read config: invalid UTF-8") from None
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read config: {exc}") from None
    if not isinstance(config, dict):
        raise ConfigError("config must be a JSON object")
    try:
        for key in ("organization", "environment"):
            config[key] = text(config[key], key)
        if not isinstance(config["fields"], dict):
            raise ValueError("fields must be an object")
        config["fields"] = {key: text(config["fields"].get(key, key), f"fields.{key}") for key in FIELDS}
        if not isinstance(config["fields_by_source"], dict):
            raise ValueError("fields_by_source must be an object")
        for source, fields in config["fields_by_source"].items():
            if (source not in SOURCES or not isinstance(fields, dict) or set(fields) - set(FIELDS)
                    or "source" in fields):
                raise ValueError("fields_by_source must map supported sources to known field names")
            config["fields_by_source"][source] = {
                key: text(value, f"fields_by_source.{source}.{key}") for key, value in fields.items()
            }
        for key in ("internal_domains", "denied_models"):
            config[key] = string_list(config[key], key)
        config["internal_domains"] = [host_pattern(host) for host in config["internal_domains"]]
        config["denied_models"] = [normalized_model(model_name(model)) for model in config["denied_models"]]
        for key in ("allow_unlisted_models", "flag_unknown_external_hosts"):
            if not isinstance(config[key], bool):
                raise ValueError(f"{key} must be a boolean")
        for key in ("approved_provider_endpoints", "known_llm_endpoints"):
            if not isinstance(config[key], list):
                raise ValueError(f"{key} must be an array")
            for entry in config[key]:
                if not isinstance(entry, dict):
                    raise ValueError(f"{key} entries must be objects")
                entry["provider"] = text(entry["provider"], "provider")
                entry["hosts"] = [host_pattern(host) for host in string_list(entry["hosts"], "hosts")]
                if key == "approved_provider_endpoints":
                    entry["allowed_models"] = [normalized_model(model_name(model)) for model in
                                               string_list(entry["allowed_models"], "allowed_models")]
                    entry["denied_models"] = [normalized_model(model_name(model)) for model in
                                              string_list(entry.get("denied_models", []), "denied_models")]
                    if not isinstance(entry.get("model_aliases", {}), dict):
                        raise ValueError("model_aliases must be an object")
                    aliases = {}
                    for alias, target in entry.get("model_aliases", {}).items():
                        alias = normalized_model(model_name(alias))
                        target = model_name(target)
                        if alias in aliases and normalized_model(aliases[alias]) != normalized_model(target):
                            raise ValueError("model_aliases contains conflicting case-insensitive aliases")
                        aliases[alias] = target
                    entry["model_aliases"] = aliases
                    entry["model_path_patterns"] = compile_patterns(entry.get("model_path_patterns", []))
        if not isinstance(config["allowlist"], list):
            raise ValueError("allowlist must be an array")
        seen_ids = set()
        for entry in config["allowlist"]:
            if not isinstance(entry, dict):
                raise ValueError("allowlist entries must be objects")
            entry["id"] = text(entry["id"], "allowlist.id")
            if entry["id"] in seen_ids:
                raise ValueError("allowlist IDs must be unique")
            seen_ids.add(entry["id"])
            entry["hosts"] = [host_pattern(host) for host in string_list(entry["hosts"], "hosts")]
            entry["sources"] = string_list(entry.get("sources", []), "sources")
            entry["environments"] = string_list(entry.get("environments", []), "environments")
            if set(entry["sources"]) - SOURCES:
                raise ValueError("allowlist sources must be proxy, dns or gateway")
            entry["models"] = [normalized_model(model_name(model)) for model in
                               string_list(entry.get("models", []), "models")]
            entry["rule_ids"] = string_list(entry["rule_ids"], "rule_ids")
            if not entry["rule_ids"] or set(entry["rule_ids"]) - set(RULES):
                raise ValueError("allowlist rule_ids must name supported rules")
            text(entry["reason"], "allowlist.reason")
            entry["expires_at"] = timestamp(entry["expires_at"])
        policy = config["review_policy"]
        if not isinstance(policy, dict):
            raise ValueError("review_policy must be an object")
        for key in ("owner", "escalation", "allowlist_change_process", "minimum_evidence", "false_positive_actions"):
            text(policy[key], f"review_policy.{key}")
        if type(policy["triage_sla_hours"]) is not int or policy["triage_sla_hours"] < 1:
            raise ValueError("review_policy.triage_sla_hours must be a positive integer")
    except (KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, KeyError):
            raise ConfigError(f"missing config key: {exc.args[0]}") from None
        if isinstance(exc, TypeError):
            raise ConfigError("invalid config structure") from None
        raise ConfigError(str(exc)) from None
    return config


def field(event, config, source, key):
    mapped = config["fields_by_source"].get(source, {}).get(key, config["fields"][key])
    value = event
    for part in mapped.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def optional_text(value, key):
    if value is None or value == "":
        return None
    return text(value, key)


def parse_event(event, config, override, index):
    if not isinstance(event, dict):
        raise InputError("event must be a JSON object")
    source = field(event, config, None, "source")
    if source is None or source == "":
        source = override
    if not isinstance(source, str) or source.lower() not in SOURCES:
        raise InputError("source must be proxy, dns or gateway (or use --source)")
    source = source.lower()
    host_value = field(event, config, source, "host")
    url = field(event, config, source, "url")
    path = field(event, config, source, "path")
    if path is not None and path != "":
        path = text(path, "path", 4096)
        if not path.startswith("/") or "?" in path or "#" in path:
            raise InputError("path must start with / and exclude query strings and fragments")
    else:
        path = None
    if host_value is not None and host_value != "":
        host = host_from_field(host_value)
        if url is not None and url != "":
            url_host, url_path = from_url(url)
            if host != url_host:
                raise InputError("host and URL host disagree; resolve telemetry ambiguity")
            path = path or url_path
    elif url is not None and url != "":
        host, path_from_url = from_url(url)
        path = path or path_from_url
    else:
        host = None
    model = field(event, config, source, "model") if source != "dns" else None
    model = model_name(model) if model is not None and model != "" else None
    when = field(event, config, source, "timestamp")
    if when is not None and when != "":
        when = timestamp(when).isoformat().replace("+00:00", "Z")
    else:
        when = None
    environment = optional_text(field(event, config, source, "environment"), "environment") or config["environment"]
    source_id = optional_text(field(event, config, source, "source_id"), "source_id")
    event_id = optional_text(field(event, config, source, "event_id"), "event_id") or f"line:{index}"
    return {"source": source, "host": host, "path": path, "model": model, "timestamp": when,
            "environment": environment, "source_id": source_id, "event_id": event_id}


def matching_provider(host, entries):
    matches = []
    for index, entry in enumerate(entries):
        for pattern in entry["hosts"]:
            if host_matches(host, [pattern]):
                matches.append((not pattern.startswith("*."), len(pattern), -index, entry))
    return max(matches, key=lambda match: match[:3])[3] if matches else None


def extract_model(event, provider):
    model = event["model"]
    if not model and event["path"] and provider and event["source"] != "dns":
        for pattern in provider.get("model_path_patterns", []):
            match = pattern.search(event["path"])
            if match and match.group("model"):
                model = model_name(match.group("model"))
                break
    if not model:
        return None
    if provider and normalized_model(model) in provider["model_aliases"]:
        return provider["model_aliases"][normalized_model(model)]
    return model


def exception_for(config, event, rule_id, now):
    for entry in config["allowlist"]:
        if (entry["expires_at"] <= now or rule_id not in entry["rule_ids"]
                or not host_matches(event["host"], entry["hosts"])
                or (entry["sources"] and event["source"] not in entry["sources"])
                or (entry["environments"] and event["environment"] not in entry["environments"])
                or (entry["models"] and (not event["model"] or
                    normalized_model(event["model"]) not in entry["models"]))):
            continue
        return entry["id"]
    return None


def finding(rule_id, event, provider, reason=None):
    severity, title, default_reason, recommendation = RULES[rule_id]
    return {"rule_id": rule_id, "severity": severity, "title": title, "reason": reason or default_reason,
            "recommendation": recommendation, "event_id": event["event_id"], "timestamp": event["timestamp"],
            "source": event["source"], "source_id": event["source_id"], "environment": event["environment"],
            "host": event["host"], "provider": provider["provider"] if provider else None,
            "model": event["model"]}


def analyze(event, config, now, summary):
    if not event["host"]:
        summary["skipped_no_destination"] += 1
        return [], []
    host = event["host"]
    provider = matching_provider(host, config["approved_provider_endpoints"])
    known = matching_provider(host, config["known_llm_endpoints"])
    try:
        ipaddress.ip_address(host)
        if not provider and not known:
            summary["skipped_ip_only"] += 1
            return [], []
    except ValueError:
        pass
    event["model"] = extract_model(event, provider)
    if provider:
        summary["approved_endpoint_events"] += 1
    if event["model"]:
        summary["model_visible_events"] += 1
    elif known or provider:
        summary["llm_events_without_model"] += 1
    if event["source"] == "dns" and (known or provider):
        summary["dns_llm_events"] += 1
    rules = []
    if not provider and known:
        rules.append(("UNAPPROVED_ENDPOINT", known, None))
    elif not provider and not internal_host_matches(host, config["internal_domains"]) and config["flag_unknown_external_hosts"]:
        rules.append(("UNKNOWN_EXTERNAL_ENDPOINT", None, None))
    if event["model"]:
        model = normalized_model(event["model"])
        if (model in config["denied_models"] or (provider and model in provider["denied_models"])):
            rules.append(("DENIED_MODEL", provider or known, None))
        elif not provider:
            rules.append(("UNAPPROVED_MODEL", known, "Model is visible, but the endpoint is not approved."))
        elif model not in provider["allowed_models"] and not config["allow_unlisted_models"]:
            rules.append(("UNAPPROVED_MODEL", provider, None))
        elif model in provider["allowed_models"]:
            summary["approved_model_events"] += 1
    findings, suppressed = [], []
    for rule_id, entry, reason in rules:
        result = finding(rule_id, event, entry, reason)
        exception = exception_for(config, event, rule_id, now)
        if exception:
            result["allowlist_id"] = exception
            suppressed.append(result)
        else:
            findings.append(result)
    return findings, suppressed


def empty_summary():
    return {"total_events": 0, "approved_endpoint_events": 0, "model_visible_events": 0,
            "approved_model_events": 0, "llm_events_without_model": 0, "dns_llm_events": 0,
            "skipped_no_destination": 0, "skipped_ip_only": 0, "findings": 0, "suppressed_findings": 0,
            "by_rule": {rule: 0 for rule in RULES}}


def read_events(paths, config, override):
    summary = empty_summary()
    findings, suppressed = [], []
    index = 0
    for path in paths:
        try:
            if path == "-":
                handle = sys.stdin
                for record in handle_events(handle, config, override, summary, findings, suppressed, index):
                    index = record
            else:
                with open(path, encoding="utf-8") as handle:
                    for record in handle_events(handle, config, override, summary, findings, suppressed, index):
                        index = record
        except UnicodeError:
            raise InputError(f"cannot read input {path}: invalid UTF-8") from None
        except OSError as exc:
            raise InputError(f"cannot read input {path}: {exc}") from None
        except InputError as exc:
            raise InputError(f"{path}: {exc}") from None
    return summary, findings, suppressed


def handle_events(handle, config, override, summary, findings, suppressed, index):
    now = config["_now"]
    line_number = 0
    while True:
        line = handle.readline(MAX_EVENT_BYTES + 1)
        if not line:
            break
        line_number += 1
        try:
            bounded_text(line, MAX_EVENT_BYTES, "JSONL record")
        except ValueError as exc:
            raise InputError(f"input line {line_number}, record {index + 1}: {exc}") from None
        if not line.strip():
            continue
        index += 1
        try:
            try:
                event = decode_json(line)
            except ValueError as exc:
                raise InputError(str(exc)) from None
            event = parse_event(event, config, override, index)
            active, ignored = analyze(event, config, now, summary)
        except (InputError, ValueError) as exc:
            raise InputError(f"input line {line_number}, record {index}: {exc}") from None
        summary["total_events"] += 1
        findings.extend(active)
        suppressed.extend(ignored)
        for item in active:
            summary["by_rule"][item["rule_id"]] += 1
        yield index
    summary["findings"] = len(findings)
    summary["suppressed_findings"] = len(suppressed)


def write_output(args, config, summary, findings, suppressed):
    if args.format == "csv":
        rows = findings + suppressed if args.include_suppressed else findings
        if args.output == "-":
            write_csv(sys.stdout, rows)
        else:
            with open(args.output, "w", encoding="utf-8", newline="") as handle:
                write_csv(handle, rows)
    else:
        result = {"schema_version": 1, "organization": config["organization"], "environment": config["environment"],
                  "review_policy": config["review_policy"], "summary": summary, "findings": findings}
        if args.include_suppressed:
            result["suppressed"] = suppressed
        payload = json.dumps(result, indent=2, ensure_ascii=True) + "\n"
        if args.output == "-":
            sys.stdout.write(payload)
        else:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(payload)


def write_csv(handle, rows):
    writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: "'" + value if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@"))
                         else value for key, value in row.items()})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=str(Path(__file__).with_name("config") / "customer-config.json"),
                        help="JSON policy configuration")
    parser.add_argument("--input", action="append", default=[], metavar="PATH",
                        help="JSONL input; repeat to combine files; use - for stdin (default)")
    parser.add_argument("--source", choices=sorted(SOURCES), help="override source when absent in every input record")
    parser.add_argument("--format", choices=("json", "csv"), default="json", help="output format (default: json)")
    parser.add_argument("--output", default="-", metavar="PATH", help="output file; - is stdout (default)")
    parser.add_argument("--include-suppressed", action="store_true", help="include allowlisted findings for auditing")
    parser.add_argument("--as-of", help="override current UTC time for expiry checks (ISO-8601 with timezone)")
    args = parser.parse_args(argv)
    if args.input.count("-") > 1:
        parser.error("stdin (-) may only be supplied once")
    try:
        if args.output != "-":
            output_path = Path(args.output).resolve()
            if any(path != "-" and (Path(path).resolve() == output_path or
                    (output_path.exists() and Path(path).exists() and output_path.samefile(path)))
                   for path in args.input):
                raise InputError("output must not overwrite an input file")
        config = load_config(args.config)
        config["_now"] = timestamp(args.as_of) if args.as_of else datetime.now(timezone.utc)
        summary, findings, suppressed = read_events(args.input or ["-"], config, args.source)
        write_output(args, config, summary, findings, suppressed)
    except (ConfigError, InputError, OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
