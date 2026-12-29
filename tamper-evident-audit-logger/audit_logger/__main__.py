"""Command-line interface for the offline audit logger."""

import argparse
import json
import sys
from pathlib import Path

from .logger import AuditError, AuditIOError, AuditIntegrityError, AuditLogger, Policy, canonical, decode_json


def read_input(value):
    if value is None:
        return None
    if value == "-":
        return decode_json(sys.stdin.read())
    if value.startswith("@"):
        try:
            return decode_json(Path(value[1:]).read_text(encoding="utf-8"))
        except (OSError, UnicodeError) as exc:
            raise AuditError(f"cannot read input file: {exc}") from exc
    return decode_json(value)


def logger(args):
    return AuditLogger(args.log, policy=args.policy, key_env=args.key_env, key_file=args.key_file)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", help="policy JSON (default: bundled example)")
    parser.add_argument("--key-env", help="HMAC key environment variable (explicitly enables signing)")
    parser.add_argument("--key-file", help="HMAC key file (explicitly enables signing)")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("record", "verify", "checkpoint", "demo"):
        sub = commands.add_parser(name)
        sub.add_argument("--log", required=True, help="audit JSONL path")
        sub.add_argument("--policy", default=argparse.SUPPRESS, help="policy JSON (default: bundled example)")
        sub.add_argument("--key-env", default=argparse.SUPPRESS, help="HMAC key environment variable")
        sub.add_argument("--key-file", default=argparse.SUPPRESS, help="HMAC key file")
        if name == "record":
            sub.add_argument("--input", help="event JSON, @file or - for stdin; overrides field options")
            sub.add_argument("--agent")
            sub.add_argument("--session-id")
            sub.add_argument("--tool")
            sub.add_argument("--phase", default="event", choices=("decision", "attempt", "outcome", "event"))
            sub.add_argument("--event-id")
            sub.add_argument("--correlation-id")
            sub.add_argument("--timestamp")
            sub.add_argument("--decision", choices=("allow", "deny", "review"))
            sub.add_argument("--reason")
            sub.add_argument("--arguments", help="requested argument JSON, @file or -")
            sub.add_argument("--executed-arguments", help="executed argument JSON, @file or -")
            sub.add_argument("--result", help="result JSON, @file or -")
        if name == "verify":
            sub.add_argument("--checkpoint", help="trusted head checkpoint; exact by default")
            sub.add_argument("--allow-growth", action="store_true", help="allow a valid suffix after a trusted checkpoint")
            sub.add_argument("--require-checkpoint", action="store_true")
        if name == "checkpoint":
            sub.add_argument("--output", help="checkpoint output file (default: stdout)")
            sub.add_argument("--force", action="store_true", help="intentionally replace a checkpoint")
    args = parser.parse_args(argv)
    try:
        instance = logger(args)
        if args.command == "record":
            data = read_input(args.input)
            if data is not None:
                if not isinstance(data, dict):
                    raise AuditError("record input must be an object")
                allowed = {"agent", "session_id", "tool", "phase", "event_id", "correlation_id", "timestamp", "timestamp_value",
                           "decision", "reason", "requested_arguments", "executed_arguments", "executed",
                           "execution_authorized", "outcome", "result", "error", "metadata", "arguments"}
                if set(data) - allowed:
                    raise AuditError(f"unknown event fields: {', '.join(sorted(set(data) - allowed))}")
                if "arguments" in data:
                    if "requested_arguments" in data:
                        raise AuditError("use arguments or requested_arguments, not both")
                    data["requested_arguments"] = data.pop("arguments")
                if "timestamp" in data:
                    if "timestamp_value" in data:
                        raise AuditError("use timestamp or timestamp_value, not both")
                    data["timestamp_value"] = data.pop("timestamp")
                if not all(field in data for field in ("agent", "session_id", "tool")):
                    raise AuditError("record input requires agent, session_id and tool")
            else:
                if not all((args.agent, args.session_id, args.tool)):
                    raise AuditError("record requires --agent, --session-id and --tool")
                data = {"agent": args.agent, "session_id": args.session_id, "tool": args.tool,
                        "phase": args.phase, "event_id": args.event_id, "correlation_id": args.correlation_id,
                        "timestamp_value": args.timestamp, "decision": args.decision, "reason": args.reason,
                        "requested_arguments": read_input(args.arguments),
                        "executed_arguments": read_input(args.executed_arguments), "result": read_input(args.result)}
            result = instance.record(**data)
        elif args.command == "checkpoint":
            result = instance.checkpoint(args.output, args.force)
        elif args.command == "verify":
            if args.require_checkpoint and not args.checkpoint:
                raise AuditError("--require-checkpoint needs --checkpoint")
            result = instance.verify(args.checkpoint, args.allow_growth)
        else:
            from examples.integration import demo
            result = demo(instance)
        if args.command != "checkpoint" or not args.output:
            print(canonical(result))
        return 0
    except AuditIntegrityError as exc:
        print(canonical({"error": str(exc), "code": "integrity"}), file=sys.stderr)
        return 1
    except (AuditError, AuditIOError, RecursionError) as exc:
        print(canonical({"error": str(exc), "code": "operational"}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
