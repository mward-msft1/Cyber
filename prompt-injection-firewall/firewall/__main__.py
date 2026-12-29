"""Command-line interface for the prompt injection firewall."""

import argparse
import json
import sys

from .engine import DuplicateKeyError, FirewallError, load_policy, scan, unique_object


class JSONArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        print(json.dumps({"schema_version": 1, "error": "Invalid CLI arguments; use --help for usage."}),
              file=sys.stderr)
        self.exit(2)


def main(argv=None):
    parser = JSONArgumentParser(description="Screen direct and indirect LLM inputs without forwarding them.")
    parser.add_argument("file", nargs="?", help="request JSON file; '-' or omitted reads stdin")
    parser.add_argument("--file", dest="named_file", help="request JSON file (alternative to positional)")
    parser.add_argument("--config", help="policy JSON file (default: bundled policy.example.json)")
    parser.add_argument("--text", help="screen a single message instead of reading a request")
    parser.add_argument("--channel", help="channel for --text (default: user)")
    parser.add_argument("--action", help="optional approved downstream action for --text or a request")
    parser.add_argument("--pretty", action="store_true", help="indent JSON output")
    args = parser.parse_args(argv)
    if args.named_file and args.file:
        parser.error("use either a positional file or --file, not both")
    if args.text is not None and (args.file or args.named_file):
        parser.error("--text cannot be combined with a file")
    if args.text is None and args.channel is not None:
        parser.error("--channel is only valid with --text")
    try:
        policy = load_policy(args.config)
        if args.text is not None:
            data = {"messages": [{"channel": args.channel if args.channel is not None else "user",
                                   "text": args.text}]}
        else:
            path = args.named_file or args.file
            if path and path != "-":
                try:
                    with open(path, encoding="utf-8") as stream:
                        data = json.load(stream, object_pairs_hook=unique_object)
                except (OSError, UnicodeError, json.JSONDecodeError, DuplicateKeyError) as error:
                    raise FirewallError(f"Cannot read request JSON: {type(error).__name__}") from None
            else:
                try:
                    data = json.load(sys.stdin, object_pairs_hook=unique_object)
                except (UnicodeError, json.JSONDecodeError, DuplicateKeyError) as error:
                    raise FirewallError(f"Cannot read request JSON: {type(error).__name__}") from None
        if args.action is not None:
            if not isinstance(data, dict):
                raise FirewallError("request must be an object")
            if "action" in data and data["action"] != args.action:
                raise FirewallError("--action conflicts with the request action")
            data["action"] = args.action
        result = scan(data, policy)
    except FirewallError as error:
        print(json.dumps({"schema_version": 1, "error": str(error)}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2 if args.pretty else None, ensure_ascii=True))
    return {"allow": 0, "review": 10, "block": 11}[result["decision"]]


if __name__ == "__main__":
    sys.exit(main())
