"""Offline integration sketch: gate before constructing model/tool calls."""

import json
import sys

from firewall import FirewallError, scan
from firewall.engine import DuplicateKeyError, unique_object


def model_adapter(request):
    """Replace with a model adapter; this demonstration never calls a service."""
    return {"example_only": "model would be called", "message_count": len(request["messages"])}


def handle(request):
    screening = scan(request)
    if not screening["forward_to_llm"]:
        return {"status": screening["decision"], "screening": screening}
    # Keep channel provenance in model messages; never promote tool/web output to system.
    return {"status": "forwarded", "screening": screening, "model": model_adapter(request)}


if __name__ == "__main__":
    try:
        result = handle(json.load(sys.stdin, object_pairs_hook=unique_object))
    except (FirewallError, UnicodeError, json.JSONDecodeError, DuplicateKeyError) as error:
        message = str(error) if isinstance(error, FirewallError) else "Cannot read request JSON"
        print(json.dumps({"schema_version": 1, "error": message}), file=sys.stderr)
        sys.exit(2)
    print(json.dumps(result, indent=2))
    sys.exit({"allow": 0, "review": 10, "block": 11}[result["screening"]["decision"]])
