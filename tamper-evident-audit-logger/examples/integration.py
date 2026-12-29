"""No-network integration showing allow, deny and failure auditing."""

import argparse
import json

from audit_logger import AuditLogger


def demo(logger):
    def lookup(arguments):
        return {"ticket": arguments["ticket"], "status": "open"}

    def fail(arguments):
        raise RuntimeError("synthetic failure; raw message is not logged")

    allowed = logger.run_tool("lookup_ticket", lookup, agent="support-agent", session_id="session-demo",
                              correlation_id="demo-allow", decision="allow", reason="approved read-only tool",
                              arguments={"ticket": "TKT-42", "nested": {"api_key": "synthetic-key"}})
    denied = logger.run_tool("delete_ticket", lambda args: None, agent="support-agent", session_id="session-demo",
                             correlation_id="demo-deny", decision="deny", reason="deletion is not approved",
                             arguments={"ticket": "TKT-42"})
    try:
        logger.run_tool("lookup_ticket", fail, agent="support-agent", session_id="session-demo",
                        correlation_id="demo-fail", decision="allow", reason="approved tool failure demonstration",
                        arguments={"ticket": "TKT-99"})
    except RuntimeError:
        failed = True
    else:
        failed = False
    return {"allowed": allowed["executed"], "denied": not denied["executed"], "failure_audited": failed,
            "log": str(logger.path)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", required=True)
    args = parser.parse_args()
    print(json.dumps(demo(AuditLogger(args.log)), sort_keys=True))
