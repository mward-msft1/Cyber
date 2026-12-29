"""Append-only audit records, optional HMAC signing and offline verification."""

import contextlib
import datetime
import fnmatch
import hashlib
import hmac
import json
import math
import os
import re
import stat
import tempfile
import uuid
from pathlib import Path


VERSION = 1
GENESIS = "0" * 64
REDACTED = "[REDACTED]"
TRUNCATED = "[TRUNCATED]"
DECISIONS = {"allow", "deny", "review"}
PHASES = {"decision", "attempt", "outcome", "event"}
OUTCOMES = {"success", "failure", "not_executed"}
MANDATORY_FIELDS = {
    "*password*", "*passwd*", "*secret*", "*token*", "*api_key*", "*apikey*",
    "*authorization*", "*cookie*", "*credential*", "*private_key*", "*access_key*",
    "auth", "bearer", "*signing_key*", "*encryption_key*",
}
CREDENTIAL_TEXT = [
    re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}"),
    re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|authorization|credential)\s*[:=]\s*[^\s,;\"']+"),
    re.compile(r"\b(?:sk|ghp|github_pat)_[A-Za-z0-9_-]{12,}"),
    re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----"),
]
PII_TEXT = [
    re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"),
]


class AuditError(Exception):
    """Base error for caller-visible audit failures."""


class AuditIOError(AuditError):
    """A file, locking or durability operation failed."""


class AuditIntegrityError(AuditError):
    """An existing chain or checkpoint is not trustworthy."""


class VerificationError(AuditIntegrityError):
    """Verification failed."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def unique_object(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError(f"duplicate JSON key {key!r}")
        data[key] = value
    return data


def decode_json(text):
    try:
        return json.loads(text, object_pairs_hook=unique_object,
                          parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid JSON constant {value}")))
    except (ValueError, RecursionError) as exc:
        raise AuditError(f"invalid JSON: {exc}") from exc


def require_text(value, field):
    if not isinstance(value, str) or not value.strip() or len(value) > 1024 or "\n" in value or "\r" in value:
        raise AuditError(f"{field} must be a nonempty single-line string of at most 1024 characters")
    return value


def timestamp(value=None):
    if value is None:
        return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    if not isinstance(value, str):
        raise AuditError("timestamp must be an ISO-8601 string with timezone")
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("timezone missing")
        return parsed.astimezone(datetime.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except ValueError as exc:
        raise AuditError("timestamp must be an ISO-8601 string with timezone") from exc


def identifier(value=None):
    return str(uuid.uuid4()) if value is None else require_text(value, "identifier")


def sensitive(key, patterns):
    key = re.sub(r"[-\s]+", "_", key).lower()
    return any(fnmatch.fnmatchcase(key, pattern.lower()) for pattern in MANDATORY_FIELDS | set(patterns))


def scrub_text(value, pii):
    for pattern in CREDENTIAL_TEXT:
        value = pattern.sub(REDACTED, value)
    if pii:
        for pattern in PII_TEXT:
            value = pattern.sub(REDACTED, value)
    return value


class Policy:
    def __init__(self, data):
        if not isinstance(data, dict) or type(data.get("schema_version")) is not int or data["schema_version"] != VERSION:
            raise AuditError("policy schema_version must be integer 1")
        for field in ("organization", "environment", "owner"):
            if field in data and (not isinstance(data[field], str) or len(data[field]) > 1024):
                raise AuditError(f"policy {field} must be a string of at most 1024 characters")
        if data.get("file_mode") not in ("0600", "0640"):
            raise AuditError("policy file_mode must be 0600 or 0640")
        fields = data.get("redact_fields")
        if not isinstance(fields, list) or not all(isinstance(x, str) and x.strip() for x in fields):
            raise AuditError("policy redact_fields must be an array of nonempty strings")
        for field in ("scrub_pii_patterns", "capture_results"):
            if type(data.get(field)) is not bool:
                raise AuditError(f"policy {field} must be boolean")
        for field, minimum, maximum in (("max_string_length", 1, 1_000_000), ("max_items", 1, 100_000), ("max_depth", 1, 100)):
            if type(data.get(field)) is not int or not minimum <= data[field] <= maximum:
                raise AuditError(f"policy {field} must be an integer from {minimum} to {maximum}")
        signing = data.get("signing")
        if not isinstance(signing, dict) or type(signing.get("enabled")) is not bool:
            raise AuditError("policy signing.enabled must be boolean")
        if signing.get("key_env") is not None and (not isinstance(signing["key_env"], str) or not signing["key_env"]):
            raise AuditError("policy signing.key_env must be a nonempty string or null")
        if signing.get("key_file") is not None and (not isinstance(signing["key_file"], str) or not signing["key_file"]):
            raise AuditError("policy signing.key_file must be a nonempty path string or null")
        if signing.get("key_env") and signing.get("key_file"):
            raise AuditError("policy signing.key_env and key_file are mutually exclusive")
        if signing.get("key_id") is not None and (not isinstance(signing["key_id"], str) or not signing["key_id"] or len(signing["key_id"]) > 128):
            raise AuditError("policy signing.key_id must be a nonempty string of at most 128 characters")
        self.data = data

    @classmethod
    def load(cls, value=None):
        if isinstance(value, cls):
            return value
        if isinstance(value, dict):
            return cls(value)
        path = Path(value) if value is not None else Path(__file__).resolve().parent.parent / "policy.example.json"
        try:
            return cls(decode_json(path.read_text(encoding="utf-8")))
        except (OSError, UnicodeError) as exc:
            raise AuditError(f"cannot read policy {path}: {exc}") from exc

    def sanitize(self, value, field=None, depth=0):
        if field is not None and sensitive(field, self.data["redact_fields"]):
            return REDACTED
        if depth > self.data["max_depth"]:
            return TRUNCATED
        if isinstance(value, str):
            value = scrub_text(value, self.data["scrub_pii_patterns"])
            limit = self.data["max_string_length"]
            return value if len(value) <= limit else value[:limit] + TRUNCATED
        if value is None or type(value) in (bool, int):
            return value
        if type(value) is float:
            if not math.isfinite(value):
                raise AuditError("non-finite numbers cannot be audited")
            return value
        if isinstance(value, (dict, list, tuple)):
            if isinstance(value, dict):
                if not all(isinstance(k, str) for k in value):
                    raise AuditError("audit data mappings require string keys")
                items = list(value.items())
                if len(items) > self.data["max_items"]:
                    result = {key: self.sanitize(val, key, depth + 1) for key, val in items[:self.data["max_items"]]}
                    marker = "__truncated__"
                    while marker in result:
                        marker = "_" + marker
                    result[marker] = len(items) - self.data["max_items"]
                    return result
                return {key: self.sanitize(val, key, depth + 1) for key, val in items}
            if len(value) > self.data["max_items"]:
                return [self.sanitize(item, depth=depth + 1) for item in value[:self.data["max_items"]]] + [f"{TRUNCATED}:{len(value) - self.data['max_items']}"]
            return [self.sanitize(item, depth=depth + 1) for item in value]
        raise AuditError(f"unsupported audit data type {type(value).__name__}; supply JSON-compatible values")


def key_from_options(policy, key=None, key_env=None, key_file=None):
    if sum(value is not None for value in (key, key_env, key_file)) > 1:
        raise AuditError("key, key_env and key_file are mutually exclusive")
    enabled = policy.data["signing"]["enabled"] or key is not None or key_env is not None or key_file is not None
    if key is None and key_env is None and key_file is None and enabled:
        key_env = policy.data["signing"].get("key_env")
        key_file = policy.data["signing"].get("key_file")
    if key is None and key_env:
        key = os.environ.get(key_env)
        if key is None:
            raise AuditError(f"signing key environment variable {key_env} is not set")
    if key is None and key_file:
        try:
            key = Path(key_file).read_bytes().rstrip(b"\r\n")
        except OSError as exc:
            raise AuditError(f"cannot read signing key file: {exc}") from exc
    if isinstance(key, str):
        key = key.encode("utf-8")
    if key is not None and (not isinstance(key, bytes) or len(key) < 16):
        raise AuditError("HMAC key must contain at least 16 bytes")
    if enabled and key is None:
        raise AuditError("signing is enabled but no key is configured")
    return key


def hash_record(record):
    data = {key: value for key, value in record.items() if key not in {"hash", "signature"}}
    return hashlib.sha256(canonical(data).encode("utf-8")).hexdigest()


def sign(record_hash, key):
    return hmac.new(key, record_hash.encode("ascii"), hashlib.sha256).hexdigest()


def fsync_dir(path):
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def locked(path, exclusive, mode=0o600):
    path = Path(path)
    flags = os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if exclusive:
        flags |= os.O_CREAT
    created = False
    try:
        if exclusive:
            try:
                fd = os.open(path, flags | os.O_EXCL, mode)
                created = True
            except FileExistsError:
                fd = os.open(path, flags, mode)
        else:
            fd = os.open(path, flags)
    except OSError as exc:
        raise AuditIOError(f"cannot open audit log {path}: {exc}") from exc
    try:
        if os.name != "nt" and stat.S_IMODE(os.fstat(fd).st_mode) & ~mode:
            raise AuditIOError(f"audit log permissions are broader than configured {mode:04o}: {path}")
        try:
            import fcntl
        except ImportError:
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        if created:
            os.fsync(fd)
            fsync_dir(path.parent)
        yield fd
    except OSError as exc:
        raise AuditIOError(f"audit locking or durability operation failed: {exc}") from exc
    finally:
        os.close(fd)


def validate_record(record, sequence, previous_hash, seen, key, key_id):
    if not isinstance(record, dict):
        raise VerificationError(f"record {sequence}: expected an object")
    if type(record.get("schema_version")) is not int or record["schema_version"] != VERSION:
        raise VerificationError(f"record {sequence}: unsupported schema_version")
    if type(record.get("sequence")) is not int or record["sequence"] != sequence:
        raise VerificationError(f"record {sequence}: sequence mismatch or gap (found {record.get('sequence')!r})")
    def checked(value, field):
        try:
            return require_text(value, field)
        except AuditError as exc:
            raise VerificationError(f"record {sequence}: {exc}") from exc
    event_id = checked(record.get("event_id"), "event_id")
    if event_id in seen:
        raise VerificationError(f"record {sequence}: duplicate event_id")
    for field in ("agent", "session_id", "tool"):
        checked(record.get(field), field)
    if not isinstance(record.get("phase"), str) or record["phase"] not in PHASES:
        raise VerificationError(f"record {sequence}: invalid phase")
    if record.get("decision") is not None:
        decision = record["decision"]
        if not isinstance(decision, dict) or not isinstance(decision.get("status"), str) or decision["status"] not in DECISIONS or not isinstance(decision.get("reason"), str):
            raise VerificationError(f"record {sequence}: invalid decision")
    if record.get("outcome") is not None and (not isinstance(record["outcome"], str) or record["outcome"] not in OUTCOMES):
        raise VerificationError(f"record {sequence}: invalid outcome")
    try:
        timestamp(record.get("timestamp"))
    except AuditError as exc:
        raise VerificationError(f"record {sequence}: {exc}") from exc
    if record.get("previous_hash") != previous_hash:
        raise VerificationError(f"record {sequence}: previous hash mismatch")
    digest = record.get("hash")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) or not hmac.compare_digest(digest, hash_record(record)):
        raise VerificationError(f"record {sequence}: hash mismatch")
    if "signature" in record:
        if key is None:
            raise AuditError("signed audit log requires its HMAC key")
        if not isinstance(record["signature"], str) or not re.fullmatch(r"[0-9a-f]{64}", record["signature"]) or not hmac.compare_digest(record["signature"], sign(digest, key)):
            raise VerificationError(f"record {sequence}: HMAC mismatch")
        if not isinstance(record.get("key_id"), str) or (key_id is not None and record["key_id"] != key_id):
            raise VerificationError(f"record {sequence}: signing key ID mismatch")
    elif key is not None:
        raise VerificationError(f"record {sequence}: signature missing while verification key was supplied")
    elif "key_id" in record:
        raise VerificationError(f"record {sequence}: key ID without signature")
    seen.add(event_id)


def read_records(fd, key=None, key_id=None):
    records = []
    seen = set()
    previous = GENESIS
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), "rb") as stream:
        for number, line in enumerate(stream, 1):
            if not line.endswith(b"\n"):
                raise VerificationError(f"record {number}: truncated line (missing newline)")
            if len(line) > 2_000_000:
                raise VerificationError(f"record {number}: exceeds 2 MB")
            try:
                text = line[:-1].decode("utf-8")
                record = decode_json(text)
            except (UnicodeError, AuditError) as exc:
                raise VerificationError(f"record {number}: invalid UTF-8 or JSON: {exc}") from exc
            validate_record(record, number, previous, seen, key, key_id)
            previous = record["hash"]
            records.append(record)
    return records


def checkpoint_data(record=None):
    return {"schema_version": VERSION, "sequence": record["sequence"] if record else 0,
            "event_id": record["event_id"] if record else None, "hash": record["hash"] if record else GENESIS,
            "key_id": record.get("key_id") if record else None}


def validate_checkpoint(value):
    if not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != VERSION:
        raise AuditError("invalid checkpoint schema_version")
    if type(value.get("sequence")) is not int or value["sequence"] < 0 or not isinstance(value.get("hash"), str) or not re.fullmatch(r"[0-9a-f]{64}", value["hash"]):
        raise AuditError("invalid checkpoint sequence or hash")
    if value["sequence"] == 0 and (value.get("event_id") is not None or value["hash"] != GENESIS):
        raise AuditError("invalid genesis checkpoint")
    if value["sequence"] > 0 and (not isinstance(value.get("event_id"), str) or not value["event_id"]):
        raise AuditError("invalid checkpoint event_id")
    if value.get("key_id") is not None and not isinstance(value["key_id"], str):
        raise AuditError("invalid checkpoint key_id")
    return value


def read_checkpoint(path):
    try:
        return validate_checkpoint(decode_json(Path(path).read_text(encoding="utf-8")))
    except (OSError, UnicodeError) as exc:
        raise AuditError(f"cannot read checkpoint: {exc}") from exc


def write_checkpoint(path, data, force=False):
    path = Path(path)
    if path.exists() and not force:
        raise AuditError(f"checkpoint already exists: {path}; use --force only intentionally")
    temp = None
    try:
        fd, temp = tempfile.mkstemp(prefix=".audit-checkpoint-", dir=path.parent)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600) if hasattr(os, "fchmod") else None
            stream.write((canonical(data) + "\n").encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        fsync_dir(path.parent)
    except OSError as exc:
        raise AuditIOError(f"cannot persist checkpoint: {exc}") from exc
    finally:
        if temp and os.path.exists(temp):
            os.unlink(temp)


class AuditLogger:
    def __init__(self, path, policy=None, key=None, key_env=None, key_file=None):
        self.path = Path(path)
        self.policy = Policy.load(policy)
        self.key = key_from_options(self.policy, key, key_env, key_file)
        self.key_id = self.policy.data["signing"].get("key_id") if self.key is not None else None
        if self.key is not None and self.key_id is None:
            self.key_id = "default"
        self.mode = int(self.policy.data["file_mode"], 8)

    def record(self, *, agent, session_id, tool, phase="event", event_id=None, correlation_id=None,
               timestamp_value=None, decision=None, reason=None, requested_arguments=None,
               executed_arguments=None, executed=None, execution_authorized=None, outcome=None, result=None, error=None, metadata=None):
        agent = require_text(agent, "agent")
        session_id = require_text(session_id, "session_id")
        tool = require_text(tool, "tool")
        if not isinstance(phase, str) or phase not in PHASES:
            raise AuditError("phase must be decision, attempt, outcome or event")
        if outcome is not None and (not isinstance(outcome, str) or outcome not in OUTCOMES):
            raise AuditError("outcome must be success, failure or not_executed")
        if executed is not None and type(executed) is not bool:
            raise AuditError("executed must be boolean")
        if execution_authorized is not None and type(execution_authorized) is not bool:
            raise AuditError("execution_authorized must be boolean")
        if decision is not None:
            if isinstance(decision, str):
                decision = {"status": decision, "reason": reason}
            if not isinstance(decision, dict) or not isinstance(decision.get("status"), str) or decision["status"] not in DECISIONS or not isinstance(decision.get("reason"), str) or not decision["reason"].strip():
                raise AuditError("decision requires status allow/deny/review and a nonempty reason")
            decision = {"status": decision["status"], "reason": self.policy.sanitize(decision["reason"])}
        elif reason is not None:
            raise AuditError("reason requires a decision")
        if metadata is not None and not isinstance(metadata, dict):
            raise AuditError("metadata must be an object")
        event_id = identifier(event_id)
        data = {"schema_version": VERSION, "event_id": event_id, "timestamp": timestamp(timestamp_value),
                "agent": scrub_text(agent, self.policy.data["scrub_pii_patterns"]), "session_id": scrub_text(session_id, self.policy.data["scrub_pii_patterns"]),
                "correlation_id": identifier(correlation_id) if correlation_id is not None else event_id,
                "tool": scrub_text(tool, self.policy.data["scrub_pii_patterns"]), "phase": phase}
        if decision is not None:
            data["decision"] = decision
        if requested_arguments is not None:
            data["requested_arguments"] = self.policy.sanitize(requested_arguments)
        if executed_arguments is not None:
            data["executed_arguments"] = self.policy.sanitize(executed_arguments)
        if executed is not None:
            data["executed"] = executed
        if execution_authorized is not None:
            data["execution_authorized"] = execution_authorized
        if outcome is not None:
            data["outcome"] = outcome
        if result is not None and self.policy.data["capture_results"]:
            data["result"] = self.policy.sanitize(result)
        if error is not None:
            if not isinstance(error, dict):
                raise AuditError("error must be an object with type/code; raw exception messages are not logged")
            data["error"] = self.policy.sanitize({key: val for key, val in error.items() if key in {"type", "code"}})
        if metadata is not None:
            data["metadata"] = self.policy.sanitize(metadata)
        return self.append(data)

    def append(self, data):
        if not isinstance(data, dict) or "event_id" not in data:
            raise AuditError("audit record requires event_id")
        try:
            encoded = canonical(data).encode("utf-8")
        except (ValueError, RecursionError) as exc:
            raise AuditError(f"audit data cannot be serialized: {exc}") from exc
        if len(encoded) > 2_000_000:
            raise AuditError("serialized audit record exceeds 2 MB")
        with locked(self.path, True, self.mode) as fd:
            existing = read_records(fd, self.key, self.key_id)
            if any(item["event_id"] == data["event_id"] for item in existing):
                raise AuditError(f"duplicate event_id: {data['event_id']}")
            data = dict(data)
            data["sequence"] = len(existing) + 1
            data["previous_hash"] = existing[-1]["hash"] if existing else GENESIS
            if self.key is not None:
                data["key_id"] = self.key_id
            data["hash"] = hash_record(data)
            if self.key is not None:
                data["signature"] = sign(data["hash"], self.key)
            line = (canonical(data) + "\n").encode("utf-8")
            if len(line) > 2_000_000:
                raise AuditError("serialized audit record exceeds 2 MB")
            old_size = os.fstat(fd).st_size
            try:
                os.lseek(fd, 0, os.SEEK_END)
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    if not written:
                        raise OSError("zero-byte write")
                    view = view[written:]
                os.fsync(fd)
            except OSError as exc:
                try:
                    os.ftruncate(fd, old_size)
                    os.fsync(fd)
                except OSError as rollback:
                    raise AuditIOError(f"append/fsync failed and rollback failed; quarantine log: {rollback}") from exc
                raise AuditIOError(f"append/fsync failed; no tool should proceed: {exc}") from exc
            return data

    def run_tool(self, tool, call, *, agent, session_id, decision, reason, arguments=None,
                 executed_arguments=None, correlation_id=None, metadata=None):
        if not isinstance(decision, str) or decision not in DECISIONS:
            raise AuditError("decision must be allow, deny or review")
        if not isinstance(reason, str) or not reason.strip():
            raise AuditError("decision reason must be nonempty")
        if not isinstance(tool, str) or not tool.strip():
            raise AuditError("tool must be nonempty")
        if decision == "allow" and not callable(call):
            raise AuditError("allow decision requires a callable tool")
        correlation_id = identifier(correlation_id)
        arguments = {} if arguments is None else arguments
        executed_arguments = arguments if executed_arguments is None else executed_arguments
        base = {"agent": agent, "session_id": session_id, "tool": tool, "correlation_id": correlation_id,
                "requested_arguments": arguments, "metadata": metadata}
        decision_record = self.record(**base, phase="decision", decision=decision, reason=reason)
        self.record(**base, phase="attempt", decision=decision, reason=reason, executed=False, execution_authorized=decision == "allow",
                    executed_arguments=executed_arguments if decision == "allow" else None)
        if decision != "allow":
            outcome = self.record(**base, phase="outcome", decision=decision, reason=reason, outcome="not_executed", executed=False)
            return {"decision": decision, "executed": False, "result": None, "correlation_id": correlation_id,
                    "event_id": decision_record["event_id"], "outcome_event_id": outcome["event_id"]}
        try:
            result = call(executed_arguments)
        except BaseException as exc:
            try:
                code = getattr(exc, "code", None)
                if isinstance(code, str) and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", code):
                    code = None
                outcome = self.record(**base, phase="outcome", decision=decision, reason=reason, outcome="failure", executed=True,
                                      error={"type": type(exc).__name__, "code": code if isinstance(code, (str, int)) else None})
            except AuditError as audit_exc:
                raise AuditIOError(f"tool failed and outcome audit failed; reconcile correlation {correlation_id}") from audit_exc
            raise
        try:
            outcome = self.record(**base, phase="outcome", decision=decision, reason=reason, outcome="success", executed=True, result=result)
        except AuditError as exc:
            if isinstance(exc, (AuditIOError, AuditIntegrityError)):
                raise
            self.record(**base, phase="outcome", decision=decision, reason=reason, outcome="failure", executed=True,
                        error={"type": "AuditError", "code": "RESULT_NOT_SERIALIZABLE"})
            raise
        return {"decision": decision, "executed": True, "result": result, "correlation_id": correlation_id,
                "event_id": decision_record["event_id"], "outcome_event_id": outcome["event_id"]}

    def checkpoint(self, output=None, force=False):
        with locked(self.path, False, self.mode) as fd:
            records = read_records(fd, self.key, self.key_id)
            data = checkpoint_data(records[-1] if records else None)
        if output is not None:
            write_checkpoint(output, data, force)
        return data

    def verify(self, checkpoint=None, allow_growth=False):
        if isinstance(checkpoint, (str, Path)):
            checkpoint = read_checkpoint(checkpoint)
        if checkpoint is not None:
            checkpoint = validate_checkpoint(checkpoint)
        if not self.path.exists():
            if checkpoint is not None:
                raise VerificationError("audit log is missing; trusted checkpoint cannot be verified")
            raise AuditIOError(f"audit log does not exist: {self.path}")
        with locked(self.path, False, self.mode) as fd:
            records = read_records(fd, self.key, self.key_id)
        if checkpoint is not None:
            sequence = checkpoint["sequence"]
            if sequence > len(records):
                raise VerificationError(f"trusted checkpoint sequence {sequence} is missing from log")
            record = records[sequence - 1] if sequence else None
            expected = checkpoint_data(record)
            if any(checkpoint.get(key) != expected[key] for key in expected):
                raise VerificationError("trusted checkpoint does not match the log")
            if not allow_growth and sequence != len(records):
                raise VerificationError(f"trusted checkpoint head differs: expected {sequence}, found {len(records)}")
        return {"valid": True, "sequence": len(records), "hash": records[-1]["hash"] if records else GENESIS,
                "signed": bool(records and "signature" in records[0]), "checkpoint": checkpoint is not None,
                "allow_growth": allow_growth, "warnings": [] if checkpoint is not None else
                ["No trusted checkpoint: complete suffix deletion cannot be detected."]}
