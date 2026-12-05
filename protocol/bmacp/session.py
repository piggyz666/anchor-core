# bmacp/session.py

import json
import hashlib
import math
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

from bmacp.protocol_versions import (
    CANONICALIZATION_VERSION,
    LEGACY_CANONICALIZATION_VERSION,
    MESSAGE_ENVELOPE_VERSION,
)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def canonical_json_legacy(obj) -> str:
    return json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def canonical_json_strict(obj) -> str:
    def validate(value, path: str = "$"):
        if value is None or isinstance(value, (bool, str)):
            return
        if isinstance(value, int):
            if abs(value) > 9_007_199_254_740_991:
                raise ValueError(f"Integer outside I-JSON safe range at {path}")
            return
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError(f"Non-finite number at {path}")
            return
        if isinstance(value, list):
            for index, item in enumerate(value):
                validate(item, f"{path}[{index}]")
            return
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise TypeError(f"JSON object key is not a string at {path}")
                validate(item, f"{path}.{key}")
            return
        raise TypeError(f"Unsupported canonical JSON type at {path}: {type(value).__name__}")

    validate(obj)
    return json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_json(obj, version: str = LEGACY_CANONICALIZATION_VERSION) -> str:
    if version == LEGACY_CANONICALIZATION_VERSION:
        return canonical_json_legacy(obj)
    if version == CANONICALIZATION_VERSION:
        return canonical_json_strict(obj)
    raise ValueError(f"Unsupported canonicalization version: {version}")


def parse_json_strict(text: str):
    def reject_duplicate(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError(f"Duplicate JSON object key: {key}")
            value[key] = item
        return value

    def reject_constant(value: str):
        raise ValueError(f"Non-finite JSON number is not allowed: {value}")

    return json.loads(
        text,
        object_pairs_hook=reject_duplicate,
        parse_constant=reject_constant,
    )


def sha256_hex(text: str) -> str:
    return "0x" + hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class BMACPMessageEnvelope:
    round_id: str
    message_id: str
    timestamp: str
    sender_agent_id: str
    sender_did: str
    receiver_agent_id: str
    receiver_did: str
    payload: dict
    payload_hash: str
    sender_public_key_hash: str
    receiver_public_key_hash: str
    message_envelope_version: str = MESSAGE_ENVELOPE_VERSION
    canonicalization_version: str = CANONICALIZATION_VERSION
    signature: dict | None = None

    def to_dict(self) -> dict:
        return asdict(self)

    def signing_dict(self) -> dict:
        data = self.to_dict()
        data.pop("signature", None)
        return data

    def canonical(self) -> str:
        return canonical_json(
            self.signing_dict(),
            version=self.canonicalization_version,
        )

    def hash(self) -> str:
        return sha256_hex(self.canonical())


@dataclass
class BMACPAuditRecord:
    audit_id: str
    round_id: str
    created_at: str
    audit_type: str
    auditor_agent_id: str
    auditor_did: str
    auditor_public_key_hash: str
    message_id: str
    message_hash: str
    sender_agent_id: str
    sender_did: str
    receiver_agent_id: str
    receiver_did: str
    verification_result: dict
    source: str

    def to_dict(self) -> dict:
        return asdict(self)

    def canonical(self) -> str:
        return canonical_json(self.to_dict())

    def hash(self) -> str:
        return sha256_hex(self.canonical())
