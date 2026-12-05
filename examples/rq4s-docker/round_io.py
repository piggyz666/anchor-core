"""Fixed inputs and message encoding for the isolated Docker smoke test."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

AGENTS = tuple(f"agent-{index:02d}" for index in range(1, 9))
PORT = 8080
MAX_BODY = 16 * 1024
FIXTURE_FILE = Path(__file__).resolve().with_name("fixture.json")


def encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_fixture() -> tuple[dict, str]:
    raw = FIXTURE_FILE.read_bytes()
    return json.loads(raw), digest(raw)


def log(event: str, **fields: object) -> None:
    print(encode({"event": event, **fields}).decode(), flush=True)
