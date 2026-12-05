"""Agent entry point: process one fixed local task through the RQ4-S output path."""
from __future__ import annotations

import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import socket
import time

from round_io import AGENTS, MAX_BODY, PORT, digest, encode, load_fixture, log
from rq4_output import project_raw_to_m2_payload, strict_validate_raw


def process_fixture(fixture: dict, fixture_sha256: str) -> dict:
    task = fixture["task"]
    raw = fixture["fixed_output"]
    if not isinstance(task["source"], str) or not task["source"]:
        raise ValueError("Missing fixed input source")
    valid, reason = strict_validate_raw(raw, alias=task["alias"], line_count=len(task["source"].splitlines()))
    if not valid:
        raise ValueError(f"RQ4-S schema rejected the fixed output: {reason}")
    payload, _ = project_raw_to_m2_payload(
        raw, raw_text=encode(raw).decode(), alias=task["alias"], source=task["source"],
        task={
            "taskArtifactHash": "0x" + digest(encode(task)),
            "artifactManifestRoot": "0x" + fixture_sha256,
        },
    )
    return payload


class AgentServer(ThreadingHTTPServer):
    def __init__(self, agent_id: str):
        self.agent_id = agent_id
        self.container_hostname = socket.gethostname()
        self.fixture, self.fixture_sha256 = load_fixture()
        super().__init__(("0.0.0.0", PORT), AgentHandler)


class AgentHandler(BaseHTTPRequestHandler):
    server: AgentServer

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, _fmt: str, *args: object) -> None:
        # Structured round events below are the evidence for this test.
        pass

    def send_json(self, status: int, payload: dict) -> None:
        body = encode(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/health":
            self.send_json(404, {"error": "unknown_route"})
            return
        self.send_json(200, {"status": "ready", "agent_id": self.server.agent_id})

    def do_POST(self) -> None:
        if self.path != "/round":
            self.send_json(404, {"error": "unknown_route"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BODY:
                raise ValueError("invalid_request_size")
            message = json.loads(self.rfile.read(size))
            if not isinstance(message, dict):
                raise ValueError("expected_object")
            if set(message) != {"round_id", "agent_id", "release_ns", "task", "fixture_sha256"}:
                raise ValueError("unexpected_request_fields")
            round_id = message["round_id"]
            if not isinstance(round_id, str) or not re.fullmatch(r"rq4s-smoke-[0-9a-f]{32}", round_id):
                raise ValueError("invalid_round")
            if message["agent_id"] != self.server.agent_id or message["task"] != self.server.fixture["task"]:
                raise ValueError("wrong_agent_or_task")
            if message["fixture_sha256"] != self.server.fixture_sha256:
                raise ValueError("fixture_hash_mismatch")
            received_ns = time.time_ns()
            release_ns = message["release_ns"]
            if type(release_ns) is not int or not 0 < release_ns - received_ns <= 10_000_000_000:
                raise ValueError("missed_or_invalid_release_time")
        except (ValueError, TimeoutError) as exc:
            self.send_json(400, {"error": str(exc)})
            return

        evidence = {
            "round_id": round_id,
            "agent_id": self.server.agent_id,
            "container_hostname": self.server.container_hostname,
            "fixture_sha256": self.server.fixture_sha256,
            "release_ns": release_ns,
            "received_ns": received_ns,
        }
        log("agent_received", **evidence)
        # All containers share the Docker host clock. Wait until the shared release
        # time; verify at the coordinator that all requests arrived before release.
        while (remaining_ns := release_ns - time.time_ns()) > 0:
            time.sleep(remaining_ns / 1_000_000_000)
        started_ns = time.time_ns()
        try:
            payload = process_fixture(self.server.fixture, self.server.fixture_sha256)
        except ValueError as exc:
            log("agent_failed", **evidence, error=str(exc))
            self.send_json(422, {"error": str(exc), **evidence})
            return
        result = {
            **evidence, "started_ns": started_ns, "completed_ns": time.time_ns(),
            "structured_output_sha256": digest(encode(payload)), "structured_output": payload,
        }
        log("agent_completed", **{k: v for k, v in result.items() if k != "structured_output"})
        self.send_json(200, result)


def healthcheck() -> int:
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=1)
    try:
        connection.request("GET", "/health")
        with connection.getresponse() as response:
            return 0 if response.status == 200 else 1
    except OSError:
        return 1
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--healthcheck", action="store_true")
    if parser.parse_args().healthcheck:
        return healthcheck()
    agent_id = os.environ.get("AGENT_ID", "")
    if agent_id not in AGENTS:
        parser.error("AGENT_ID must be an agent service name from agent-01 to agent-08")
    with AgentServer(agent_id) as server:
        log("agent_ready", agent_id=agent_id, container_hostname=server.container_hostname)
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
