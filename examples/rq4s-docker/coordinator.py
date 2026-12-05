"""Dispatch one local round to eight Docker services and verify the receipts."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import http.client
import json
from threading import Barrier
import time
from uuid import uuid4

from round_io import AGENTS, MAX_BODY, PORT, digest, encode, load_fixture, log

RELEASE_LEAD_NS = 4_000_000_000
TIMEOUT_SECONDS = 15


def dispatch(agent: str, request: dict, gate: Barrier) -> dict:
    body = encode({**request, "agent_id": agent})
    gate.wait()
    connection = http.client.HTTPConnection(agent, PORT, timeout=TIMEOUT_SECONDS)
    sent_ns = time.time_ns()
    try:
        connection.request("POST", "/round", body=body, headers={"Content-Type": "application/json"})
        with connection.getresponse() as response:
            response_body = response.read(MAX_BODY + 1)
            if response.status != 200 or len(response_body) > MAX_BODY:
                raise ValueError(f"HTTP {response.status}: {response_body[:200].decode(errors='replace')}")
        result = json.loads(response_body)
        return {"sent_ns": sent_ns, "returned_ns": time.time_ns(), "result": result}
    finally:
        connection.close()


def validate(agent: str, request: dict, receipt: dict) -> dict:
    result = receipt["result"]
    for key, expected in {
        "agent_id": agent,
        "round_id": request["round_id"],
        "fixture_sha256": request["fixture_sha256"],
        "release_ns": request["release_ns"],
    }.items():
        if result.get(key) != expected:
            raise ValueError(f"{key} did not match the request")
    if not isinstance(result.get("container_hostname"), str) or not result["container_hostname"].strip():
        raise ValueError("missing container hostname")
    stamps = [receipt["sent_ns"], result["received_ns"], result["release_ns"],
              result["started_ns"], result["completed_ns"], receipt["returned_ns"]]
    if any(type(stamp) is not int for stamp in stamps) or stamps != sorted(stamps) or stamps[1] >= stamps[2]:
        raise ValueError("invalid event order or agent missed shared release")
    structured = result["structured_output"]
    if (
        structured.get("schemaVersion") != "StructuredAgentOutput/2026.08-v1"
        or structured.get("verdict") != "SAFE"
        or structured.get("confidence") != 900000
        or structured.get("analysisStatus") != "COMPLETE"
        or structured.get("taskArtifactHash") != "0x" + digest(encode(request["task"]))
        or structured.get("artifactManifestRoot") != "0x" + request["fixture_sha256"]
        or result["structured_output_sha256"] != digest(encode(structured))
    ):
        raise ValueError("unexpected structured output")
    return {**{key: val for key, val in result.items() if key != "structured_output"},
            "sent_ns": stamps[0], "returned_ns": stamps[-1]}


def main() -> int:
    fixture, fixture_hash = load_fixture()
    round_id = f"rq4s-smoke-{uuid4().hex}"
    request = {
        "round_id": round_id,
        "fixture_sha256": fixture_hash,
        "task": fixture["task"],
        "release_ns": time.time_ns() + RELEASE_LEAD_NS,
    }
    log("round_dispatch", round_id=round_id, agents=AGENTS,
        fixture_sha256=fixture_hash, release_ns=request["release_ns"],
        input_mode="fixed_local_fixture")
    gate = Barrier(len(AGENTS), timeout=5)
    by_agent: dict[str, dict] = {}
    failures: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=len(AGENTS)) as pool:
        futures = {pool.submit(dispatch, agent, request, gate): agent for agent in AGENTS}
        for future in as_completed(futures):
            agent = futures[future]
            try:
                result = validate(agent, request, future.result())
                by_agent[agent] = result
                log("coordinator_received", **result)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, http.client.HTTPException) as exc:
                failures[agent] = f"{type(exc).__name__}: {exc}"
                log("coordinator_failed", round_id=round_id, agent_id=agent, error=failures[agent])
    hostnames = sorted({result["container_hostname"] for result in by_agent.values()})
    all_agents = set(by_agent) == set(AGENTS) and len(hostnames) == len(AGENTS)
    # Every request was in flight before any worker started processing.
    concurrent = all_agents and (
        max(result["received_ns"] for result in by_agent.values())
        < min(result["started_ns"] for result in by_agent.values())
    )
    passed = all_agents and concurrent and not failures
    log("round_result", round_id=round_id, verdict="PASS" if passed else "FAIL", formal_experiment_data=False,
        expected_agents=len(AGENTS), successful_agents=len(by_agent), distinct_container_hostnames=len(hostnames),
        all_received_before_shared_release=bool(concurrent), failures=failures)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
