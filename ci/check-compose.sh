#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

docker compose version
run_dir=$(mktemp -d)
run_id=${run_dir##*.}
project="anchor-rq4s-${run_id,,}"
export ANCHOR_RQ4S_IMAGE="$project:smoke"
compose=(docker compose --project-name "$project" -f examples/rq4s-docker/compose.yaml)

cleanup() {
  local status=$?
  if (( status != 0 )); then
    "${compose[@]}" ps --all >&2 || true
    "${compose[@]}" logs --no-color --tail 40 >&2 || true
  fi
  "${compose[@]}" down --timeout 5 --remove-orphans || {
    echo "Compose cleanup failed for $project" >&2
    status=1
  }
  if docker image inspect "$ANCHOR_RQ4S_IMAGE" >/dev/null 2>&1; then
    docker image rm "$ANCHOR_RQ4S_IMAGE" >/dev/null || status=1
  fi
  rmdir -- "$run_dir" || status=1
  exit "$status"
}
trap cleanup EXIT

"${compose[@]}" config --quiet
"${compose[@]}" build --no-cache coordinator
"${compose[@]}" up --no-build --abort-on-container-exit --exit-code-from coordinator coordinator
"${compose[@]}" logs --no-color --no-log-prefix coordinator | python3 -c '
import json
import sys

rows = [json.loads(line) for line in sys.stdin if line.strip()]
results = [row for row in rows if row.get("event") == "round_result"]
if len(results) != 1:
    raise SystemExit(f"Expected one round_result, got {len(results)}")
result = results[0]
if (
    result.get("verdict") != "PASS"
    or result.get("expected_agents") != 8
    or result.get("successful_agents") != 8
    or result.get("distinct_container_hostnames") != 8
    or result.get("all_received_before_shared_release") is not True
    or result.get("formal_experiment_data") is not False
    or result.get("failures") != {}
):
    raise SystemExit(f"Unexpected round result: {result}")
print("RQ4S_COMPOSE_OK=1 fixed-input round; 8/8 Agents; 8 distinct containers")
'
