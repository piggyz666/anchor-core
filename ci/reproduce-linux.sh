#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

case "${1:-}" in
  core)
    [[ $# -eq 1 ]]
    python3.13 -I -B examples/check_package.py
    python3.13 -m venv .venv
    py=.venv/bin/python
    "$py" -m pip install -r requirements.txt -r requirements-analysis.txt
    "$py" -m pip check
    "$py" -I -B examples/check_core.py
    "$py" -I -B examples/check_telemetry.py
    mkdir -p reproduced
    "$py" -I -B replay/timing_tables.py --output-dir reproduced/timing-tables --check
    "$py" -I -B replay/table13.py --output-dir reproduced/table13
    "$py" -I -B replay/rq3_supplement.py --output reproduced/rq3_supplement.json
    "$py" -I -B replay/rq2_fit_gate.py --replicates 20 --output reproduced/rq2_fit_smoke.json
    ;;
  m1)
    [[ $# -le 2 ]]
    if [[ $# -eq 2 ]]; then
      zkey="$(realpath -e -- "$2")"
      expected=7693ebd7c1a0ea585409e5f25752ad37cffe114839b1c1716a74ba7440114476
      printf '%s  %s\n' "$expected" "$zkey" | sha256sum -c -
    fi
    npm ci --ignore-scripts --no-audit --no-fund
    mkdir -p build/m1
    circom external_zkp/capability/capability.circom --r1cs --wasm -o build/m1
    printf '%s  %s\n' \
      5e0a187c5613fbf19945c230a109d55d16b6e1eaa684e7c23aaedaf8a30b8569 \
      build/m1/capability.r1cs | sha256sum -c -
    python3.13 -I -B examples/m1_synthetic_input.py build/m1/fixtures
    node examples/check_m1_witness.cjs build/m1 build/m1/fixtures
    node examples/compile_contracts.cjs build/fisco --bytecode
    python3.13 -I -B examples/plan_fisco_deploy.py build/fisco build/fisco-plan.json
    if [[ $# -eq 2 ]]; then
      node examples/check_m1_proof.cjs build/m1/fixtures "$zkey"
      printf '%s  %s\n' \
        e1dfa2e1a1b7117d52e48bb00d7f77ea53257a0f8e7f20865e1551e6de0423e9 \
        build/m1/fixtures/local_test_vk.json | sha256sum -c -
    else
      echo 'M1_PROOF_SKIPPED=separate proving key not supplied'
    fi
    ;;
  *)
    echo 'Usage: bash ci/reproduce-linux.sh {core|m1 [path-to-final-zkey]}' >&2
    exit 2
    ;;
esac
