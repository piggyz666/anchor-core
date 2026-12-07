# ANCHOR Agent timing telemetry

These are field-limited projections of archived measurements. They contain relative
durations, experimental ordinals, and recorded outcomes. No original request or
response text, wall-clock timestamps, model-account identifiers, chain addresses,
signatures, contract source, or keys are included.

| File | Unit and coverage | What readers can check |
| --- | --- | --- |
| `rq2_request_timings.csv` | One scheduled request slot; 1,000 slots across 25 synchronized rounds, five providers, and eight slots per provider per round | Request validity, latency distributions, and input timing for the offline deadline-policy replay |
| `rq4_agent_timings.csv` | One Agent slot in one end-to-end run; 160 slots across 20 formal RQ4-S rounds | Transport timing, M2 acceptance timing, and evidence inclusion |
| `rq4_round_metrics.csv` | One formal RQ4-S round; 20 rounds | Deadline, evidence-set size, round outcome, and durations by execution phase |

## Field guide

- **RQ2 identifiers:** `provider` names the model service; `time_window_index`,
  `formal_round_id` and `agent_index` are experiment-local ordinals, not clock
  times or authenticated Agent identities. `valid_response` is the recorded
  validity outcome. From request send, `wire_ttft_ms` is time to first content,
  `wire_ttlt_ms` is time to last content, and
  `wire_stream_complete_latency_ms` is time to stream completion. Blank time
  fields mean the corresponding measurement was unavailable, not zero elapsed time.
- **RQ4-S Agent rows:** `roundIndex` and `agentIndex` are ordinal indices.
  Timing fields ending in `Ms` are milliseconds. `httpSendToLastContentMs`
  measures model response timing from send; add `taskReleaseToHttpSendMs` to
  express last content relative to task release.
  `m2AcceptanceCompleteFromReleaseMs` measures a different event: completed M2
  acceptance relative to task release. The three Boolean fields report receipt
  acceptance, formal deadline eligibility, and inclusion in the evidence set.
- **RQ4-S round rows:** fields ending in `Ms` or `Seconds` use those units.
  The selected and effective full windows are recorded separately.
  `providerCalls`, `evidenceSetSize`, and `status` are recorded round outcomes.
  M2 sums are across Agent operations; they are not additive wall-clock segments.
  `provenanceComplete` and `m2IsNestedInsideFullWindow` are recorded flags.

## Offline verification

From the repository root, run:

```text
python -I -B examples/check_package.py
python -I -B examples/check_telemetry.py
```

These checks require no third-party dependencies, model API, or chain access.
To recompute the published timing summaries, run
`python -I -B replay/timing_tables.py --output-dir reproduced/timing-tables --check`.
Table 11 uses the RQ2 request slots and the eight one-Agent-withholding
scenarios per synchronized round. Table 17 summarizes the recorded Agent- and
round-level timings. The timing CSVs do not contain the original signed
messages or recreate the live runs.

The [RQ4-S round 1 excerpt and verification notes](evidence/verification-scope.txt)
map one archived round and its eight Agent records to these CSVs. It also
records the outcome of the archive-side receipt and readback checks.

## Access and license

The three timing CSVs are available under [CC BY 4.0](DATA_LICENSE.md).
See the data license for the covered files, source attribution, and
recommended citation. The remaining repository material follows
[its own licensing terms](../../LICENSING.md).
