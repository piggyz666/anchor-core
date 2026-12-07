# Artifact scope and verification

This artifact uses the three licensed timing CSVs and synthetic examples. It
does not require access to the historical checkout. The protocol source,
tools, example inputs, and original experiment evidence have distinct roles.

| Item | Entry point | Verification boundary |
| --- | --- | --- |
| M1 circuit | Synthetic input builder, witness checker and Groth16 proof runner with a [separate final proving key](reproduce-linux.md#generate-and-verify-a-new-m1-proof) | Exercises the original circuit with synthetic inputs. The proving key enables a new proof without running setup. The source archive contains no proving key or archived proof, and the check does not attest external model execution. |
| FISCO BCOS | Solidity compilation, offline deployment plan and [devnet deployment helper](fisco-devnet.md) | The helper uses the reader's development group, signer and SDK config. The round recorder relies on chain-level write restrictions, and the optional admission step requires a matching verifier. The release includes no original chain settings or live deployment receipts. |
| RQ2/RQ3 | Table 11 timing replay; point-estimate Table 13 replay; revision supplement and latency-fit diagnostic | Recomputes timing and empirical-policy statistics from archived timing inputs. The fitting diagnostic is a separate analysis. |
| RQ4-S timings | Table 17 timing replay | Recomputes the recorded warm-path timing summaries; no live calls or chain transactions. Does not recompute the semantic or closure outcomes of Table 18. |
| Agent telemetry | Three licensed projections and an offline consistency check | 1,000 requests, 889 valid; 160 Agent slots in 20 RQ4-S rounds. Timing and outcomes are available; requests, responses and signed originals are excluded. |
| Benchmark inputs | 92 catalog entries, 12 bundled upstream originals and local input verifier | Confirms matches to frozen case digests if the appropriate bytes are obtained independently. The 15 formal input files are not distributed. The catalog records the frozen set; it does not recreate selection from unavailable upstream variants. |
| Docker | Eight Agents and a coordinator using a fixed input on an internal Compose network | Checks process isolation and one-round orchestration without a model API or chain. It is not the original RQ4-S deployment or a performance measurement. |

## Table 13 definitions

The replay uses 10 initial provider-rounds and scores the next 15 per
provider. Adaptive updates with the previous 10 rounds. Fixed uses one
shared deadline per penalty, selected by minimum cost on the same held-out
replay. The original Fixed grid is `{30, 60, 120, 300}` seconds; the revised
grid is `3, 6, …, 300` seconds. That change does not alter Adaptive,
Oracle or P95 results. Oracle is a hindsight reference. The 600 withholding
masks represent scenarios within 75 provider-rounds; they are not 600
independent observations. The point-estimate CSVs omit confidence intervals.

Both Table 13 replays take the study's empirical policy as an input. The
earlier selection between a parametric model and the empirical policy is
outside the replay scope; the archive does not provide its exact criteria.
The separate supplementary replay uses a provider-specific training-only
Fixed comparator with the same bounds and candidate rules as Adaptive.
Its paired cluster intervals, held-out window sensitivities and VOID-cap
comparisons answer a different question from either shared Fixed grid.

## Local FISCO BCOS prerequisites

Compile with Istanbul and the packaged optimizer settings. The offline
plan is independent of the chain SDK. To deploy in an isolated devnet, use
the chain's configured deployment client and a locally managed signer.
Deploy AgentRegistry and RoundRecord without constructor arguments.
For CapabilityAdmission, first provision the matching 33-signal verifier
locally, then resolve the registry and verifier references and supply the
reviewed circuit, verifier and setup identities in the exact constructor
order shown in the plan. Check successful receipts and read the code back.
The plan is offline. Use the [devnet helper](fisco-devnet.md) for transactions
and receipt readback from your own development group.
