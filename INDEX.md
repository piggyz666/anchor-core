# Scope index

| Area | Included | Outside this candidate |
| --- | --- | --- |
| Protocol | M1 relation and scoring, M2 authenticated messages, M3 evidence and aggregation, OTC empirical selector | Deployment settings, provider credentials, signing keys, and archived proofs. The final M1 proving key is a [separate artifact](docs/reproduce-linux.md#generate-and-verify-a-new-m1-proof). |
| Contracts | Agent registry, capability admission interface/contract, and round-record anchor | Generated verifier and legacy deployment material |
| Examples | Invented Full-window inputs and checks | Paper experiments and measured outcomes |
| Contract corpora | [Per-input catalog and 12 OpenZeppelin originals](benchmarks/README.md) | Unlicensed source copies, prepared inputs, and blinded cases |

Historical source projects include [OpenZeppelin Contracts](https://github.com/OpenZeppelin/openzeppelin-contracts),
[SmartBugs Curated](https://github.com/smartbugs/smartbugs-curated), and
[DeFiVulnLabs](https://github.com/SunWeb3Sec/DeFiVulnLabs). The exact final RQ2 and RQ4-S inputs are listed by digest rather than bundled.
