# Obtain and verify benchmark inputs

Use the [contract catalog](contract-catalog.csv) as the manifest. An ID is
unique within its `corpus`; the same neutral ID in another corpus does not
identify the same file. Use the pinned commit in `upstream_snapshot`, not
the current default branch.

| Corpus | How to obtain or inspect the listed material | Exact experiment input |
| --- | --- | --- |
| Historical OTC40: OpenZeppelin (12) | Open a pinned file below, or use its bundled original and MIT notice. | The original is not the prepared experiment input. |
| Historical OTC40: other candidates (28) | The `upstream_snapshot` field links each row to its pinned upstream project. Consult the source project's terms there. | Project-level references support source inspection; they do not provide file-level acquisition for these rows. |
| Final RQ2 (40 candidates, 5 dispatched) | The [pinned replication snapshot](https://github.com/fsalzano/Empirical-Analysis-of-Vulnerability-Detection-Tools-for-Solidity-Smart-Contracts/tree/da079440bf2cf4fd803c864ef29aeea8a3da50c3) is the upstream source reference. Filter `use_status` for `sent_in_final_rq2` to find the five experiment IDs. | The upstream originals were matched internally. Direct file paths contain deployment identifiers and are excluded; the five prepared files have no verified redistribution grant. This is a project-level pointer, not a way to retrieve the five prepared bytes. |
| RQ4-S (10 formal cases, 2 calibration cases) | Use the [formal input review](formal-inputs-review.md) for the per-case source evidence. | Runtime digests were verified; no independent route to obtain the exact blinded files is established. |

## Pinned OpenZeppelin originals

| Historical ID | File at the pinned upstream commit |
| --- | --- |
| `contract_005` | [ERC721Burnable.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/token/ERC721/extensions/ERC721Burnable.sol) |
| `contract_011` | [Context.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/utils/Context.sol) |
| `contract_012` | [ERC20Burnable.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/token/ERC20/extensions/ERC20Burnable.sol) |
| `contract_018` | [ERC20Pausable.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/token/ERC20/extensions/ERC20Pausable.sol) |
| `contract_019` | [Nonces.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/utils/Nonces.sol) |
| `contract_021` | [Pausable.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/utils/Pausable.sol) |
| `contract_024` | [Ownable2Step.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/access/Ownable2Step.sol) |
| `contract_029` | [ERC165.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/utils/introspection/ERC165.sol) |
| `contract_031` | [ERC1155Burnable.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/token/ERC1155/extensions/ERC1155Burnable.sol) |
| `contract_033` | [Ownable.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/access/Ownable.sol) |
| `contract_035` | [ERC721Pausable.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/token/ERC721/extensions/ERC721Pausable.sol) |
| `contract_040` | [Multicall.sol](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/5fd1781b1454fd1ef8e722282f86f9293cacf256/contracts/utils/Multicall.sol) |

Keep the upstream [MIT notice](sources/openzeppelin/LICENSE) with any
redistributed copies. `bundled_original_sha256` identifies the exact
original in this repository.

## Prepared inputs and checksums

The final RQ2 freeze removed comments and assigned neutral case aliases.
The upstream Git blob match (including CRLF normalization in four cases)
verifies source lineage; it is not a match against the processed input.
For RQ4-S, a matching curated candidate does not establish a complete
source-to-blinded-input transformation. The catalog does not supply a
reconstruction recipe for files whose exact acquisition route is missing.

If you lawfully obtained the actual prepared or blinded files, put them in
a local directory with names `<input_id>.sol` and leave their bytes unchanged.
Then run the checker from the repository root:

```text
python -I -B benchmarks/check_prepared_inputs.py --scope rq2 --input-dir <prepared-rq2-dir>
python -I -B benchmarks/check_prepared_inputs.py --scope rq4-s --input-dir <blinded-rq4s-dir>
```

Use `archived_input_sha256` for these exact inputs, not the upstream
original digest. A successful check prints `matched=5/5` or `matched=10/10`.
Hashes verify obtained files; they do not supply them.

The [Table 13 replay](../README.md#replay-table-13-offline) uses the timing
CSV rather than the contract files and works with the repository download.
