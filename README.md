# pci-merkle-anchor

[![CI](https://github.com/Aloeidae/pci-merkle-anchor/actions/workflows/ci.yml/badge.svg)](https://github.com/Aloeidae/pci-merkle-anchor/actions/workflows/ci.yml)

A PCI-DSS Requirement 10 tamper-evident clearing tokenizer in GnuCOBOL that anchors batch Merkle roots to a TON Tact smart contract without exposing raw cardholder data.

[Use Cases](#use-cases) | [Quick Start](#quick-start) | [How It Works](#how-it-works) | [CLI & Env Vars](#cli--env-vars) | [TON Contract](#ton-contract) | [Repo Map](#repo-map)

## Use Cases

- **Tamper-evident PCI audit logs:** PCI-DSS Requirement 10 requires proving that payment logs were not altered. Saving each batch's Merkle root on TON lets auditors verify log integrity without putting any card numbers on a blockchain.
- **Dispute and chargeback proofs without leaking card numbers:** Prove that a specific card transaction was part of a settled batch (`cli.js verify`) using only its surrogate token and masked PAN.
- **Keeping raw card data out of modern apps:** Run `pan-tokenizer.cob` inside the Cardholder Data Environment (CDE) to strip raw PANs from legacy clearing files, then scan outbound files with `cli.js scan` before sending data to analytics or Web3 services.
- **Shared batch reconciliation:** Merchants, payment facilitators, and auditors can check `totalBatches()` and `verifyRoot(batchId, expectedRoot)` on TON to confirm every clearing batch is present and unchanged.

## How It Works

1. `pan-tokenizer.cob` reads fixed-width clearing batches (`CLEARING-IN.cpy`, 87 bytes per record) inside the Cardholder Data Environment (CDE).
2. Each PAN is Luhn-checked, masked (`BIN6******LAST4`), and mapped to a deterministic surrogate token (`TKN-...`) written to `TOKEN-AUDIT.cpy`. Invalid PANs are rejected (`REJ`) without writing raw digits.
3. `pci-guard.js` scans all outbound JSON for Luhn-valid PANs or Track 1/2 sentinels and aborts if any cardholder data is present.
4. `merkle.js` builds a domain-separated SHA-256 Merkle tree (`0x00` leaf prefix, `0x01` internal node prefix) over valid tokenized records and generates per-record inclusion proofs.
5. `ton-anchor.js` builds an `AnchorBatch` payload matching `contracts/merkle_anchor.tact` (dry-run receipt or TON Center RPC broadcast).

> When `cobol/bin/pan-tokenizer` is compiled with `cobc`, the CLI executes the native GnuCOBOL binary. On hosts without `cobc`, it falls back to a matching JS implementation.

## Quick Start

Run the test suite (Node.js 20+, zero external npm dependencies):

```bash
cd anchor
npm test
```

Process the sample clearing batch and verify a Merkle inclusion proof:

```bash
cd anchor
node src/cli.js process ../sample-data/clearing-batch-001.dat --out ../out
node src/cli.js verify ../out/proofs.json ../out/anchor-receipt.json --all
node src/cli.js scan ../out/audit-records.json
```

Compile GnuCOBOL and run inside Docker:

```bash
docker build -t pci-merkle-anchor .
docker run --rm pci-merkle-anchor
```

## CLI & Env Vars

### `anchor/src/cli.js`

| Command | Arguments / Flags | Description |
| --- | --- | --- |
| `process` | `<clearing.dat> [--out <dir>] [--mode dry-run\|testnet]` | Tokenize batch, validate batch integrity, run PCI guard, build Merkle proofs, emit receipt and `batch-summary.json` |
| `verify` | `<proofs.json> <anchor-receipt.json> [--index <n> \| --all]` | Verify one record (`--index`) or every record + control total (`--all`) against an anchored Merkle root |
| `verify-onchain` | `<anchor-receipt.json> --contract <EQ...> [--rpc <url>]` | Query `MerkleAnchor.verifyRoot` on TON via TON Center `runGetMethod` |
| `scan` | `<file>` | Scan a file for unmasked Luhn-valid PANs, CVV labels, or Track 1/2 sentinels |

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `COBOL_TOKENIZER_BIN` | `cobol/bin/pan-tokenizer` | Path to compiled GnuCOBOL binary |
| `TOKENIZER_ENGINE` | auto | Set to `js` to force the JS reference engine |
| `PCI_TOKEN_SALT` | `PCI-CDE-SALT-01 ` | 16-byte salt used for deterministic surrogate tokenization |
| `TON_ANCHOR_CONTRACT` | `EQ_UNDEPLOYED_DRY_RUN` | Deployed `MerkleAnchor` contract address |
| `TON_RPC_URL` | `https://testnet.toncenter.com/api/v2/jsonRPC` | TON Center JSON-RPC endpoint |
| `TON_GET_METHOD_URL` | `https://testnet.toncenter.com/api/v2/runGetMethod` | TON Center `runGetMethod` endpoint for `verify-onchain` |
| `TON_API_KEY` | unset | Optional TON Center API key |
| `TON_SIGNED_BOC` | unset | Base64 signed BOC for `testnet` broadcast |

## TON Contract

`contracts/merkle_anchor.tact` defines `MerkleAnchor`:

- `receive(msg: AnchorBatch)`: owner-only; stores `(batchId, merkleRoot, recordCount, totalMinorUnits, anchoredAt)` once per `batchId` and emits `AnchorRecorded`.
- `get fun anchor(batchId: Int): BatchAnchor?`: returns stored anchor metadata.
- `get fun latestBatch(): Int`: returns the highest anchored batch ID.
- `get fun totalBatches(): Int`: returns the total number of anchored batches.
- `get fun verifyRoot(batchId: Int, expectedRoot: Int): Bool`: checks whether a batch root matches on-chain state.

## Repo Map

```text
pci-merkle-anchor/
├── cobol/
│   ├── copybooks/
│   │   ├── CLEARING-IN.cpy       # Fixed-width 87-byte clearing input
│   │   └── TOKEN-AUDIT.cpy       # Fixed-width 111-byte tokenized audit output
│   └── src/
│       └── pan-tokenizer.cob     # COBOL Luhn validator, masker, and tokenizer
├── contracts/
│   └── merkle_anchor.tact        # TON Tact smart contract for root anchoring
├── anchor/
│   ├── src/
│   │   ├── cli.js                # process / verify / scan CLI
│   │   ├── cobol-batch.js        # COBOL runner + reference fallback
│   │   ├── merkle.js             # Domain-separated SHA-256 Merkle tree
│   │   ├── pci-guard.js          # Outbound PAN and track leak scanner
│   │   └── ton-anchor.js         # TON AnchorBatch payload and RPC publisher
│   └── test/
│       └── anchor.test.js        # Merkle, PCI guard, and batch tests
├── sample-data/
│   └── clearing-batch-001.dat    # Synthetic clearing batch with test PANs
├── .github/workflows/ci.yml
├── Dockerfile
├── Makefile
└── LICENSE
```
