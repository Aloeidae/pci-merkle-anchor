import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { tokenizeClearingFile } from './cobol-batch.js';
import { buildMerkleTree, getProof, verifyProof } from './merkle.js';
import { assertPciSafe, scanForPciLeaks } from './pci-guard.js';
import { buildAnchorPayload, publishAnchor, verifyOnChainAnchor } from './ton-anchor.js';

export function validateBatchIntegrity(records) {
  const batchIds = new Set();
  const seenSeqs = new Set();

  for (const r of records) {
    if (r.batchId) batchIds.add(r.batchId);
    if (seenSeqs.has(r.seqNo)) {
      throw new Error(`Duplicate sequence number in clearing batch: ${r.seqNo}`);
    }
    seenSeqs.add(r.seqNo);
  }
  if (batchIds.size > 1) {
    throw new Error(`Mixed batch IDs in single clearing file: ${Array.from(batchIds).join(', ')}`);
  }
}

export function verifyAllProofs(proofs, receipt) {
  const expectedRoot = receipt.anchor.merkleRootHex;
  const expectedCount = receipt.anchor.recordCount;
  const expectedTotal = BigInt(receipt.anchor.totalMinorUnitsExact ?? receipt.anchor.totalMinorUnits);

  if (proofs.length !== expectedCount) {
    return { verified: false, reason: `record count mismatch: proofs=${proofs.length}, receipt=${expectedCount}` };
  }

  let sum = 0n;
  for (let i = 0; i < proofs.length; i++) {
    const item = proofs[i];
    if (!verifyProof(item.record, item.proof, expectedRoot)) {
      return { verified: false, failedIndex: i, reason: `proof verification failed at index ${i}` };
    }
    sum += BigInt(item.record.amountCents);
  }

  if (sum !== expectedTotal) {
    return {
      verified: false,
      reason: `control total mismatch: proofs=${sum.toString()}, receipt=${expectedTotal.toString()}`,
    };
  }

  return {
    verified: true,
    checkedCount: proofs.length,
    totalMinorUnits: sum.toString(),
    merkleRoot: expectedRoot,
  };
}

export async function processClearingBatch(inputPath, outDir, options = {}) {
  const { engine, records } = tokenizeClearingFile(inputPath, options);
  assertPciSafe(records);
  validateBatchIntegrity(records);

  const validRecords = records.filter((r) => r.status === 'OK');
  const rejectedCount = records.length - validRecords.length;
  if (validRecords.length === 0) {
    throw new Error('No valid clearing records to anchor');
  }

  const tree = buildMerkleTree(validRecords);
  const totalMinorUnits = validRecords.reduce((acc, r) => acc + BigInt(r.amountCents), 0n);
  const batchId = validRecords[0].batchId || 'BATCH000001';

  const anchorPayload = buildAnchorPayload({
    batchId,
    merkleRoot: tree.root,
    recordCount: validRecords.length,
    totalMinorUnits,
  });

  const receipt = await publishAnchor(anchorPayload, { mode: options.mode || 'dry-run' });
  const proofs = validRecords.map((record, index) => ({
    record,
    proof: getProof(tree, index),
  }));

  const summary = {
    engine,
    batchId,
    totalRecords: records.length,
    anchoredRecords: validRecords.length,
    rejectedRecords: rejectedCount,
    totalMinorUnits: totalMinorUnits.toString(),
    merkleRoot: tree.root,
    receiptStatus: receipt.status,
    pciScanClean: true,
  };

  if (outDir) {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'audit-records.json'), JSON.stringify(records, null, 2));
    writeFileSync(join(outDir, 'proofs.json'), JSON.stringify(proofs, null, 2));
    writeFileSync(join(outDir, 'anchor-receipt.json'), JSON.stringify(receipt, null, 2));
    writeFileSync(join(outDir, 'batch-summary.json'), JSON.stringify(summary, null, 2));
  }

  return { engine, records, validRecords, tree, proofs, receipt, summary };
}

function getFlag(args, name, fallback = null) {
  const idx = args.indexOf(name);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

function usage() {
  console.log(`Usage:
  node src/cli.js process <clearing.dat> [--out <dir>] [--mode dry-run|testnet]
  node src/cli.js verify <proofs.json> <anchor-receipt.json> [--index <n> | --all]
  node src/cli.js verify-onchain <anchor-receipt.json> --contract <EQ...> [--rpc <url>]
  node src/cli.js scan <file>`);
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const [cmd, ...args] = process.argv.slice(2);

  if (cmd === 'process') {
    const inputPath = args[0];
    if (!inputPath) {
      usage();
      process.exit(1);
    }
    const outDir = getFlag(args, '--out', './out');
    const mode = getFlag(args, '--mode', 'dry-run');

    const res = await processClearingBatch(inputPath, outDir, { mode });
    console.log(JSON.stringify({ ...res.summary, outDir }, null, 2));
  } else if (cmd === 'verify') {
    const [proofsPath, receiptPath] = args;
    if (!proofsPath || !receiptPath) {
      usage();
      process.exit(1);
    }
    const proofs = JSON.parse(readFileSync(proofsPath, 'utf8'));
    const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'));

    if (args.includes('--all')) {
      const result = verifyAllProofs(proofs, receipt);
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.verified ? 0 : 1);
    }

    const index = Number(getFlag(args, '--index', '0'));
    const target = proofs[index];
    if (!target) {
      console.error(`No proof at index ${index}`);
      process.exit(1);
    }

    const ok = verifyProof(target.record, target.proof, receipt.anchor.merkleRootHex);
    console.log(JSON.stringify({ index, verified: ok, merkleRoot: receipt.anchor.merkleRootHex }));
    process.exit(ok ? 0 : 1);
  } else if (cmd === 'verify-onchain') {
    const receiptPath = args[0];
    if (!receiptPath) {
      usage();
      process.exit(1);
    }
    const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'));
    const contractAddress = getFlag(args, '--contract');
    const rpcUrl = getFlag(args, '--rpc');

    const result = await verifyOnChainAnchor(receipt, { contractAddress, rpcUrl });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.onChainVerified ? 0 : 1);
  } else if (cmd === 'scan') {
    const targetPath = args[0];
    if (!targetPath) {
      usage();
      process.exit(1);
    }
    const content = readFileSync(targetPath, 'utf8');
    const scan = scanForPciLeaks(content);
    console.log(JSON.stringify(scan, null, 2));
    process.exit(scan.clean ? 0 : 2);
  } else {
    usage();
    process.exit(1);
  }
}
