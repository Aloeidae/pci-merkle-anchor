import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { tokenizeClearingFile } from './cobol-batch.js';
import { buildMerkleTree, getProof, verifyProof } from './merkle.js';
import { assertPciSafe, scanForPciLeaks } from './pci-guard.js';
import { buildAnchorPayload, publishAnchor } from './ton-anchor.js';

export async function processClearingBatch(inputPath, outDir, options = {}) {
  const { engine, records } = tokenizeClearingFile(inputPath, options);
  assertPciSafe(records);

  const validRecords = records.filter((r) => r.status === 'OK');
  if (validRecords.length === 0) {
    throw new Error('No valid clearing records to anchor');
  }

  const tree = buildMerkleTree(validRecords);
  const totalMinorUnits = validRecords.reduce((acc, r) => acc + r.amountCents, 0);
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

  if (outDir) {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'audit-records.json'), JSON.stringify(records, null, 2));
    writeFileSync(join(outDir, 'proofs.json'), JSON.stringify(proofs, null, 2));
    writeFileSync(join(outDir, 'anchor-receipt.json'), JSON.stringify(receipt, null, 2));
  }

  return { engine, records, validRecords, tree, proofs, receipt };
}

function usage() {
  console.log(`Usage:
  node src/cli.js process <clearing.dat> [--out <dir>] [--mode dry-run|testnet]
  node src/cli.js verify <proofs.json> <anchor-receipt.json> [--index <n>]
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
    const outIdx = args.indexOf('--out');
    const modeIdx = args.indexOf('--mode');
    const outDir = outIdx !== -1 ? args[outIdx + 1] : './out';
    const mode = modeIdx !== -1 ? args[modeIdx + 1] : 'dry-run';

    const res = await processClearingBatch(inputPath, outDir, { mode });
    console.log(
      JSON.stringify(
        {
          engine: res.engine,
          totalRecords: res.records.length,
          anchoredRecords: res.validRecords.length,
          merkleRoot: res.tree.root,
          receiptStatus: res.receipt.status,
          outDir,
        },
        null,
        2
      )
    );
  } else if (cmd === 'verify') {
    const [proofsPath, receiptPath] = args;
    if (!proofsPath || !receiptPath) {
      usage();
      process.exit(1);
    }
    const idxFlag = args.indexOf('--index');
    const index = idxFlag !== -1 ? Number(args[idxFlag + 1]) : 0;

    const proofs = JSON.parse(readFileSync(proofsPath, 'utf8'));
    const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'));
    const target = proofs[index];
    if (!target) {
      console.error(`No proof at index ${index}`);
      process.exit(1);
    }

    const ok = verifyProof(target.record, target.proof, receipt.anchor.merkleRootHex);
    console.log(JSON.stringify({ index, verified: ok, merkleRoot: receipt.anchor.merkleRootHex }));
    process.exit(ok ? 0 : 1);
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
