import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import {
  processClearingBatch,
  validateBatchIntegrity,
  verifyAllProofs,
} from '../src/cli.js';
import { tokenizeClearingFile } from '../src/cobol-batch.js';
import { buildMerkleTree, getProof, hashLeaf, hashPair, verifyProof } from '../src/merkle.js';
import { assertPciSafe, scanForPciLeaks } from '../src/pci-guard.js';
import { verifyOnChainAnchor } from '../src/ton-anchor.js';

const SAMPLE_BATCH = resolve(import.meta.dirname, '../../sample-data/clearing-batch-001.dat');
const COBOL_BIN = resolve(import.meta.dirname, '../../cobol/bin/pan-tokenizer');

test('builds Merkle tree with canonical key ordering and verifies inclusion proofs', () => {
  assert.equal(hashLeaf({ b: 2, a: 1 }), hashLeaf({ a: 1, b: 2 }));

  const records = [
    { seq: 1, amount: 12500 },
    { seq: 2, amount: 49900 },
    { seq: 3, amount: 8950 },
  ];
  const tree = buildMerkleTree(records);

  for (let i = 0; i < records.length; i++) {
    const proof = getProof(tree, i);
    assert.equal(verifyProof(records[i], proof, tree.root), true);
  }

  const tampered = { seq: 1, amount: 12501 };
  assert.equal(verifyProof(tampered, getProof(tree, 0), tree.root), false);
});

test('uses domain separation between leaf hashes and internal node hashes', () => {
  const left = hashLeaf('a');
  const right = hashLeaf('b');
  const combined = Buffer.concat([Buffer.from(left, 'hex'), Buffer.from(right, 'hex')]);
  assert.notEqual(hashPair(left, right), hashLeaf(combined));
});

test('detects PAN, track data, and CVV leaks while allowing Luhn-colliding TKN surrogate tokens', () => {
  const leak = scanForPciLeaks('card=4111111111111111');
  assert.equal(leak.clean, false);
  assert.equal(leak.findings[0].type, 'pan');

  const trackLeak = scanForPciLeaks(';4111111111111111=2612');
  assert.equal(trackLeak.clean, false);

  const cvvLeak = scanForPciLeaks('{"cvv": "412"}');
  assert.equal(cvvLeak.clean, false);
  assert.equal(cvvLeak.findings[0].type, 'cvv');

  const safeWithLuhnToken = scanForPciLeaks('masked=411111******1111 token=TKN-4111111111111111');
  assert.equal(safeWithLuhnToken.clean, true);
  assert.throws(() => assertPciSafe({ rawPan: '4111111111111111' }), /PCI-DSS guard/);
});

test('rejects duplicate sequence numbers and mixed batch IDs', () => {
  assert.throws(
    () =>
      validateBatchIntegrity([
        { batchId: 'B1', seqNo: 1 },
        { batchId: 'B1', seqNo: 1 },
      ]),
    /Duplicate sequence number/
  );
  assert.throws(
    () =>
      validateBatchIntegrity([
        { batchId: 'B1', seqNo: 1 },
        { batchId: 'B2', seqNo: 2 },
      ]),
    /Mixed batch IDs/
  );
});

test('tokenizes sample clearing batch, writes batch-summary.json, and verifies all proofs', async () => {
  const outDir = mkdtempSync(join(tmpdir(), 'pci-anchor-test-'));
  try {
    const res = await processClearingBatch(SAMPLE_BATCH, outDir, { mode: 'dry-run' });
    assert.equal(res.records.length, 4);
    assert.equal(res.validRecords.length, 3);
    assert.equal(res.records[3].status, 'REJ');

    const serializedAudit = readFileSync(join(outDir, 'audit-records.json'), 'utf8');
    assert.equal(scanForPciLeaks(serializedAudit).clean, true);

    const summary = JSON.parse(readFileSync(join(outDir, 'batch-summary.json'), 'utf8'));
    assert.equal(summary.anchoredRecords, 3);
    assert.equal(summary.rejectedRecords, 1);
    assert.equal(summary.totalMinorUnits, '71350');

    const receipt = JSON.parse(readFileSync(join(outDir, 'anchor-receipt.json'), 'utf8'));
    const proofs = JSON.parse(readFileSync(join(outDir, 'proofs.json'), 'utf8'));

    const allCheck = verifyAllProofs(proofs, receipt);
    assert.equal(allCheck.verified, true);
    assert.equal(allCheck.checkedCount, 3);
    assert.equal(allCheck.totalMinorUnits, '71350');
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

test('verifies anchored Merkle root against TON Center runGetMethod', async () => {
  let returnMatch = true;
  const mockRpc = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    const flag = returnMatch ? '-0x1' : '0x0';
    res.end(JSON.stringify({ ok: true, result: { exit_code: 0, stack: [['num', flag]] } }));
  });
  await new Promise((r) => mockRpc.listen(0, '127.0.0.1', r));
  const rpcUrl = `http://127.0.0.1:${mockRpc.address().port}/runGetMethod`;

  try {
    const receipt = {
      contractAddress: 'EQ_TEST_ANCHOR',
      anchor: { batchId: 2026120, merkleRootHex: 'ab'.repeat(32), merkleRootUint256: '12345' },
    };

    const okRes = await verifyOnChainAnchor(receipt, { rpcUrl });
    assert.equal(okRes.onChainVerified, true);

    returnMatch = false;
    const badRes = await verifyOnChainAnchor(receipt, { rpcUrl });
    assert.equal(badRes.onChainVerified, false);
  } finally {
    await new Promise((r) => mockRpc.close(r));
  }
});

test('changes surrogate tokens when PCI_TOKEN_SALT changes', () => {
  const defaultRes = tokenizeClearingFile(SAMPLE_BATCH, { engine: 'js' });
  const rotatedRes = tokenizeClearingFile(SAMPLE_BATCH, {
    engine: 'js',
    salt: 'ROTATED-SALT-02 ',
  });

  assert.notEqual(defaultRes.records[0].panToken, rotatedRes.records[0].panToken);
  assert.equal(defaultRes.records[0].maskedPan, rotatedRes.records[0].maskedPan);
});

test('matches GnuCOBOL binary tokenization identically against JS reference engine', { skip: !existsSync(COBOL_BIN) }, () => {
  const cobolRes = tokenizeClearingFile(SAMPLE_BATCH, { cobolBin: COBOL_BIN });
  const jsRes = tokenizeClearingFile(SAMPLE_BATCH, { engine: 'js' });

  assert.equal(cobolRes.engine, 'gnucobol');
  assert.equal(jsRes.engine, 'js-reference');
  assert.deepEqual(cobolRes.records, jsRes.records);

  const cobolRotated = tokenizeClearingFile(SAMPLE_BATCH, {
    cobolBin: COBOL_BIN,
    salt: 'ROTATED-SALT-02 ',
  });
  const jsRotated = tokenizeClearingFile(SAMPLE_BATCH, {
    engine: 'js',
    salt: 'ROTATED-SALT-02 ',
  });
  assert.deepEqual(cobolRotated.records, jsRotated.records);
});
