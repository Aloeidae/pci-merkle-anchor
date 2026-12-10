import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { processClearingBatch } from '../src/cli.js';
import { tokenizeClearingFile } from '../src/cobol-batch.js';
import { buildMerkleTree, getProof, hashLeaf, hashPair, verifyProof } from '../src/merkle.js';
import { assertPciSafe, scanForPciLeaks } from '../src/pci-guard.js';

const SAMPLE_BATCH = resolve(import.meta.dirname, '../../sample-data/clearing-batch-001.dat');
const COBOL_BIN = resolve(import.meta.dirname, '../../cobol/bin/pan-tokenizer');

test('builds Merkle tree and verifies inclusion proofs for every leaf', () => {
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

test('detects raw Luhn-valid PANs and track data while allowing masked PANs', () => {
  const leak = scanForPciLeaks('card=4111111111111111');
  assert.equal(leak.clean, false);
  assert.equal(leak.findings[0].type, 'pan');

  const trackLeak = scanForPciLeaks(';4111111111111111=2612');
  assert.equal(trackLeak.clean, false);

  const safe = scanForPciLeaks('masked=411111******1111 token=TKN-0001234567890123');
  assert.equal(safe.clean, true);
  assert.throws(() => assertPciSafe({ rawPan: '4111111111111111' }), /PCI-DSS guard/);
});

test('tokenizes sample clearing batch, drops invalid PAN, and verifies Merkle proofs', async () => {
  const outDir = mkdtempSync(join(tmpdir(), 'pci-anchor-test-'));
  try {
    const res = await processClearingBatch(SAMPLE_BATCH, outDir, { mode: 'dry-run' });
    assert.equal(res.records.length, 4);
    assert.equal(res.validRecords.length, 3);
    assert.equal(res.records[3].status, 'REJ');

    const serializedAudit = readFileSync(join(outDir, 'audit-records.json'), 'utf8');
    assert.equal(scanForPciLeaks(serializedAudit).clean, true);

    const receipt = JSON.parse(readFileSync(join(outDir, 'anchor-receipt.json'), 'utf8'));
    const proofs = JSON.parse(readFileSync(join(outDir, 'proofs.json'), 'utf8'));

    assert.equal(receipt.status, 'simulated');
    assert.equal(receipt.anchor.recordCount, 3);
    assert.equal(receipt.anchor.totalMinorUnits, 71350);

    for (const item of proofs) {
      assert.equal(verifyProof(item.record, item.proof, receipt.anchor.merkleRootHex), true);
    }
  } finally {
    rmSync(outDir, { recursive: true, force: true });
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
