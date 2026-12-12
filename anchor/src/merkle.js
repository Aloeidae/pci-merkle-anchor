import { createHash } from 'node:crypto';

// Domain separation prefixes prevent second-preimage attacks.
const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

// Deterministic sorted-key JSON so external verifiers produce identical leaf hashes.
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',') + '}';
}

export function hashLeaf(data) {
  let buf;
  if (Buffer.isBuffer(data)) {
    buf = data;
  } else if (typeof data === 'string') {
    buf = Buffer.from(data, 'utf8');
  } else {
    buf = Buffer.from(canonicalJson(data), 'utf8');
  }
  return createHash('sha256').update(LEAF_PREFIX).update(buf).digest('hex');
}

export function hashPair(leftHex, rightHex) {
  const left = Buffer.from(leftHex, 'hex');
  const right = Buffer.from(rightHex, 'hex');
  return createHash('sha256').update(NODE_PREFIX).update(left).update(right).digest('hex');
}

export function buildMerkleTree(records) {
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error('Cannot build Merkle tree from empty record list');
  }

  const leaves = records.map((rec) => hashLeaf(rec));
  const layers = [leaves];

  let current = leaves;
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(hashPair(left, right));
    }
    layers.push(next);
    current = next;
  }

  return {
    root: current[0],
    leafCount: leaves.length,
    layers,
  };
}

export function getProof(tree, index) {
  if (index < 0 || index >= tree.leafCount) {
    throw new Error(`Leaf index ${index} out of range`);
  }

  const proof = [];
  let idx = index;

  for (let level = 0; level < tree.layers.length - 1; level++) {
    const layer = tree.layers[level];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const siblingHash = siblingIdx < layer.length ? layer[siblingIdx] : layer[idx];

    proof.push({
      position: isRight ? 'left' : 'right',
      hash: siblingHash,
    });

    idx = Math.floor(idx / 2);
  }

  return {
    index,
    leafHash: tree.layers[0][index],
    root: tree.root,
    proof,
  };
}

export function verifyProof(record, proofBundle, expectedRoot) {
  let computed = hashLeaf(record);
  if (proofBundle.leafHash && computed !== proofBundle.leafHash) {
    return false;
  }

  for (const step of proofBundle.proof) {
    computed =
      step.position === 'left'
        ? hashPair(step.hash, computed)
        : hashPair(computed, step.hash);
  }

  return computed === expectedRoot;
}
