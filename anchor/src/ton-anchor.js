import { createHash } from 'node:crypto';
import { assertPciSafe } from './pci-guard.js';

export function buildAnchorPayload({ batchId, merkleRoot, recordCount, totalMinorUnits }) {
  const numericBatchId = Number(String(batchId).replace(/\D/g, '').slice(-12) || 1);
  const payload = {
    contract: 'MerkleAnchor',
    messageType: 'AnchorBatch',
    batchId: numericBatchId,
    batchLabel: String(batchId),
    merkleRootHex: merkleRoot,
    merkleRootUint256: BigInt('0x' + merkleRoot).toString(),
    recordCount,
    totalMinorUnits: typeof totalMinorUnits === 'bigint' ? Number(totalMinorUnits) : totalMinorUnits,
    totalMinorUnitsExact: String(totalMinorUnits),
    createdAt: new Date().toISOString(),
  };

  assertPciSafe(payload);
  return payload;
}

export async function publishAnchor(payload, options = {}) {
  assertPciSafe(payload);
  const mode = options.mode || 'dry-run';

  if (mode === 'dry-run') {
    const receiptHash = createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    return {
      status: 'simulated',
      mode,
      network: options.network || 'testnet',
      contractAddress: options.contractAddress || process.env.TON_ANCHOR_CONTRACT || 'EQ_UNDEPLOYED_DRY_RUN',
      txHash: receiptHash,
      anchor: payload,
    };
  }

  const endpoint =
    options.rpcUrl || process.env.TON_RPC_URL || 'https://testnet.toncenter.com/api/v2/jsonRPC';
  const apiKey = options.apiKey || process.env.TON_API_KEY;
  const boc = options.signedBoc || process.env.TON_SIGNED_BOC;

  if (!boc) {
    throw new Error(
      'Testnet anchor broadcast requires a signed BOC (TON_SIGNED_BOC) targeting MerkleAnchor.'
    );
  }

  const headers = { 'content-type': 'application/json' };
  if (apiKey) headers['X-API-Key'] = apiKey;

  const res = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      id: 1,
      jsonrpc: '2.0',
      method: 'sendBocReturnHash',
      params: { boc },
    }),
  });

  if (!res.ok) {
    throw new Error(`TON RPC error: HTTP ${res.status}`);
  }
  const body = await res.json();
  if (body.error) {
    throw new Error(`TON RPC rejected BOC: ${body.error.message || JSON.stringify(body.error)}`);
  }

  return {
    status: 'broadcast',
    mode,
    network: options.network || 'testnet',
    contractAddress: options.contractAddress || process.env.TON_ANCHOR_CONTRACT || '',
    txHash: body.result?.hash || '',
    anchor: payload,
  };
}

// Queries MerkleAnchor.verifyRoot(batchId, expectedRoot) via TON Center runGetMethod.
export async function verifyOnChainAnchor(receipt, options = {}) {
  const contractAddress =
    options.contractAddress || receipt?.contractAddress || process.env.TON_ANCHOR_CONTRACT;
  if (!contractAddress || contractAddress === 'EQ_UNDEPLOYED_DRY_RUN') {
    throw new Error('A deployed MerkleAnchor contract address (--contract) is required');
  }

  const endpoint =
    options.rpcUrl ||
    process.env.TON_GET_METHOD_URL ||
    'https://testnet.toncenter.com/api/v2/runGetMethod';
  const apiKey = options.apiKey || process.env.TON_API_KEY;

  const headers = { 'content-type': 'application/json' };
  if (apiKey) headers['X-API-Key'] = apiKey;

  const res = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      address: contractAddress,
      method: 'verifyRoot',
      stack: [
        ['num', String(receipt.anchor.batchId)],
        ['num', String(receipt.anchor.merkleRootUint256)],
      ],
    }),
  });

  if (!res.ok) {
    throw new Error(`TON Center HTTP ${res.status}`);
  }
  const body = await res.json();
  if (!body.ok || body.result?.exit_code !== 0) {
    throw new Error(`MerkleAnchor.verifyRoot failed (exit=${body.result?.exit_code ?? 'unknown'})`);
  }

  const top = body.result?.stack?.[0]?.[1];
  const matched = top !== undefined && String(top) !== '0x0' && String(top) !== '0';

  return {
    contractAddress,
    batchId: receipt.anchor.batchId,
    merkleRootHex: receipt.anchor.merkleRootHex,
    onChainVerified: matched,
  };
}
