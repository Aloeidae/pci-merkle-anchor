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
    totalMinorUnits,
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
