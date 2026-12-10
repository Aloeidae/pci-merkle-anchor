import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { isLuhnValid } from './pci-guard.js';

const DEFAULT_COBOL_BIN = resolve(import.meta.dirname, '../../cobol/bin/pan-tokenizer');
const DEFAULT_SALT = 'PCI-CDE-SALT-01 ';

// Matches cobol/copybooks/CLEARING-IN.cpy (87 chars).
export function parseClearingLine(line) {
  return {
    batchId: line.slice(0, 12).trim(),
    seqNo: Number(line.slice(12, 18)),
    pan: line.slice(18, 37).trim(),
    amountCents: Number(line.slice(37, 49)),
    currency: line.slice(49, 52).trim(),
    merchantId: line.slice(52, 67).trim(),
    authCode: line.slice(67, 73).trim(),
    timestamp: line.slice(73, 87).trim(),
  };
}

// Matches cobol/copybooks/TOKEN-AUDIT.cpy (111 chars).
export function parseAuditLine(line) {
  return {
    batchId: line.slice(0, 12).trim(),
    seqNo: Number(line.slice(12, 18)),
    panToken: line.slice(18, 38).trim(),
    maskedPan: line.slice(38, 57).trim(),
    amountCents: Number(line.slice(57, 69)),
    currency: line.slice(69, 72).trim(),
    merchantId: line.slice(72, 87).trim(),
    authCode: line.slice(87, 93).trim(),
    timestamp: line.slice(93, 107).trim(),
    status: line.slice(107, 111).trim(),
  };
}

function maskPan(pan) {
  if (pan.length < 10) return 'INVALID-PAN';
  return pan.slice(0, 6) + '*'.repeat(pan.length - 10) + pan.slice(-4);
}

// Matches COBOL BUILD-SURROGATE-TOKEN (FUNCTION ORD is 1-based ASCII + 1).
function buildSurrogateToken(pan, salt = DEFAULT_SALT) {
  const mod = 10000000000000000n;
  let acc = 5381n;
  for (let i = 0; i < pan.length; i++) {
    const ord = BigInt(pan.charCodeAt(i) + 1);
    acc = (acc * 33n + ord) % mod;
  }
  const paddedSalt = salt.padEnd(16, ' ').slice(0, 16);
  for (let i = 0; i < 16; i++) {
    const ord = BigInt(paddedSalt.charCodeAt(i) + 1);
    acc = (acc * 33n + ord) % mod;
  }
  return `TKN-${acc.toString().padStart(16, '0')}`;
}

export function tokenizeClearingFile(inputPath, options = {}) {
  const cobolBin = options.cobolBin || process.env.COBOL_TOKENIZER_BIN || DEFAULT_COBOL_BIN;
  const forceJs = options.engine === 'js' || process.env.TOKENIZER_ENGINE === 'js';
  const salt = options.salt || process.env.PCI_TOKEN_SALT || DEFAULT_SALT;

  if (!forceJs && existsSync(cobolBin)) {
    const dir = mkdtempSync(join(tmpdir(), 'pci-anchor-'));
    const outPath = join(dir, 'audit.dat');
    try {
      const env = { ...process.env };
      if (options.salt) env.PCI_TOKEN_SALT = options.salt;
      execFileSync(cobolBin, [inputPath, outPath], { stdio: 'pipe', env });
      const lines = readFileSync(outPath, 'ascii').split(/\r?\n/).filter(Boolean);
      return {
        engine: 'gnucobol',
        records: lines.map(parseAuditLine),
      };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  const lines = readFileSync(inputPath, 'ascii').split(/\r?\n/).filter(Boolean);
  const records = lines.map((line) => {
    const rec = parseClearingLine(line);
    if (!isLuhnValid(rec.pan)) {
      return {
        batchId: rec.batchId,
        seqNo: rec.seqNo,
        panToken: 'TKN-INVALID-PAN',
        maskedPan: 'INVALID-PAN',
        amountCents: rec.amountCents,
        currency: rec.currency,
        merchantId: rec.merchantId,
        authCode: rec.authCode,
        timestamp: rec.timestamp,
        status: 'REJ',
      };
    }
    return {
      batchId: rec.batchId,
      seqNo: rec.seqNo,
      panToken: buildSurrogateToken(rec.pan, salt),
      maskedPan: maskPan(rec.pan),
      amountCents: rec.amountCents,
      currency: rec.currency,
      merchantId: rec.merchantId,
      authCode: rec.authCode,
      timestamp: rec.timestamp,
      status: 'OK',
    };
  });

  return {
    engine: 'js-reference',
    records,
  };
}
