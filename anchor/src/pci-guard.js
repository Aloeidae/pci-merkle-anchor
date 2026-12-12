const SURROGATE_TOKEN_RE = /\bTKN-\d{16}\b/g;
const PAN_CANDIDATE_RE = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;
const TRACK1_RE = /%B\d{13,19}\^[^^]+\^\d{4}/;
const TRACK2_RE = /;\d{13,19}=\d{4}/;
const CVV_LABEL_RE = /\b(?:cvv|cvc|cid|cvv2)\b["'\s:=]+\d{3,4}\b/i;

export function isLuhnValid(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

// Scans text for unmasked PANs, CVV labels, or track sentinels before data leaves CDE.
export function scanForPciLeaks(text) {
  const findings = [];
  const str = String(text || '');

  if (TRACK1_RE.test(str)) {
    findings.push({ type: 'track1', message: 'Track 1 sentinel detected' });
  }
  if (TRACK2_RE.test(str)) {
    findings.push({ type: 'track2', message: 'Track 2 sentinel detected' });
  }
  if (CVV_LABEL_RE.test(str)) {
    findings.push({ type: 'cvv', message: 'CVV/CVC security code detected' });
  }

  // Strip explicitly prefixed surrogate tokens so 16-digit token hashes do not false-positive on Luhn.
  const scrubbed = str.replace(SURROGATE_TOKEN_RE, 'TKN-REDACTED');
  const matches = scrubbed.match(PAN_CANDIDATE_RE) || [];
  for (const match of matches) {
    const digits = match.replace(/[ -]/g, '');
    if (isLuhnValid(digits)) {
      findings.push({
        type: 'pan',
        length: digits.length,
        preview: `${digits.slice(0, 6)}******${digits.slice(-4)}`,
      });
    }
  }

  return {
    clean: findings.length === 0,
    findings,
  };
}

export function assertPciSafe(payload) {
  const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const result = scanForPciLeaks(serialized);
  if (!result.clean) {
    const summary = result.findings.map((f) => f.type).join(', ');
    throw new Error(`PCI-DSS guard blocked outbound payload (${summary})`);
  }
}
