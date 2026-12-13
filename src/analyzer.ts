import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface InspectionReport {
  file: string;
  sizeBytes: number;
  sha256: string;
  entropy: number;
  riskLevel: "LOW" | "MEDIUM" | "HIGH";
  indicators: string[];
  urls: string[];
  ips: string[];
}

const SUSPICIOUS_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "Encoded PowerShell (-EncodedCommand/-enc)", regex: /(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{12,}/i },
  { label: "Dynamic execution (Invoke-Expression / eval)", regex: /\b(invoke-expression|iex|eval)\b/i },
  { label: "Network download cradle (curl/wget/Invoke-WebRequest)", regex: /\b(invoke-webrequest|downloadstring|curl|wget)\b/i },
  { label: "Registry persistence key (CurrentVersion\\Run)", regex: /currentversion\\run/i },
  { label: "Process spawn / shell invocation", regex: /\b(child_process|cmd\.exe|\/bin\/sh|\/bin\/bash)\b/i },
];

/**
 * Computes Shannon entropy (0..8) for a byte buffer to flag packed/obfuscated payloads.
 */
export function computeEntropy(buffer: Buffer): number {
  if (buffer.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (const byte of buffer) counts[byte]++;
  let entropy = 0;
  for (const count of counts) {
    if (count === 0) continue;
    const p = count / buffer.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

/**
 * Performs safe static inspection on a script or binary without executing it.
 */
export function inspectFile(filePath: string): InspectionReport {
  const buf = fs.readFileSync(filePath);
  const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
  const entropy = computeEntropy(buf);
  const text = buf.toString("utf8");

  const indicators = SUSPICIOUS_PATTERNS.filter((p) => p.regex.test(text)).map((p) => p.label);
  if (entropy >= 7.2) {
    indicators.push(`High Shannon entropy (${entropy}) — possible packed or encrypted payload`);
  }

  const urls = [...new Set(text.match(/https?:\/\/[^\s"'<>]+/g) ?? [])].slice(0, 20);
  const ips = [
    ...new Set(text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) ?? []),
  ].slice(0, 20);

  let riskLevel: InspectionReport["riskLevel"] = "LOW";
  if (indicators.length >= 2 || entropy >= 7.2) riskLevel = "HIGH";
  else if (indicators.length === 1 || urls.length > 0 || ips.length > 0) riskLevel = "MEDIUM";

  return {
    file: path.basename(filePath),
    sizeBytes: buf.length,
    sha256,
    entropy,
    riskLevel,
    indicators,
    urls,
    ips,
  };
}
