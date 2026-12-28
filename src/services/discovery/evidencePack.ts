import { createHash } from 'node:crypto';
import type { DomainScanResult } from './domainScan.js';

/** Auditor-readable evidence pack. Maps evidence to clauses; never certifies compliance or quantum safety. */
export interface EvidencePack {
  pack_version: '1.0'; generated_at: string; organization: string; domain: string;
  scope: string; method: string[];
  domain_scan: DomainScanResult | null;
  cbom_summary: { total_components: number; algorithms: string[]; quantum_vulnerable: string[] } | null;
  clause_mapping: Array<{ source: string; requirement: string; evidence: string; status: string }>;
  next_steps: string[]; rescan_due: string; disclaimer: string;
  integrity: { algorithm: 'SHA-256'; content_hash: string; verify: string };
}

const VULNERABLE = ['RSA', 'ECDSA', 'ECDH', 'ED25519', 'ED448', 'DSA', 'DH', 'MD5', 'SHA1', '3DES', 'DES', 'RC4'];

export function buildEvidencePack(input: {
  organization: string; domain: string; scan?: DomainScanResult | null;
  cbomAlgorithms?: string[];
}): EvidencePack {
  const algorithms = [...new Set((input.cbomAlgorithms ?? []).map(a => a.toUpperCase()))];
  const vulnerable = algorithms.filter(a => VULNERABLE.some(v => a.startsWith(v)));
  const now = new Date();
  const rescan = new Date(now.getTime() + 30 * 86400000);
  const hasScan = Boolean(input.scan);
  const hasCbom = algorithms.length > 0;
  const clause = (source: string, requirement: string, evidence: string, ok: boolean) =>
    ({ source, requirement, evidence, status: ok ? 'evidence_attached' : 'evidence_missing' });
  const next: string[] = [];
  if (!hasScan) next.push('Run the authorized domain/TLS scan and attach results.');
  if (!hasCbom) next.push('Run CryptoDrishti locally and upload the CycloneDX CBOM (source code stays with you).');
  if (vulnerable.length) next.push(`Plan migration for quantum-vulnerable algorithms: ${vulnerable.join(', ')}.`);
  next.push('Re-scan within 30 days and after any certificate/TLS change; keep packs as dated evidence.');
  const pack: Omit<EvidencePack, 'integrity'> = {
    pack_version: '1.0', generated_at: now.toISOString(), organization: input.organization, domain: input.domain,
    scope: 'Public TLS/certificate surface and declared cryptographic inventory (CBOM). Internal networks, KMS/HSM and cloud crypto are out of scope unless separately evidenced.',
    method: [
      ...(hasScan ? ['Authorized domain/TLS scan: TLS versions, cipher, certificate facts, findings with fixes.'] : []),
      ...(hasCbom ? ['CryptoDrishti vendor-side scan exported as CycloneDX 1.6 CBOM; assessed by QShield engine.'] : []),
      'Clause mapping to RBI Q-SAFE recommendations, SEBI CSCRF and CERT-In guidance.',
    ],
    domain_scan: input.scan ?? null,
    cbom_summary: hasCbom ? { total_components: algorithms.length, algorithms, quantum_vulnerable: vulnerable } : null,
    clause_mapping: [
      clause('RBI Q-SAFE (recommendation, Dec 2026)', 'Vendor CBOM in procurement from FY2027-28', 'CBOM summary attached', hasCbom),
      clause('RBI Q-SAFE (recommendation)', 'Cryptographic inventory baseline', 'Domain scan + CBOM inventory', hasScan && hasCbom),
      clause('SEBI CSCRF', 'Cryptographic inventory and PQ risk assessment', 'Algorithm list with vulnerable flags', hasCbom),
      clause('CERT-In xBOM v2.0', 'CBOM in CycloneDX format', 'CycloneDX 1.6 CBOM from CryptoDrishti', hasCbom),
      clause('CERT-In CIAD-2026-0063', 'PQC readiness advisory', 'TLS 1.3 / hybrid key-exchange status in scan', hasScan),
    ],
    next_steps: next, rescan_due: rescan.toISOString().slice(0, 10),
    disclaimer: 'This pack organises evidence for review. It does not certify security, regulatory compliance or quantum safety. Post-quantum key-exchange status is unknown unless separately verified. Scan results are point-in-time outside observations.',
  };
  const content_hash = createHash('sha256').update(JSON.stringify(pack)).digest('hex');
  return { ...pack, integrity: { algorithm: 'SHA-256', content_hash,
    verify: 'Remove the integrity field, JSON-serialize the rest exactly as received, SHA-256 it, and compare. Any edit changes the hash. Or paste the pack into QShield Verify.' } };
}
export function verifyEvidencePack(pack: EvidencePack): { valid: boolean; reason: string } {
  if (!pack?.integrity?.content_hash) return { valid: false, reason: 'No integrity hash in this pack.' };
  const { integrity, ...rest } = pack;
  const hash = createHash('sha256').update(JSON.stringify(rest)).digest('hex');
  return hash === integrity.content_hash
    ? { valid: true, reason: 'Hash matches. Pack is exactly as generated.' }
    : { valid: false, reason: 'Hash mismatch. Pack was edited after generation.' };
}
