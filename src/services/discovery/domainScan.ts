import { lookup, resolveTxt, resolveCaa } from 'node:dns/promises';
import { isIP } from 'node:net';
import tls from 'node:tls';

/** Domain/TLS scan: outside observation only. Never certifies security or quantum safety. */
export interface ScanFinding { severity: 'critical'|'high'|'medium'|'low'|'info'; title: string; detail: string; fix: string }
export interface DomainScanResult {
  host: string; scanned_at: string; tls_version: string | null; cipher: string | null;
  supports: Record<string, boolean>;
  certificate: { subject: string; issuer: string; valid_from: string; valid_to: string; days_left: number; serial: string; san: string[] } | null;
  hygiene_score: number; findings: ScanFinding[]; limits: string;
  dns_hygiene: { spf: boolean; dmarc: string | null; dkim_selectors_found: string[]; caa: boolean };
}

export function isPrivateIp(ip: string): boolean {
  if (ip === '::1' || ip.startsWith('fe80:') || ip.startsWith('fc') || ip.startsWith('fd')) return true;
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(Number.isNaN)) return true;
  const [a=0,b=0] = p;
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224;
}

export function buildFindings(input: { supports: Record<string, boolean>; cipher: string | null; daysLeft: number | null }): ScanFinding[] {
  const f: ScanFinding[] = [];
  const add = (severity: ScanFinding['severity'], title: string, detail: string, fix: string) => f.push({ severity, title, detail, fix });
  if (input.supports['TLS1.0'] || input.supports['TLS1.1'])
    add('high', 'Old TLS still enabled', 'TLS 1.0/1.1 are deprecated and fail modern bank/vendor checks.', 'Disable TLS below 1.2; prefer TLS 1.3.');
  if (!input.supports['TLS1.3'])
    add('medium', 'TLS 1.3 not offered', 'TLS 1.3 is required for hybrid post-quantum key exchange.', 'Enable TLS 1.3, then hybrid X25519MLKEM768 where supported.');
  if (input.daysLeft !== null && input.daysLeft < 0)
    add('critical', 'Certificate expired', `Certificate expired ${-input.daysLeft} days ago.`, 'Renew immediately and automate renewal.');
  else if (input.daysLeft !== null && input.daysLeft <= 30)
    add('high', 'Certificate expiring soon', `Certificate expires in ${input.daysLeft} days.`, 'Renew now; set 30/14/7-day expiry alerts.');
  const cipher = (input.cipher ?? '').toUpperCase();
  if (/(RC4|3DES|DES|MD5|NULL|EXPORT)/.test(cipher))
    add('high', 'Weak cipher negotiated', `Negotiated cipher: ${input.cipher}.`, 'Use ECDHE + AES-GCM/ChaCha20 or TLS 1.3 suites only.');
  add('info', 'Post-quantum key exchange not verified',
    'PQ status is unknown from this scan, not safe.',
    'Verify X25519MLKEM768 support on your CDN/server and record it in the CBOM evidence pack.');
  return f;
}

export function hygieneScore(findings: ScanFinding[]): number {
  const w = { critical: 40, high: 20, medium: 10, low: 5, info: 0 } as const;
  return Math.max(0, 100 - findings.reduce((s, f) => s + w[f.severity], 0));
}

function probe(host: string, ip: string, minVersion: tls.SecureVersion, maxVersion: tls.SecureVersion): Promise<{ version: string | null; cipher: string | null; cert: tls.PeerCertificate | null }> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: ip, port: 443, servername: host, minVersion, maxVersion, timeout: 8000 }, () => {
      const cert = socket.getPeerCertificate();
      const out = { version: socket.getProtocol(), cipher: socket.getCipher()?.name ?? null, cert: cert && Object.keys(cert).length ? cert : null };
      socket.end(); resolve(out);
    });
    socket.on('timeout', () => { socket.destroy(); reject(new Error('timeout')); });
    socket.on('error', reject);
  });
}

export function dnsFindings(d: DomainScanResult['dns_hygiene']): ScanFinding[] {
  const f: ScanFinding[] = [];
  if (!d.spf) f.push({ severity: 'medium', title: 'No SPF record', detail: 'Anyone can spoof email from your domain more easily; banks ask for SPF in questionnaires.', fix: 'Publish a TXT record: v=spf1 include:<your mail provider> -all' });
  if (!d.dmarc) f.push({ severity: 'medium', title: 'No DMARC record', detail: 'No policy telling receivers what to do with spoofed mail from your domain.', fix: 'Publish _dmarc TXT: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain' });
  else if (/p=none/i.test(d.dmarc)) f.push({ severity: 'low', title: 'DMARC only monitoring (p=none)', detail: 'DMARC exists but spoofed mail is still delivered.', fix: 'Move to p=quarantine, then p=reject after checking reports.' });
  if (!d.dkim_selectors_found.length) f.push({ severity: 'low', title: 'No DKIM found on common selectors', detail: 'Checked default/google/selector1/selector2. Custom selectors are not visible to this scan.', fix: 'Enable DKIM signing in your mail provider and publish the selector record.' });
  if (!d.caa) f.push({ severity: 'low', title: 'No CAA record', detail: 'Any certificate authority may issue certificates for your domain.', fix: 'Publish CAA record naming only your CA, e.g. 0 issue "letsencrypt.org"' });
  return f;
}
async function dnsHygiene(host: string): Promise<DomainScanResult['dns_hygiene']> {
  const txt = async (name: string): Promise<string[]> => { try { return (await resolveTxt(name)).map(r => r.join('')); } catch { return []; } };
  const root = host.split('.').slice(-2).join('.');
  const [spfRecords, dmarcRecords, caa] = await Promise.all([txt(root), txt(`_dmarc.${root}`),
    resolveCaa(root).then(r => r.length > 0).catch(() => false)]);
  const selectors = ['default', 'google', 'selector1', 'selector2'];
  const found: string[] = [];
  for (const sel of selectors) { const r = await txt(`${sel}._domainkey.${root}`); if (r.some(x => /v=DKIM1|k=rsa|p=/i.test(x))) found.push(sel); }
  return { spf: spfRecords.some(r => /^v=spf1/i.test(r)), dmarc: dmarcRecords.find(r => /^v=DMARC1/i.test(r)) ?? null, dkim_selectors_found: found, caa };
}
export async function scanDomain(rawHost: string): Promise<DomainScanResult> {
  const host = rawHost.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0]?.split(':')[0] ?? '';
  if (!host.includes('.') || isIP(host)) throw new Error('Enter a valid public domain name.');
  const { address } = await lookup(host);
  if (isPrivateIp(address)) throw new Error('Refusing to scan a non-public address.');
  const main = await probe(host, address, 'TLSv1.2', 'TLSv1.3');
  const versions: Array<[string, tls.SecureVersion]> = [['TLS1.0', 'TLSv1'], ['TLS1.1', 'TLSv1.1'], ['TLS1.2', 'TLSv1.2'], ['TLS1.3', 'TLSv1.3']];
  const supports: Record<string, boolean> = {};
  for (const [label, v] of versions) {
    try { await probe(host, address, v, v); supports[label] = true; } catch { supports[label] = false; }
  }
  const cert = main.cert;
  const validTo = cert?.valid_to ?? '';
  const daysLeft = validTo ? Math.floor((Date.parse(validTo) - Date.now()) / 86400000) : null;
  const dns = await dnsHygiene(host);
  const findings = [...buildFindings({ supports, cipher: main.cipher, daysLeft }), ...dnsFindings(dns)];
  return {
    host, scanned_at: new Date().toISOString(), tls_version: main.version, cipher: main.cipher, supports,
    certificate: cert ? {
      subject: String(cert.subject?.CN ?? ''), issuer: String(cert.issuer?.O ?? cert.issuer?.CN ?? ''),
      valid_from: cert.valid_from, valid_to: cert.valid_to, days_left: daysLeft ?? 0,
      serial: cert.serialNumber ?? '', san: (cert.subjectaltname ?? '').split(', ').map(s => s.replace(/^DNS:/, '')).filter(Boolean),
    } : null,
    hygiene_score: hygieneScore(findings), findings, dns_hygiene: dns,
    limits: 'Point-in-time outside observation only. A good score does not prove security or quantum safety; CDN results may differ from origin.',
  };
}
