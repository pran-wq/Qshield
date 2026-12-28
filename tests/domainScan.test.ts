import { describe, expect, it } from 'vitest';
import { buildFindings, hygieneScore, isPrivateIp } from '../src/services/discovery/domainScan.js';

describe('domain scan guards and findings', () => {
  it('refuses private/internal addresses', () => {
    for (const ip of ['10.0.0.1', '172.16.0.5', '192.168.1.1', '127.0.0.1', '169.254.169.254', '::1'])
      expect(isPrivateIp(ip)).toBe(true);
    expect(isPrivateIp('8.8.8.8')).toBe(false);
  });
  it('flags old TLS, missing TLS1.3 and expiring certificate', () => {
    const f = buildFindings({ supports: { 'TLS1.0': true, 'TLS1.1': false, 'TLS1.2': true, 'TLS1.3': false }, cipher: 'ECDHE-RSA-AES256-GCM-SHA384', daysLeft: 10 });
    expect(f.map(x => x.title)).toContain('Old TLS still enabled');
    expect(f.map(x => x.title)).toContain('TLS 1.3 not offered');
    expect(f.map(x => x.title)).toContain('Certificate expiring soon');
    expect(hygieneScore(f)).toBe(50);
  });
  it('clean TLS1.3 scan only reports PQ unknown, never safe', () => {
    const f = buildFindings({ supports: { 'TLS1.0': false, 'TLS1.1': false, 'TLS1.2': true, 'TLS1.3': true }, cipher: 'TLS_AES_256_GCM_SHA384', daysLeft: 200 });
    expect(f).toHaveLength(1);
    expect(f[0]?.detail).toContain('unknown');
    expect(hygieneScore(f)).toBe(100);
  });
});
