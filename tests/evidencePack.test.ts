import { describe, expect, it } from 'vitest';
import { buildEvidencePack } from '../src/services/discovery/evidencePack.js';

describe('evidence pack', () => {
  it('maps CBOM evidence to clauses and flags vulnerable algorithms', () => {
    const pack = buildEvidencePack({ organization: 'Acme Fintech', domain: 'acme.example', cbomAlgorithms: ['RSA', 'MD5', 'SHA-256'] });
    expect(pack.cbom_summary?.quantum_vulnerable).toEqual(['RSA', 'MD5']);
    expect(pack.clause_mapping.find(c => c.source.includes('Q-SAFE'))?.status).toBe('evidence_attached');
    expect(pack.disclaimer).toContain('does not certify');
    expect(pack.next_steps.join(' ')).toContain('domain/TLS scan');
  });
  it('missing evidence is stated, never invented', () => {
    const pack = buildEvidencePack({ organization: 'Acme', domain: 'acme.example' });
    expect(pack.cbom_summary).toBeNull();
    expect(pack.clause_mapping.every(c => c.status === 'evidence_missing')).toBe(true);
  });
});
