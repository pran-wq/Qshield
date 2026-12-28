import { describe, expect, it } from 'vitest';
import { CbomAlgorithmComponentSchema } from '../src/contracts/index.js';
import { assessCryptography } from '../src/rules/crypto/engine.js';
import { normaliseComponent } from '../src/services/cbomIngestion.js';

/** Components exactly as exported by CryptoDrishti 0.9.0 demo scan (CycloneDX 1.6, schema PASS),
 *  mapped through the same sanitized shape the browser CBOM parser sends. */
const CRYPTODRISHTI_COMPONENTS = [
  { source_path: 'components.0', name: 'RSA', primitive: 'pke', crypto_functions: ['encapsulate', 'decapsulate'], oid: '1.2.840.113549.1.1.1', nist_quantum_security_level: 0 },
  { source_path: 'components.1', name: 'MD5', primitive: 'hash', crypto_functions: ['digest'], oid: '1.2.840.113549.2.5', nist_quantum_security_level: 0 },
  { source_path: 'components.4', name: 'SHA-256', primitive: 'hash', crypto_functions: ['digest'], oid: '2.16.840.1.101.3.4.2.1', nist_quantum_security_level: 2 },
] as const;

describe('CryptoDrishti CBOM -> QShield assessment', () => {
  it('accepts CryptoDrishti components and classifies RSA/MD5 vulnerable, SHA-256 not', () => {
    const results = CRYPTODRISHTI_COMPONENTS.map((c, i) => {
      const parsed = CbomAlgorithmComponentSchema.parse(c);
      const { record } = normaliseComponent(parsed, `asset-${i}`);
      return assessCryptography(record).classification;
    });
    expect(results[0]).toBe('vulnerable');
    expect(results[1]).toBe('vulnerable');
    expect(results[2]).not.toBe('vulnerable');
  });
});
