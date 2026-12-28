import { describe, expect, it } from 'vitest';
import { openDatabase } from '../src/db/database.js';
import { UserAuth } from '../src/auth/userAuth.js';
describe('user auth', () => {
  it('registers, logs in, rejects wrong password, session scopes tenant', () => {
    const auth = new UserAuth(openDatabase(':memory:'));
    const reg = auth.register('Asha@Acme.in', 'correct horse battery', 'Acme Fintech');
    expect(auth.authenticate(reg.token)?.org_id).toBeTruthy();
    expect(() => auth.login('asha@acme.in', 'wrong password here')).toThrow();
    const login = auth.login('asha@acme.in', 'correct horse battery');
    expect(auth.authenticate(login.token)?.tenant_id).toBe(auth.authenticate(reg.token)?.tenant_id);
    auth.logout(login.token);
    expect(auth.authenticate(login.token)).toBeUndefined();
  });
});
