import { createHash, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import type { Db } from '../db/database.js';
import type { AccessContext } from '../contracts/index.js';

const hashPw = (pw: string, salt: string) => scryptSync(pw, salt, 64).toString('hex');
const sha = (v: string) => createHash('sha256').update(v).digest('hex');
export const VENDOR_PERMISSIONS = ['graph:read','graph:write','evidence:read','evidence:write','discovery:request'] as const;

/** Email/password accounts. Passwords scrypt-hashed with per-user salt; session tokens stored hashed, 30-day expiry. */
export class UserAuth {
  constructor(private db: Db) {}
  register(email: string, password: string, orgName: string) {
    const normalized = email.trim().toLowerCase();
    if (this.db.prepare('SELECT id FROM users WHERE email=?').get(normalized)) throw new Error('Account already exists. Sign in instead.');
    const salt = randomBytes(16).toString('hex');
    const userId = randomUUID(); const tenantId = `t-${randomUUID()}`; const orgId = `org-${randomUUID()}`;
    this.db.prepare('INSERT INTO users VALUES (?,?,?,?,?,?,?,?)')
      .run(userId, normalized, hashPw(password, salt), salt, tenantId, orgId, orgName, new Date().toISOString());
    return this.session(userId, normalized, tenantId, orgId, orgName);
  }
  login(email: string, password: string) {
    const u = this.db.prepare('SELECT * FROM users WHERE email=?').get(email.trim().toLowerCase()) as Record<string,string> | undefined;
    if (!u) throw new Error('Invalid email or password.');
    const a = Buffer.from(hashPw(password, u.salt ?? ''), 'hex'); const b = Buffer.from(u.password_hash ?? '', 'hex');
    if (a.length !== b.length || !timingSafeEqual(a, b)) throw new Error('Invalid email or password.');
    return this.session(u.id ?? '', u.email ?? '', u.tenant_id ?? '', u.org_id ?? '', u.org_name ?? '');
  }
  private session(userId: string, email: string, tenantId: string, orgId: string, orgName: string) {
    const token = `qss_${randomBytes(32).toString('base64url')}`;
    const expires = new Date(Date.now() + 30 * 86400000).toISOString();
    this.db.prepare('INSERT INTO sessions VALUES (?,?,?,?)').run(sha(token), userId, expires, new Date().toISOString());
    return { token, email, organization: orgName, expires_at: expires };
  }
  authenticate(token: string): AccessContext | undefined {
    if (!token.startsWith('qss_')) return undefined;
    const row = this.db.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_sha256=? AND s.expires_at>?')
      .get(sha(token), new Date().toISOString()) as Record<string,string> | undefined;
    if (!row) return undefined;
    return { tenant_id: row.tenant_id, org_id: row.org_id, principal_id: row.id, principal_type: 'user', permissions: [...VENDOR_PERMISSIONS] } as AccessContext;
  }
  deleteAccount(email: string, password: string): boolean {
    const u = this.db.prepare('SELECT * FROM users WHERE email=?').get(email.trim().toLowerCase()) as Record<string,string> | undefined;
    if (!u) return false;
    const a = Buffer.from(hashPw(password, u.salt ?? ''), 'hex'); const b = Buffer.from(u.password_hash ?? '', 'hex');
    if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
    for (const table of ['vendor_scans','vendor_tasks','alert_prefs','answer_bank','trust_links'])
      this.db.prepare(`DELETE FROM ${table} WHERE tenant_id=? AND org_id=?`).run(u.tenant_id ?? '', u.org_id ?? '');
    this.db.prepare('DELETE FROM sessions WHERE user_id=?').run(u.id ?? '');
    this.db.prepare('DELETE FROM users WHERE id=?').run(u.id ?? '');
    return true;
  }
  logout(token: string) { this.db.prepare('DELETE FROM sessions WHERE token_sha256=?').run(sha(token)); }
}
