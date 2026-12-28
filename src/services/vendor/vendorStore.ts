import crypto from 'node:crypto';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { Db } from '../../db/database.js';
export interface Ctx { tenant_id: string; org_id: string }
/** Vendor retention data: scans, tasks, alert prefs, answer bank, trust links. Tenant/org scoped on every query. */
export class VendorStore {
  constructor(private db: Db) {}
  saveScan(ctx: Ctx, s: { host: string; score: number; grade: string; cert_days_left: number | null; rescan_due: string; doc: unknown }) {
    const id = randomUUID(); const now = new Date().toISOString();
    this.db.prepare('INSERT INTO vendor_scans VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(ctx.tenant_id, ctx.org_id, id, s.host, s.score, s.grade, s.cert_days_left, s.rescan_due, now, JSON.stringify(s.doc));
    return { id, created_at: now, ...s };
  }
  listScans(ctx: Ctx) {
    return this.db.prepare('SELECT id,host,score,grade,cert_days_left,rescan_due,created_at FROM vendor_scans WHERE tenant_id=? AND org_id=? ORDER BY created_at DESC LIMIT 50')
      .all(ctx.tenant_id, ctx.org_id);
  }
  saveTasks(ctx: Ctx, tasks: Array<{ id: string; title: string; owner: string; due: string; done: boolean }>) {
    const del = this.db.prepare('DELETE FROM vendor_tasks WHERE tenant_id=? AND org_id=?');
    const ins = this.db.prepare('INSERT INTO vendor_tasks VALUES (?,?,?,?,?,?,?,?)');
    del.run(ctx.tenant_id, ctx.org_id);
    for (const t of tasks) ins.run(ctx.tenant_id, ctx.org_id, t.id, t.title, t.owner, t.due, t.done ? 1 : 0, new Date().toISOString());
    return this.listTasks(ctx);
  }
  listTasks(ctx: Ctx) {
    return this.db.prepare('SELECT id,title,owner,due,done FROM vendor_tasks WHERE tenant_id=? AND org_id=? ORDER BY due')
      .all(ctx.tenant_id, ctx.org_id);
  }
  saveAlertPrefs(ctx: Ctx, p: { email: string; whatsapp: string; weekly_digest: boolean }) {
    this.db.prepare('INSERT INTO alert_prefs VALUES (?,?,?,?,?,?) ON CONFLICT(tenant_id,org_id) DO UPDATE SET email=excluded.email,whatsapp=excluded.whatsapp,weekly_digest=excluded.weekly_digest,updated_at=excluded.updated_at')
      .run(ctx.tenant_id, ctx.org_id, p.email, p.whatsapp, p.weekly_digest ? 1 : 0, new Date().toISOString());
    return p;
  }
  saveAnswers(ctx: Ctx, answers: Record<string, string>) {
    const ins = this.db.prepare('INSERT INTO answer_bank VALUES (?,?,?,?,?) ON CONFLICT(tenant_id,org_id,question) DO UPDATE SET answer=excluded.answer,updated_at=excluded.updated_at');
    for (const [q, a] of Object.entries(answers)) ins.run(ctx.tenant_id, ctx.org_id, q, a, new Date().toISOString());
    return answers;
  }
  createTrustLink(ctx: Ctx, days = 90) {
    const token = randomBytes(24).toString('base64url');
    const id = randomUUID(); const now = new Date();
    const expires = new Date(now.getTime() + days * 86400000).toISOString();
    this.db.prepare('INSERT INTO trust_links VALUES (?,?,?,?,?,?,?)')
      .run(ctx.tenant_id, ctx.org_id, id, createHash('sha256').update(token).digest('hex'), expires, null, now.toISOString());
    return { id, token, expires_at: expires };
  }
  audit(ctx: Ctx, action: string, detail = '') {
    try { this.db.prepare('INSERT INTO audit_log (id,tenant_id,org_id,action,detail,created_at) VALUES (?,?,?,?,?,?)')
      .run(crypto.randomUUID(), ctx.tenant_id, ctx.org_id, action, detail, new Date().toISOString()); } catch { /* audit table may predate v8 in old DBs */ }
  }
  auditLog(ctx: Ctx) {
    try { return this.db.prepare('SELECT action,detail,created_at FROM audit_log WHERE tenant_id=? AND org_id=? ORDER BY created_at DESC LIMIT 100').all(ctx.tenant_id, ctx.org_id); }
    catch { return []; }
  }
  exportAll(ctx: Ctx) {
    this.audit(ctx, 'data_exported');
    const rows = (table: string) => this.db.prepare(`SELECT * FROM ${table} WHERE tenant_id=? AND org_id=?`).all(ctx.tenant_id, ctx.org_id);
    return { exported_at: new Date().toISOString(), scans: rows('vendor_scans'), tasks: rows('vendor_tasks'),
      alert_prefs: rows('alert_prefs'), answers: rows('answer_bank'),
      trust_links: (rows('trust_links') as Record<string,unknown>[]).map(({token_sha256, ...rest}) => rest) };
  }
  dataSummary(ctx: Ctx) {
    const count = (table: string) => Number((this.db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE tenant_id=? AND org_id=?`).get(ctx.tenant_id, ctx.org_id) as {n:number}).n);
    return { scans: count('vendor_scans'), tasks: count('vendor_tasks'), answers: count('answer_bank'), trust_links: count('trust_links'),
      collects: ['Domain TLS/certificate facts (public)', 'Algorithm names from your CBOM (sanitized in your browser)', 'Tasks, alert contacts, questionnaire answers you type'],
      never_collects: ['Source code', 'Raw CBOM file', 'File paths or hostnames inside your code', 'Keys, secrets or credentials', 'Bank or customer data'] };
  }
  deleteAllData(ctx: Ctx) { this.audit(ctx, 'data_deleted');
    for (const table of ['vendor_scans','vendor_tasks','alert_prefs','answer_bank','trust_links'])
      this.db.prepare(`DELETE FROM ${table} WHERE tenant_id=? AND org_id=?`).run(ctx.tenant_id, ctx.org_id);
    return { deleted: true };
  }
  revokeTrustLink(ctx: Ctx, id: string) {
    const r = this.db.prepare('UPDATE trust_links SET revoked_at=? WHERE tenant_id=? AND org_id=? AND id=?')
      .run(new Date().toISOString(), ctx.tenant_id, ctx.org_id, id);
    return { revoked: Number(r.changes) > 0 };
  }
}
