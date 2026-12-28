import type { Db } from '../../db/database.js';
export interface Alert { tenant_id: string; org_id: string; email: string; whatsapp: string; kind: string; message: string }
/** Finds due alerts: certificate expiring <=30d, re-scan due, grade drop vs previous scan. */
export function dueAlerts(db: Db, now = new Date()): Alert[] {
  const rows = db.prepare(`SELECT s.*, p.email, p.whatsapp FROM vendor_scans s
    JOIN alert_prefs p ON p.tenant_id=s.tenant_id AND p.org_id=s.org_id
    WHERE s.id = (SELECT id FROM vendor_scans WHERE tenant_id=s.tenant_id AND org_id=s.org_id ORDER BY created_at DESC LIMIT 1)`).all() as Array<Record<string, unknown>>;
  const out: Alert[] = [];
  for (const r of rows) {
    const base = { tenant_id: String(r.tenant_id), org_id: String(r.org_id), email: String(r.email ?? ''), whatsapp: String(r.whatsapp ?? '') };
    if (typeof r.cert_days_left === 'number' && r.cert_days_left <= 30)
      out.push({ ...base, kind: 'cert_expiry', message: `Certificate for ${r.host} expires in ${r.cert_days_left} days. Renew it and re-scan on QShield.` });
    if (String(r.rescan_due) <= now.toISOString())
      out.push({ ...base, kind: 'rescan_due', message: `Re-scan due for ${r.host}. Your evidence pack is stale; run a fresh scan on QShield.` });
    const prev = db.prepare('SELECT score FROM vendor_scans WHERE tenant_id=? AND org_id=? ORDER BY created_at DESC LIMIT 1 OFFSET 1')
      .get(r.tenant_id as string, r.org_id as string) as { score: number } | undefined;
    if (prev && Number(r.score) < prev.score)
      out.push({ ...base, kind: 'grade_drop', message: `Grade dropped for ${r.host}: score ${prev.score} to ${r.score}. Open QShield fix tasks.` });
  }
  return out;
}
/** Sends via SMTP relay API if configured; otherwise logs honestly as not sent. Never fakes delivery. */
export async function sendAlert(a: Alert, fetchFn: typeof fetch = fetch): Promise<'sent' | 'not_configured'> {
  const url = process.env.QSHIELD_EMAIL_WEBHOOK_URL; const key = process.env.QSHIELD_EMAIL_WEBHOOK_KEY;
  if (!url || !a.email) return 'not_configured';
  const res = await fetchFn(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(key ? { Authorization: `Bearer ${key}` } : {}) },
    body: JSON.stringify({ to: a.email, subject: `QShield alert: ${a.kind.replace('_', ' ')}`, text: a.message }) });
  return res.ok ? 'sent' : 'not_configured';
}
export function startAlertScheduler(db: Db, log: (m: string) => void): NodeJS.Timeout {
  const run = async () => { for (const a of dueAlerts(db)) log(`alert ${a.kind} ${await sendAlert(a)}`); };
  void run();
  return setInterval(() => void run(), 24 * 3600000);
}
