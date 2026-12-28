import { describe, expect, it } from 'vitest';
import { openDatabase } from '../src/db/database.js';
import { VendorStore } from '../src/services/vendor/vendorStore.js';
describe('vendor store', () => {
  it('saves scans/tasks/prefs/answers/trust links scoped to tenant', () => {
    const store = new VendorStore(openDatabase(':memory:'));
    const ctx = { tenant_id: 't1', org_id: 'o1' };
    store.saveScan(ctx, { host: 'app.acme.in', score: 82, grade: 'B', cert_days_left: 40, rescan_due: '2027-01-27', doc: {} });
    expect(store.listScans(ctx)).toHaveLength(1);
    expect(store.listScans({ tenant_id: 't2', org_id: 'o1' })).toHaveLength(0);
    store.saveTasks(ctx, [{ id: '1', title: 'Disable TLS 1.0', owner: 'Asha', due: '2027-01-10', done: false }]);
    expect(store.listTasks(ctx)).toHaveLength(1);
    store.saveAlertPrefs(ctx, { email: 'a@acme.in', whatsapp: '+91', weekly_digest: true });
    store.saveAnswers(ctx, { 'TLS?': '1.2 and 1.3' });
    const link = store.createTrustLink(ctx);
    expect(link.token.length).toBeGreaterThan(20);
    expect(store.revokeTrustLink(ctx, link.id).revoked).toBe(true);
  });
});
