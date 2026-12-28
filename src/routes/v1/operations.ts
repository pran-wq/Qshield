import { Router, type Request } from 'express';
import { z } from 'zod';
import { DiscoveryAuthorizationCreateSchema, DiscoveryImportCreateSchema, ReassessmentRunRequestSchema } from '../../contracts/index.js';
import { accessOf, requirePermission } from '../../middleware/auth.js';
import { ApiError } from '../../middleware/errors.js';
import type { SqliteEvidenceLifecycle } from '../../repositories/sqliteEvidenceLifecycle.js';
import type { DiscoveryService } from '../../services/discovery/discoveryService.js';
import type { OperationsService } from '../../services/operations/operationsService.js';
import type { ReassessmentService } from '../../services/reassessment/reassessor.js';
import { idParam, parse } from './validate.js';
import { scanDomain } from '../../services/discovery/domainScan.js';
import { buildEvidencePack } from '../../services/discovery/evidencePack.js';
import type { VendorStore } from '../../services/vendor/vendorStore.js';

const DomainScanSchema = z.strictObject({ host: z.string().min(3).max(253), attested: z.literal(true) });
const scanHits = new Map<string, number[]>();
function scanRateOk(key: string): boolean {
  const now = Date.now();
  const hits = (scanHits.get(key) ?? []).filter(t => now - t < 3600000);
  if (hits.length >= 10) { scanHits.set(key, hits); return false; }
  hits.push(now); scanHits.set(key, hits); return true;
}

const read = [requirePermission('graph:read'), requirePermission('evidence:read')];
const noQuery = (req: Request) => {
  if (Object.keys(req.query).length) throw new ApiError(400, 'validation_failed', 'Request failed validation.', [{ path: '(query)', reason: 'no query parameters are accepted' }]);
};
const RunsQuery = z.strictObject({ limit: z.coerce.number().int().min(1).max(200).default(50) });

/** Discovery imports, reassessment, Action Centre, alerts and the decision report. */
export function operationsRouter(s: { discovery: DiscoveryService; reassessment: ReassessmentService; operations: OperationsService; evidence: SqliteEvidenceLifecycle; vendor: VendorStore }): Router {
  const router = Router();
  const discovery = requirePermission('discovery:request');

  router.get('/discovery/adapters', discovery, (req, res) => { noQuery(req); res.json({ data: s.discovery.adapters() }); });
  router.post('/discovery/authorizations', discovery, requirePermission('graph:read'), (req, res) => {
    res.status(201).json({ data: s.discovery.createAuthorization(accessOf(res), parse(DiscoveryAuthorizationCreateSchema, req.body)) });
  });
  router.get('/discovery/authorizations', discovery, (req, res) => { noQuery(req); res.json({ data: s.discovery.listAuthorizations(accessOf(res)) }); });
  router.post('/discovery/authorizations/:id/revoke', discovery, (req, res) => { res.json({ data: s.discovery.revokeAuthorization(accessOf(res), idParam(req)) }); });
  /** Import writes inventory and evidence, so it needs the CBOM ingestion permissions as well. */
  router.post('/discovery/imports', discovery, requirePermission('graph:write'), requirePermission('evidence:write'), async (req, res) => {
    res.status(201).json({ data: await s.discovery.importReport(accessOf(res), parse(DiscoveryImportCreateSchema, req.body)) });
  });
  router.get('/discovery/jobs', discovery, (req, res) => { noQuery(req); res.json({ data: s.discovery.listJobs(accessOf(res)) }); });
  router.post('/discovery/domain-scan', discovery, async (req, res) => {
    const body = parse(DomainScanSchema, req.body);
    const ctx = accessOf(res);
    if (!scanRateOk(`${ctx.tenant_id}:${ctx.org_id}`)) throw new ApiError(429, 'rate_limited', 'Scan limit reached. Try again later.');
    try { res.json({ data: await scanDomain(body.host) }); }
    catch (e) { throw new ApiError(502, 'scan_failed', e instanceof Error ? e.message : 'Scan failed.'); }
  });

  router.post('/discovery/evidence-pack', discovery, async (req, res) => {
    const body = parse(z.strictObject({
      organization: z.string().min(1).max(200), host: z.string().min(3).max(253),
      attested: z.literal(true), cbom_algorithms: z.array(z.string().max(64)).max(500).optional(),
      include_scan: z.boolean().default(true),
    }), req.body);
    let scan = null;
    if (body.include_scan) {
      try { scan = await scanDomain(body.host); }
      catch (e) { throw new ApiError(502, 'scan_failed', e instanceof Error ? e.message : 'Scan failed.'); }
    }
    res.json({ data: buildEvidencePack({ organization: body.organization, domain: body.host, scan, cbomAlgorithms: body.cbom_algorithms }) });
  });


  const vendorWrite = requirePermission('evidence:write');
  router.get('/vendor/scans', discovery, (req, res) => { noQuery(req); res.json({ data: s.vendor.listScans(accessOf(res)) }); });
  router.post('/vendor/scans', discovery, vendorWrite, (req, res) => {
    const b = parse(z.strictObject({ host: z.string().max(253), score: z.number().int().min(0).max(100), grade: z.string().max(2), cert_days_left: z.number().int().nullable(), rescan_due: z.string().max(40), doc: z.unknown() }), req.body);
    res.status(201).json({ data: s.vendor.saveScan(accessOf(res), b) });
  });
  router.get('/vendor/tasks', discovery, (req, res) => { noQuery(req); res.json({ data: s.vendor.listTasks(accessOf(res)) }); });
  router.put('/vendor/tasks', discovery, vendorWrite, (req, res) => {
    const b = parse(z.strictObject({ tasks: z.array(z.strictObject({ id: z.string().max(80), title: z.string().max(300), owner: z.string().max(120), due: z.string().max(20), done: z.boolean() })).max(200) }), req.body);
    res.json({ data: s.vendor.saveTasks(accessOf(res), b.tasks) });
  });
  router.put('/vendor/alert-prefs', discovery, vendorWrite, (req, res) => {
    const b = parse(z.strictObject({ email: z.string().max(200), whatsapp: z.string().max(30), weekly_digest: z.boolean() }), req.body);
    res.json({ data: s.vendor.saveAlertPrefs(accessOf(res), b) });
  });
  router.put('/vendor/answers', discovery, vendorWrite, (req, res) => {
    const b = parse(z.strictObject({ answers: z.record(z.string().max(300), z.string().max(4000)) }), req.body);
    res.json({ data: s.vendor.saveAnswers(accessOf(res), b.answers) });
  });
  router.post('/vendor/trust-links', discovery, vendorWrite, (req, res) => {
    res.status(201).json({ data: s.vendor.createTrustLink(accessOf(res)) });
  });
  router.post('/vendor/trust-links/:id/revoke', discovery, vendorWrite, (req, res) => {
    res.json({ data: s.vendor.revokeTrustLink(accessOf(res), idParam(req)) });
  });

  router.get('/vendor/data-summary', discovery, (req, res) => { noQuery(req); res.json({ data: s.vendor.dataSummary(accessOf(res)) }); });
  router.get('/vendor/export', discovery, (req, res) => { noQuery(req); res.json({ data: s.vendor.exportAll(accessOf(res)) }); });
  router.get('/vendor/audit-log', discovery, (req, res) => { noQuery(req); res.json({ data: s.vendor.auditLog(accessOf(res)) }); });
  router.delete('/vendor/data', discovery, vendorWrite, (req, res) => { res.json({ data: s.vendor.deleteAllData(accessOf(res)) }); });
  router.get('/reassessment/runs', ...read, (req, res) => {
    const q = parse(RunsQuery, req.query);
    res.json({ data: s.reassessment.list(accessOf(res), q.limit) });
  });
  router.post('/reassessment/run', ...read, async (req, res) => {
    const ctx = accessOf(res);
    const body = parse(ReassessmentRunRequestSchema, req.body ?? {});
    let stale: string[] = [];
    if (body.stale_check) {
      if (!ctx.permissions.includes('evidence:write')) throw new ApiError(403, 'forbidden', 'Missing permission: evidence:write.');
      stale = await s.evidence.markStale(ctx, new Date()); // emits evidence events, which trigger reassessment themselves
    }
    const run = s.reassessment.trigger(ctx, body.stale_check ? 'stale_check' : 'manual');
    if (!run) throw new ApiError(500, 'reassessment_failed', 'Reassessment could not be completed.');
    res.json({ data: run, meta: { stale_marked: stale.length } });
  });

  router.get('/actions', ...read, (req, res) => { noQuery(req); res.json({ data: s.operations.actions(accessOf(res)) }); });
  router.get('/alerts', ...read, (req, res) => { noQuery(req); res.json({ data: s.operations.alerts(accessOf(res)) }); });
  router.get('/reports/migration-decision', ...read, (req, res) => { noQuery(req); res.json({ data: s.operations.report(accessOf(res)) }); });
  return router;
}
