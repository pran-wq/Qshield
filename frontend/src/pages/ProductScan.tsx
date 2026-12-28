import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, ClipboardCopy, Download, ShieldCheck } from "lucide-react";
import { dataOf, liveRequest, setSessionApiKey, hasSessionApiKey, clearSessionApiKey } from "../api/liveClient";
import { QUESTIONS, alertPrefs, answers, saveAlertPrefs, saveAnswers, saveScan, saveTasks, savedScans, tasks, type Task } from "../retention";

interface Finding { severity: string; title: string; detail: string; fix: string }
interface Scan {
  host: string; hygiene_score: number; tls_version: string | null; cipher: string | null;
  supports: Record<string, boolean>;
  certificate: { issuer: string; valid_to: string; days_left: number } | null;
  dns_hygiene?: { spf: boolean; dmarc: string | null; dkim_selectors_found: string[]; caa: boolean };
  findings: Finding[]; limits: string;
}
interface Pack {
  clause_mapping: Array<{ source: string; requirement: string; status: string }>;
  next_steps: string[]; rescan_due: string; disclaimer: string;
}

const grade = (score: number) => score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
const FIX_SNIPPETS: Record<string, string> = {
  nginx: "ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers on;",
  apache: "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLHonorCipherOrder on",
};

/** Product surface: one scan, one grade, copy-paste fixes, clause checklist, evidence pack download. */
export function ProductScan() {
  const [org, setOrg] = useState("");
  const [host, setHost] = useState("");
  const [attested, setAttested] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [scan, setScan] = useState<Scan | null>(null);
  const [pack, setPack] = useState<Pack | null>(null);
  const [copied, setCopied] = useState("");
  const [history, setHistory] = useState(savedScans());
  const [taskList, setTaskList] = useState<Task[]>(tasks());
  const [prefs, setPrefs] = useState(alertPrefs());
  const [ans, setAns] = useState(answers());
  const [shareLink, setShareLink] = useState("");
  const [email, setEmail] = useState(""); const [password, setPassword] = useState("");
  const [account, setAccount] = useState(localStorage.getItem("qshield:account") ?? "");
  const [authError, setAuthError] = useState(""); const [cbomAlgorithms, setCbomAlgorithms] = useState<string[]>([]); const [verifyResult, setVerifyResult] = useState(""); const [auditRows, setAuditRows] = useState<Array<{action:string;detail:string;created_at:string}>>([]); const [dataSummary, setDataSummary] = useState<null | {scans:number;tasks:number;answers:number;trust_links:number;collects:string[];never_collects:string[]}>(null);
  const authCall = async (kind: string) => {
    setAuthError("");
    try {
      const res = await fetch(`${import.meta.env.DEV ? "/qshield-dev-api" : ""}/api/v1/auth/${kind}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password, organization: org || email }) });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? "Authentication failed.");
      setSessionApiKey(body.data.token); setAccount(body.data.email); localStorage.setItem("qshield:account", body.data.email);
      location.reload();
    } catch (e) { setAuthError(e instanceof Error ? e.message : "Authentication failed."); }
  };


  const sync = async (path: string, method: string, body: unknown) => {
    try { await liveRequest(path, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); }
    catch { /* device copy remains; server sync retries on next save */ }
  };
  useEffect(() => {
    (async () => {
      try {
        const scans = dataOf(await liveRequest("/api/v1/vendor/scans")) as Array<{host:string;score:number;grade:string;cert_days_left:number|null;rescan_due:string;created_at:string}>;
        if (scans.length) setHistory(scans.map(x => ({ host: x.host, org: "", score: x.score, grade: x.grade, at: x.created_at, certDaysLeft: x.cert_days_left, rescanDue: x.rescan_due })));
        const serverTasks = dataOf(await liveRequest("/api/v1/vendor/tasks")) as Array<{id:string;title:string;owner:string;due:string;done:number}>;
        if (serverTasks.length) setTaskList(serverTasks.map(t => ({ ...t, done: !!t.done })));
      } catch { /* offline: device copy shown */ }
    })();
  }, []);
  const run = async () => {
    setBusy(true); setError(""); setScan(null); setPack(null);
    try {
      const body = await liveRequest("/api/v1/discovery/evidence-pack", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ organization: org || host, host, attested: true, cbom_algorithms: cbomAlgorithms }),
      });
      const data = dataOf(body) as { domain_scan: Scan } & Pack;
      setScan(data.domain_scan); setPack(data);
      const entry = { host: data.domain_scan.host, org: org || host, score: data.domain_scan.hygiene_score, grade: grade(data.domain_scan.hygiene_score), at: new Date().toISOString(), certDaysLeft: data.domain_scan.certificate?.days_left ?? null, rescanDue: data.rescan_due };
      saveScan(entry); setHistory(savedScans());
      const newTasks = data.domain_scan.findings.filter(f => f.severity !== "info").map((f, i) => ({ id: `${Date.now()}-${i}`, title: f.title, owner: "", due: data.rescan_due.slice(0, 10), done: false }));
      saveTasks([...newTasks, ...taskList]); setTaskList([...newTasks, ...taskList]);
      void sync("/api/v1/vendor/scans", "POST", { host: entry.host, score: entry.score, grade: entry.grade, cert_days_left: entry.certDaysLeft, rescan_due: entry.rescanDue, doc: data });
      void sync("/api/v1/vendor/tasks", "PUT", { tasks: [...newTasks, ...taskList] });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Scan failed. Check the domain and try again.");
    } finally { setBusy(false); }
  };

  const copy = async (label: string, text: string) => {
    await navigator.clipboard.writeText(text); setCopied(label);
  };
  const downloadPack = () => {
    const blob = new Blob([JSON.stringify(pack, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = `qshield-evidence-pack-${host}.json`; a.click();
    URL.revokeObjectURL(a.href);
  };

  return (
    <main className="page" style={{ maxWidth: 920 }}><div className="page-header"><div>
      <h1>Prove your cryptography to banks</h1>
      <p>Scan your public domain, fix what matters with copy-paste configs, and download an evidence pack mapped to RBI Q-SAFE, SEBI CSCRF and CERT-In.</p></div></div><section className="card" style={{ display: "grid", gap: 14, maxWidth: 560 }}>
      <label style={{ display: "grid", gap: 6 }}>Organization<input style={{ padding: "10px 12px", borderRadius: 8, border: "1px solid var(--border)", background: "var(--panel)", color: "var(--text)" }} value={org} onChange={e => setOrg(e.target.value)} placeholder="Acme Fintech Pvt Ltd" /></label>
      <label style={{ display: "grid", gap: 6 }}>Domain<input style={{ padding: "10px 12px", borderRadius: 8, border: "1px solid var(--border)", background: "var(--panel)", color: "var(--text)" }} value={host} onChange={e => setHost(e.target.value)} placeholder="app.acme.in" /></label>

      <label style={{ display: "grid", gap: 6 }}>CryptoDrishti CBOM (optional, JSON)
        <input type="file" accept=".json" onChange={async e => {
          const f = e.target.files?.[0]; if (!f) return;
          try { const doc = JSON.parse(await f.text()); const names = (doc.components ?? []).map((c: {name?: string}) => String(c.name ?? "").split(" (")[0]).filter(Boolean);
            setCbomAlgorithms(names); } catch { setError("CBOM file is not valid JSON."); }
        }} />
        {cbomAlgorithms.length > 0 && <span>{cbomAlgorithms.length} algorithms will be included in the evidence pack.</span>}
      </label>
      <label style={{ display: "flex", gap: 8, alignItems: "center" }}><input type="checkbox" checked={attested} onChange={e => setAttested(e.target.checked)} />
        I am authorized to scan this domain.</label>
      <button className="button button--primary" disabled={!attested || !host.includes(".") || busy} onClick={run}>
        {busy ? "Scanning…" : "Scan and build evidence pack"}</button>
      </section>
{error && <p role="alert"><AlertTriangle size={16} /> {error}</p>}

      {scan && (
        <section className="card" aria-label="Scan result">
          <div className="grade-hero"><div className="grade-letter" data-grade={grade(scan.hygiene_score)}>{grade(scan.hygiene_score)}</div>
          <div><h2>{scan.hygiene_score}/100 hygiene</h2>
          <p>{scan.findings.filter(f => f.severity === "critical" || f.severity === "high").length} serious fix(es) before bank review · {scan.findings.length} findings total</p></div></div>
          <p>{scan.host} · {scan.tls_version ?? "TLS unknown"} · {scan.cipher ?? "cipher unknown"}</p>
          {scan.certificate && <p>Certificate by {scan.certificate.issuer}, expires in <strong>{scan.certificate.days_left} days</strong> ({scan.certificate.valid_to}).</p>}
          {scan.dns_hygiene && <p>Email/DNS hygiene: SPF {scan.dns_hygiene.spf ? "✓" : "✗ missing"} · DMARC {scan.dns_hygiene.dmarc ? "✓" : "✗ missing"} · DKIM {scan.dns_hygiene.dkim_selectors_found.length ? `✓ (${scan.dns_hygiene.dkim_selectors_found.join(", ")})` : "✗ not found on common selectors"} · CAA {scan.dns_hygiene.caa ? "✓" : "✗ missing"}</p>}
          <ul>{Object.entries(scan.supports).map(([v, ok]) =>
            <li key={v}>{ok ? <CheckCircle2 size={14} /> : <AlertTriangle size={14} />} {v} {ok ? "enabled" : "not offered"}</li>)}</ul>
          {scan.findings.map(f => (
            <details className="finding-row" key={f.title}>
              <summary><span className={`chip chip--${f.severity}`}>{f.severity}</span> {f.title}</summary>
              <p>{f.detail}</p><p><strong>Fix:</strong> {f.fix}</p>
            </details>))}
          <h3>Copy-paste TLS fix</h3>
          {Object.entries(FIX_SNIPPETS).map(([label, text]) => (
            <div key={label}><pre>{text}</pre>
              <button className="button button--sm" onClick={() => copy(label, text)}><ClipboardCopy size={14} /> Copy {label} config</button>
              {copied === label && <span> Copied</span>}</div>))}
          <p>{scan.limits}</p>
        </section>
      )}

      {pack && (
        <section className="card" aria-label="Evidence pack">
          <h2>Bank evidence checklist</h2>
          <table className="evidence-table"><thead><tr><th>Source</th><th>Requirement</th><th>Status</th></tr></thead>
          <tbody>{pack.clause_mapping.map(c => (
            <tr key={c.source + c.requirement}><td><strong>{c.source}</strong></td><td>{c.requirement}</td>
            <td className={c.status === "evidence_attached" ? "status-attached" : "status-missing"}>{c.status.replace("_", " ")}</td></tr>))}</tbody></table>
          <h3>Next steps</h3>
          <ol>{pack.next_steps.map(s => <li key={s}>{s}</li>)}</ol>
          <p>Re-scan due: {pack.rescan_due}</p>
          <button className="button button--primary" onClick={downloadPack}><Download size={14} /> Download evidence pack (JSON)</button>
          <p>{pack.disclaimer}</p>
        </section>
      )}

      {history.length > 0 && (
        <section className="card" aria-label="Dashboard">
          <h2>Your posture</h2>
          <p>Latest grade <strong>{history[0].grade}</strong> ({history[0].score}/100) for {history[0].host}
            {history[1] && <> · previous {history[1].grade} ({history[1].score}/100) {history[0].score >= history[1].score ? "▲ improving" : "▼ dropped"}</>}
          </p>
          <p>Certificate expires in {history[0].certDaysLeft ?? "unknown"} days · re-scan due {history[0].rescanDue.slice(0,10)}</p>
          <p>Trend: {history.slice(0,8).reverse().map(h => h.grade).join(" → ")}</p>
          <button className="button button--sm" onClick={async () => { try { const d = dataOf(await liveRequest("/api/v1/vendor/trust-links", { method: "POST" })) as {token:string}; const link = `${location.origin}/api/v1/trust/${d.token}`; setShareLink(link); copy("trust", link); } catch { setError("Sign in to create a trust-centre link."); } }}>
            Copy trust-centre share link</button>
          {shareLink && <p>Share link copied. Anyone with it sees grade, host and dates only — no findings detail.</p>}
        </section>
      )}

      {taskList.length > 0 && (
        <section className="card" aria-label="Tasks">
          <h2>Fix tasks</h2>
          {taskList.map(t => (
            <div key={t.id} style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <input type="checkbox" checked={t.done} onChange={() => { const n = taskList.map(x => x.id === t.id ? { ...x, done: !x.done } : x); setTaskList(n); saveTasks(n); }} />
              <span style={{ textDecoration: t.done ? "line-through" : "none" }}>{t.title}</span>
              <input placeholder="Owner" value={t.owner} onChange={e => { const n = taskList.map(x => x.id === t.id ? { ...x, owner: e.target.value } : x); setTaskList(n); saveTasks(n); }} />
              <input type="date" value={t.due} onChange={e => { const n = taskList.map(x => x.id === t.id ? { ...x, due: e.target.value } : x); setTaskList(n); saveTasks(n); }} />
            </div>))}
          <p>Mark fixed, then re-scan to prove it — grade movement is your evidence.</p>
        </section>
      )}

      <section className="card" aria-label="Alerts">
        <h2>Expiry alerts & weekly digest</h2>
        <p>Certificate expiry, re-scan due and grade-drop alerts. Sending switches on when the alert service is connected; preferences save now.</p>
        <label style={{ display: "grid", gap: 6 }}>Email<input value={prefs.email} onChange={e => setPrefs({ ...prefs, email: e.target.value })} placeholder="you@company.in" /></label>
        <label style={{ display: "grid", gap: 6 }}>WhatsApp number<input value={prefs.whatsapp} onChange={e => setPrefs({ ...prefs, whatsapp: e.target.value })} placeholder="+91…" /></label>
        <label style={{ display: "flex", gap: 8 }}><input type="checkbox" checked={prefs.weeklyDigest} onChange={e => setPrefs({ ...prefs, weeklyDigest: e.target.checked })} /> Weekly digest (grade, changes, expiries)</label>
        <button className="button button--sm" onClick={() => { saveAlertPrefs(prefs); void sync("/api/v1/vendor/alert-prefs", "PUT", { email: prefs.email, whatsapp: prefs.whatsapp, weekly_digest: prefs.weeklyDigest }); }}>Save alert preferences</button>
      </section>

      <section className="card" aria-label="Questionnaire answer bank">
        <h2>Bank questionnaire answer bank</h2>
        <p>Answer once, reuse for every bank. Saved on this device.</p>
        {QUESTIONS.map(q => (
          <label key={q} style={{ display: "grid", gap: 6 }}>{q}
            <textarea value={ans[q] ?? ""} onChange={e => { const n = { ...ans, [q]: e.target.value }; setAns(n); saveAnswers(n); void sync("/api/v1/vendor/answers", "PUT", { answers: n }); }} rows={2} />
          </label>))}

        <button className="button button--sm" onClick={() => copy("answers", QUESTIONS.map(q => q + String.fromCharCode(10) + (ans[q] ?? "")).join(String.fromCharCode(10,10)))}>Copy all answers</button>
        {copied === "answers" && <span> Copied</span>}
      </section>

      <section className="card" aria-label="Account" style={{ display: "grid", gap: 10, maxWidth: 560 }}>
        <h2>{account ? `Signed in as ${account}` : "Save your results — create your vendor account"}</h2>
        {!account && <>
          <label style={{ display: "grid", gap: 6 }}>Work email<input value={email} onChange={e => setEmail(e.target.value)} placeholder="you@company.in" /></label>
          <label style={{ display: "grid", gap: 6 }}>Password (10+ characters)<input type="password" value={password} onChange={e => setPassword(e.target.value)} /></label>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="button button--primary" onClick={() => authCall("register")}>Create account</button>
            <button className="button" onClick={() => authCall("login")}>Sign in</button>
          </div>
          {authError && <p role="alert">{authError}</p>}
        </>}
        {account && <>
          <button className="button button--sm" onClick={() => { clearSessionApiKey(); setAccount(""); localStorage.removeItem("qshield:account"); }}>Sign out</button>
          <label style={{ display: "grid", gap: 6 }}>Delete account completely — enter password to confirm
            <input type="password" value={password} onChange={e => setPassword(e.target.value)} /></label>
          <button className="button button--sm" onClick={async () => {
            if (!confirm("Delete your account and ALL data permanently? This cannot be undone.")) return;
            const res = await fetch(`${import.meta.env.DEV ? "/qshield-dev-api" : ""}/api/v1/auth/delete-account`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: account, password }) });
            if (!res.ok) { setAuthError("Wrong password. Account not deleted."); return; }
            clearSessionApiKey(); localStorage.clear(); location.reload();
          }}>Delete my account and all data</button>
          {authError && <p role="alert">{authError}</p>}
        </>}
      </section>
      <section className="card" aria-label="Permissions and your data">
        <h2>Permissions & your data</h2>
        <p>Exactly what QShield holds about you — check it yourself, delete it yourself.</p>
        <button className="button button--sm" onClick={async () => { try { setDataSummary(dataOf(await liveRequest("/api/v1/vendor/data-summary")) as never); } catch { setError("Sign in to see your stored data."); } }}>Show my stored data</button>
        {dataSummary && <>
          <p>Stored now: {dataSummary.scans} scans · {dataSummary.tasks} tasks · {dataSummary.answers} answers · {dataSummary.trust_links} trust links</p>
          <h3>We collect</h3><ul>{dataSummary.collects.map(c => <li key={c}>{c}</li>)}</ul>
          <h3>We never collect</h3><ul>{dataSummary.never_collects.map(c => <li key={c}>{c}</li>)}</ul>
          <button className="button button--sm" onClick={async () => {
            const data = dataOf(await liveRequest("/api/v1/vendor/export"));
            const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
            const a = document.createElement("a"); a.href = url; a.download = "qshield-my-data.json"; a.click(); URL.revokeObjectURL(url);
          }}>Export all my data</button>
          <button className="button button--sm" onClick={async () => setAuditRows(dataOf(await liveRequest("/api/v1/vendor/audit-log")) as never)}>Show access log</button>
          {auditRows.length > 0 && <ul>{auditRows.map((r, i) => <li key={i}>{r.created_at} — {r.action}{r.detail ? `: ${r.detail}` : ""}</li>)}</ul>}
          <button className="button button--sm" onClick={async () => { if (!confirm("Delete all your QShield data? This cannot be undone.")) return;
            await liveRequest("/api/v1/vendor/data", { method: "DELETE" }); setDataSummary(null); setHistory([]); setTaskList([]); }}>Delete all my data</button>
        </>}
      </section>

      <section className="card" aria-label="Verify an evidence pack">
        <h2>Verify an evidence pack</h2>
        <p>Received a QShield pack? Do not trust it — verify it. Upload the pack JSON; any edit after generation breaks its SHA-256 hash.</p>
        <label style={{ display: "grid", gap: 6 }}>Evidence pack JSON
          <input type="file" accept=".json,application/json" onChange={async e => {
            const file = e.target.files?.[0]; if (!file) return;
            try { const pack = JSON.parse(await file.text());
              const res = await fetch(`${import.meta.env.DEV ? "/qshield-dev-api" : ""}/api/v1/verify-pack`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ pack }) });
              const body = await res.json(); setVerifyResult(body.data?.valid ? `✓ Valid — ${body.data.reason}` : `✗ Invalid — ${body.data?.reason ?? "verification failed"}`);
            } catch { setVerifyResult("✗ That file is not a valid evidence pack JSON."); }
          }} /></label>
        {verifyResult && <p role="status">{verifyResult}</p>}
      </section>
    </main>
  );
}
