import { useState } from "react";
import { AlertTriangle, CheckCircle2, ClipboardCopy, Download, ShieldCheck } from "lucide-react";
import { dataOf, liveRequest } from "../api/liveClient";

interface Finding { severity: string; title: string; detail: string; fix: string }
interface Scan {
  host: string; hygiene_score: number; tls_version: string | null; cipher: string | null;
  supports: Record<string, boolean>;
  certificate: { issuer: string; valid_to: string; days_left: number } | null;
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

  const run = async () => {
    setBusy(true); setError(""); setScan(null); setPack(null);
    try {
      const body = await liveRequest("/api/v1/discovery/evidence-pack", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ organization: org || host, host, attested: true }),
      });
      const data = dataOf(body) as { domain_scan: Scan } & Pack;
      setScan(data.domain_scan); setPack(data);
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
      <label style={{ display: "flex", gap: 8, alignItems: "center" }}><input type="checkbox" checked={attested} onChange={e => setAttested(e.target.checked)} />
        I am authorized to scan this domain.</label>
      <button className="button button--primary" disabled={!attested || !host.includes(".") || busy} onClick={run}>
        {busy ? "Scanning…" : "Scan and build evidence pack"}</button>
      </section>{error && <p role="alert"><AlertTriangle size={16} /> {error}</p>}

      {scan && (
        <section className="card" aria-label="Scan result">
          <h2><ShieldCheck size={20} /> Grade {grade(scan.hygiene_score)} · {scan.hygiene_score}/100 hygiene</h2>
          <p>{scan.host} · {scan.tls_version ?? "TLS unknown"} · {scan.cipher ?? "cipher unknown"}</p>
          {scan.certificate && <p>Certificate by {scan.certificate.issuer}, expires in <strong>{scan.certificate.days_left} days</strong> ({scan.certificate.valid_to}).</p>}
          <ul>{Object.entries(scan.supports).map(([v, ok]) =>
            <li key={v}>{ok ? <CheckCircle2 size={14} /> : <AlertTriangle size={14} />} {v} {ok ? "enabled" : "not offered"}</li>)}</ul>
          {scan.findings.map(f => (
            <article key={f.title}>
              <h3>[{f.severity}] {f.title}</h3><p>{f.detail}</p><p><strong>Fix:</strong> {f.fix}</p>
            </article>))}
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
          <ul>{pack.clause_mapping.map(c => (
            <li key={c.source + c.requirement}>
              {c.status === "evidence_attached" ? <CheckCircle2 size={14} /> : <AlertTriangle size={14} />}
              {" "}<strong>{c.source}</strong> — {c.requirement}: {c.status.replace("_", " ")}
            </li>))}</ul>
          <h3>Next steps</h3>
          <ol>{pack.next_steps.map(s => <li key={s}>{s}</li>)}</ol>
          <p>Re-scan due: {pack.rescan_due}</p>
          <button className="button button--primary" onClick={downloadPack}><Download size={14} /> Download evidence pack (JSON)</button>
          <p>{pack.disclaimer}</p>
        </section>
      )}
    </main>
  );
}
