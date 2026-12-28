import { PageHeader } from "../components/ui/PageHeader";
/** Reports come from real scans only. No demonstration or fictional reports exist in the product. */
export function Reports() {
  return (
    <main className="page">
      <PageHeader title="Reports & Audit" description="Evidence packs from your real scans" />
      <section className="card">
        <h2>No reports yet</h2>
        <p>Run a domain scan or upload a CryptoDrishti CBOM. Your evidence pack, grade history and audit trail will appear here from real data only.</p>
      </section>
    </main>
  );
}
