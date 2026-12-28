import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/AppShell";
import { LiveSwitch } from "./components/LiveState";
import { LiveEvidenceRequests } from "./components/live/LiveEvidenceRequests";
import { LiveReports } from "./components/live/LiveReports";
import { OrganizationOnboarding } from "./pages/OrganizationOnboarding";
import { CbomIngestion } from "./pages/CbomIngestion";
import { CryptographicInventory } from "./pages/CryptographicInventory";
import { EvidenceRequests } from "./pages/EvidenceRequests";
import { Reports } from "./pages/Reports";
import { PrivacySettings } from "./pages/PrivacySettings";
import { ProductScan } from "./pages/ProductScan";

/** Vendor product surface only. Hackathon theatre pages were removed completely (git history keeps them). */
export default function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route path="/" element={<ProductScan />} />
        <Route path="/inventory" element={<CryptographicInventory />} />
        <Route path="/inventory/cbom" element={<CbomIngestion />} />
        <Route path="/evidence" element={<LiveSwitch live={<LiveEvidenceRequests />}><EvidenceRequests /></LiveSwitch>} />
        <Route path="/reports" element={<LiveSwitch live={<LiveReports />}><Reports /></LiveSwitch>} />
        <Route path="/onboarding" element={<OrganizationOnboarding />} />
        <Route path="/privacy" element={<PrivacySettings />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
