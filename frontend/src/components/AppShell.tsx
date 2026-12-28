import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { getApiAdapter } from "../api/adapters";
import { getThemeChoice, setThemeChoice, type ThemeChoice } from "../theme";
import { Monitor, Sun, Moon } from "lucide-react";
import { useOrganization } from "../context/OrganizationContext";
import {
  Activity,
  Bell,
  Building2,
  Boxes,
  FileJson2,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  ClipboardCheck,
  FileCheck2,
  Fingerprint,
  Gauge,
  Globe2,
  Grid2X2,
  History,
  Menu,
  Network,
  Radar,
  Search,
  Settings,
  ShieldCheck,
  Target,
  Users,
  X,
} from "lucide-react";

const navigation = [
  {
    label: "Product",
    items: [
      { label: "Scan & Evidence Pack", to: "/", icon: ShieldCheck },
      { label: "CryptoDrishti CBOM Upload", to: "/inventory/cbom", icon: FileJson2 },
      { label: "Cryptographic Inventory", to: "/inventory", icon: Boxes },
      { label: "Evidence Requests", to: "/evidence", icon: ClipboardCheck },
      { label: "Reports & Audit", to: "/reports", icon: History },
    ],
  },
  {
    label: "Workspace",
    items: [
      { label: "Organization Setup", to: "/onboarding", icon: Building2 },
      { label: "Privacy & Settings", to: "/privacy", icon: Settings },
    ],
  },
];

export function AppShell() {
  const [collapsed, setCollapsed] = useState(false);
  const [theme, setTheme] = useState<ThemeChoice>(() => getThemeChoice());
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();
  const apiMode = getApiAdapter().mode;
  const { snapshot } = useOrganization();

  useEffect(() => setMobileOpen(false), [location.pathname]);

  return (
    <div className="app-shell">
      <aside className={`sidebar ${collapsed ? "sidebar--collapsed" : ""} ${mobileOpen ? "sidebar--mobile-open" : ""}`}>
        <div className="brand">
          <div className="brand-mark" aria-hidden="true"><ShieldCheck size={20} /></div>
          <div className="brand-copy">
            <strong>QSHIELD</strong>
            <span>{snapshot?.organization.name && !/demo/i.test(snapshot.organization.name) ? snapshot.organization.name : "Vendor workspace"}</span>
          </div>
          <button className="icon-button sidebar-close" onClick={() => setMobileOpen(false)} aria-label="Close navigation">
            <X size={18} />
          </button>
        </div>

        <nav className="sidebar-nav" aria-label="Primary navigation">
          {navigation.map((section) => (
            <div className="nav-section" key={section.label}>
              <div className="nav-section-label">{section.label}</div>
              {section.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === "/" || item.to === "/inventory"}
                    className={({ isActive }) => `nav-item ${isActive ? "nav-item--active" : ""}`}
                    title={collapsed ? item.label : undefined}
                  >
                    <Icon size={18} strokeWidth={1.8} />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-theme">
          {!collapsed && <div className="theme-toggle-row">
            <span className="theme-toggle-label">{theme === "dark" || (theme === "system" && document.documentElement.dataset.theme === "dark") ? "Dark mode" : "Light mode"}</span>
            <button className="sun-moon" role="switch" aria-checked={document.documentElement.dataset.theme === "dark"}
              data-dark={document.documentElement.dataset.theme === "dark"} aria-label="Toggle dark mode"
              onClick={() => { const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; setTheme(next); setThemeChoice(next); }}>
              <Sun size={14} className="track-icon icon-sun" /><Moon size={14} className="track-icon icon-moon" />
              <span className="knob">{document.documentElement.dataset.theme === "dark" ? <Moon size={13} /> : <Sun size={13} />}</span>
            </button>
          </div>}
          {!collapsed && <button className="theme-system-link" onClick={() => { setTheme("system"); setThemeChoice("system"); }}>
            {theme === "system" ? "Following device theme ✓" : "Follow device theme instead"}</button>}
          {collapsed && <button className="theme-option" aria-label="Toggle dark mode"
            onClick={() => { const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; setTheme(next); setThemeChoice(next); }}>
            {document.documentElement.dataset.theme === "dark" ? <Moon size={16} /> : <Sun size={16} />}</button>}
        </div>

        <button
          className="collapse-button"
          onClick={() => setCollapsed((value) => !value)}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? <ChevronRight size={17} /> : <ChevronLeft size={17} />}
        </button>
      </aside>

      {mobileOpen && <button className="sidebar-backdrop" onClick={() => setMobileOpen(false)} aria-label="Close navigation overlay" />}

      <div className="main-column">
        <header className="topbar">
          <div className="topbar-left">
            <button className="icon-button mobile-menu" onClick={() => setMobileOpen(true)} aria-label="Open navigation">
              <Menu size={19} />
            </button>
            <span className="muted">Vendor crypto evidence for Indian bank procurement</span>
          </div>
          <div className="topbar-actions">
            <div className="environment-button" aria-label="Current environment">
              <span className={apiMode === "mock" ? "status-dot" : "status-dot status-dot--pending"} />
              {apiMode === "mock" ? "Demo Environment" : "Live data — no demo fallback"}
            </div>

          </div>
        </header>
        <main className="main-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
