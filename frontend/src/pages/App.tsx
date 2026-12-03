import { useEffect, useMemo, useState } from 'react';
import type { ChangeEvent, FormEvent, ReactNode } from 'react';
import {
  Activity, AlertTriangle, ArrowUpRight, CheckCircle2, CloudUpload,
  Crosshair, Database, FileText, LayoutDashboard, LockKeyhole, LogOut,
  Plus, RefreshCw, ScrollText, Shield, ShieldAlert, ShieldCheck, Siren,
  Sparkles, X,
} from 'lucide-react';
import {
  createVulnerability, enrichVulnerability, getAudit, getSummary,
  getVulnerabilities, importCsv, login, setToken, updateStatus,
  type AuditEvent, type Summary, type Vulnerability,
} from '../services/api';

const emptySummary: Summary = {
  total: 0,
  open: 0,
  kev: 0,
  by_risk: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
  latest: [],
};

const emptyForm = {
  cve_id: '',
  title: '',
  asset_name: '',
  asset_criticality: 3,
  cvss_score: '',
  epss_score: '',
  in_kev: false,
};

type RiskFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'unknown';
type Page = 'Overview' | 'Vulnerabilities' | 'Intelligence' | 'Research' | 'Audit';

function App() {
  const [authenticated, setAuthenticated] = useState(Boolean(localStorage.getItem('sentinel_token')));
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [summary, setSummary] = useState<Summary>(emptySummary);
  const [items, setItems] = useState<Vulnerability[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [loading, setLoading] = useState(false);
  const [apiConnected, setApiConnected] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [filter, setFilter] = useState<RiskFilter>('all');
  const [showAdd, setShowAdd] = useState(false);
  const [active, setActive] = useState<Page>('Overview');
  const [form, setForm] = useState(emptyForm);

  async function refresh() {
    setLoading(true);
    setError('');
    try {
      const [nextSummary, nextItems, nextAudit] = await Promise.all([
        getSummary(), getVulnerabilities(), getAudit(),
      ]);
      setSummary(nextSummary);
      setItems(nextItems);
      setAudit(nextAudit);
      setApiConnected(true);
    } catch (reason) {
      setApiConnected(false);
      setError(reason instanceof Error ? reason.message : 'Unable to load platform data');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (authenticated) void refresh();
  }, [authenticated]);

  useEffect(() => {
    const onExpired = () => {
      setAuthenticated(false);
      setApiConnected(false);
      setError('Your session has expired. Sign in again to continue.');
    };
    window.addEventListener('sentinel-auth-expired', onExpired);
    return () => window.removeEventListener('sentinel-auth-expired', onExpired);
  }, []);

  const visible = useMemo(
    () => filter === 'all' ? items : items.filter((item) => item.risk_level === filter),
    [items, filter],
  );

  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    try {
      await login(username, password);
      setPassword('');
      setAuthenticated(true);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Login failed');
    }
  }

  async function handleAdd(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    try {
      await createVulnerability({
        ...form,
        cvss_score: form.cvss_score === '' ? null : Number(form.cvss_score),
        epss_score: form.epss_score === '' ? null : Number(form.epss_score),
      });
      setShowAdd(false);
      setForm(emptyForm);
      setNotice('Vulnerability registered successfully');
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not create vulnerability');
    }
  }

  async function handleFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setError('');
    try {
      const result = await importCsv(file);
      setNotice(`Import complete: ${result.created} created, ${result.skipped} skipped`);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'CSV import failed');
    } finally {
      event.target.value = '';
    }
  }

  async function changeStatus(item: Vulnerability) {
    const nextStatus: Record<string, string> = {
      open: 'in_progress',
      in_progress: 'mitigated',
      mitigated: 'accepted',
      accepted: 'open',
    };
    try {
      await updateStatus(item.id, nextStatus[item.status] ?? 'open');
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Status update failed');
    }
  }

  async function enrich(item: Vulnerability) {
    setError('');
    try {
      const result = await enrichVulnerability(item.id);
      const available = result.intelligence.sources.join(', ') || 'no source data';
      const warning = result.intelligence.warnings.length ? ' · some sources unavailable' : '';
      setNotice(`Enrichment complete for ${item.cve_id}: ${available}${warning}`);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Enrichment failed');
    }
  }

  function signOut() {
    setToken('');
    setAuthenticated(false);
    setApiConnected(false);
    setItems([]);
    setAudit([]);
    setSummary(emptySummary);
    setActive('Overview');
  }

  if (!authenticated) {
    return (
      <main className="login-screen">
        <div className="login-card">
          <div className="brand-mark"><Shield size={25} /></div>
          <div className="eyebrow">SECURITY INTELLIGENCE PLATFORM</div>
          <h1>CIPRI <span>SENTINEL</span></h1>
          <p className="muted">Sign in to your vulnerability intelligence workspace.</p>
          <form onSubmit={handleLogin}>
            <label>Username
              <input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" required />
            </label>
            <label>Password
              <input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" required />
            </label>
            <button className="primary full" type="submit">Access platform <ArrowUpRight size={17} /></button>
          </form>
          {error && <p className="error" role="alert">{error}</p>}
          <p className="login-foot"><LockKeyhole size={13} /> Protected research environment</p>
        </div>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark small"><Shield size={19} /></div>
          <div><b>CIPRI <span>SENTINEL</span></b><small>RESEARCH EDITION</small></div>
        </div>
        <div className="nav-label">WORKSPACE</div>
        <NavButton page="Overview" active={active} onSelect={setActive} icon={<LayoutDashboard size={17} />} />
        <NavButton page="Vulnerabilities" active={active} onSelect={setActive} icon={<ShieldAlert size={17} />} count={summary.total} />
        <NavButton page="Intelligence" active={active} onSelect={setActive} icon={<Crosshair size={17} />} />
        <div className="nav-label lower">SYSTEM</div>
        <NavButton page="Research" active={active} onSelect={setActive} icon={<FileText size={17} />} />
        <NavButton page="Audit" active={active} onSelect={setActive} icon={<ScrollText size={17} />} />
        <div className="sidebar-bottom">
          <div className="connection">
            <span className={`pulse ${apiConnected ? '' : 'offline'}`} /> {apiConnected ? 'API CONNECTED' : 'API UNAVAILABLE'}
            <small>Local research instance</small>
          </div>
          <button className="nav-item logout" onClick={signOut}><LogOut size={17} /> Sign out</button>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <div className="breadcrumb">Workspace <span>/</span> {active}</div>
            <div className="top-title">{active === 'Overview' ? 'Security overview' : active}</div>
          </div>
          <div className="top-actions">
            <span className="env-tag"><span className="pulse" /> RESEARCH PROTOTYPE</span>
            <button className="icon-btn" onClick={() => void refresh()} title="Refresh data" aria-label="Refresh data"><RefreshCw size={17} /></button>
            <div className="avatar">CS</div>
          </div>
        </header>

        <section className="content">
          {error && <div className="alert error" role="alert"><AlertTriangle size={17} />{error}<button onClick={() => setError('')} aria-label="Dismiss error"><X size={15} /></button></div>}
          {notice && <div className="alert success" role="status"><CheckCircle2 size={17} />{notice}<button onClick={() => setNotice('')} aria-label="Dismiss notice"><X size={15} /></button></div>}

          {active === 'Research' && <ResearchPage />}
          {active === 'Intelligence' && <IntelligencePage />}
          {active === 'Audit' && <AuditPage items={audit} loading={loading} />}
          {active === 'Vulnerabilities' && (
            <>
              <div className="section-heading">
                <div>
                  <div className="eyebrow">FINDING MANAGEMENT</div>
                  <h2>Vulnerability register</h2>
                  <p className="muted">Review, enrich and track the remediation status of registered CVEs.</p>
                </div>
                <FindingActions onFile={handleFile} onAdd={() => setShowAdd(true)} />
              </div>
              <FindingsTable items={visible} filter={filter} setFilter={setFilter} loading={loading} onEnrich={enrich} onStatus={changeStatus} />
            </>
          )}
          {active === 'Overview' && (
            <>
              <div className="welcome-row">
                <div>
                  <div className="eyebrow">THREAT EXPOSURE MONITORING</div>
                  <h1>Know your exposure.<br /><span>Prioritize what matters.</span></h1>
                  <p className="muted">A research environment for explainable vulnerability assessment.</p>
                </div>
                <div className="welcome-icon"><ShieldCheck size={44} /><span>RISK INTELLIGENCE</span></div>
              </div>
              <div className="metric-grid">
                <Metric icon={<Database />} label="Tracked vulnerabilities" value={summary.total} sub="Across registered assets" />
                <Metric icon={<AlertTriangle />} label="Open findings" value={summary.open} sub="Require triage" tone="amber" />
                <Metric icon={<Siren />} label="CISA KEV matches" value={summary.kev} sub="Known exploited catalogue" tone="red" />
                <Metric icon={<Activity />} label="Critical / High" value={(summary.by_risk.critical ?? 0) + (summary.by_risk.high ?? 0)} sub="Priority risk categories" tone="purple" />
              </div>
              <div className="section-heading">
                <div><div className="eyebrow">RISK DISTRIBUTION</div><h2>Exposure landscape</h2></div>
                <span className="live-label"><span className="pulse" /> DATABASE SUMMARY</span>
              </div>
              <div className="panel risk-panel">
                {(['critical', 'high', 'medium', 'low', 'unknown'] as const).map((level) => (
                  <div className="risk-row" key={level}>
                    <span className={`risk-dot ${level}`} /><span className="risk-name">{level}</span>
                    <div className="bar-track"><div className={`bar-fill ${level}`} style={{ width: `${summary.total ? ((summary.by_risk[level] ?? 0) / summary.total) * 100 : 0}%` }} /></div>
                    <b>{summary.by_risk[level] ?? 0}</b>
                  </div>
                ))}
              </div>
              <div className="section-heading table-heading">
                <div><div className="eyebrow">VULNERABILITY REGISTER</div><h2>Priority findings</h2></div>
                <FindingActions onFile={handleFile} onAdd={() => setShowAdd(true)} />
              </div>
              <FindingsTable items={visible.slice(0, 10)} filter={filter} setFilter={setFilter} loading={loading} onEnrich={enrich} onStatus={changeStatus} compact />
            </>
          )}

          <footer><span>© 2026 CIPRI SENTINEL · INDEPENDENT RESEARCH EDITION</span><span>DECISION SUPPORT · NOT A CERTIFIED SCANNER</span></footer>
        </section>
      </main>

      {showAdd && (
        <div className="modal-backdrop" onClick={() => setShowAdd(false)}>
          <div className="modal" onClick={(event) => event.stopPropagation()}>
            <div className="modal-head">
              <div><div className="eyebrow">REGISTER EXPOSURE</div><h2>New vulnerability</h2></div>
              <button className="icon-btn" onClick={() => setShowAdd(false)} aria-label="Close dialog"><X /></button>
            </div>
            <form onSubmit={handleAdd} className="add-form">
              <label>CVE identifier
                <input required pattern="CVE-[0-9]{4}-[0-9]{4,}" placeholder="CVE-2025-12345" value={form.cve_id} onChange={(event) => setForm({ ...form, cve_id: event.target.value.toUpperCase() })} />
              </label>
              <label>Title
                <input placeholder="Short vulnerability summary" value={form.title} onChange={(event) => setForm({ ...form, title: event.target.value })} />
              </label>
              <label>Asset name
                <input required placeholder="e.g. public-web-01" value={form.asset_name} onChange={(event) => setForm({ ...form, asset_name: event.target.value })} />
              </label>
              <div className="form-two">
                <label>Asset criticality
                  <select value={form.asset_criticality} onChange={(event) => setForm({ ...form, asset_criticality: Number(event.target.value) })}>
                    {[1, 2, 3, 4, 5].map((value) => <option value={value} key={value}>{value} / 5</option>)}
                  </select>
                </label>
                <label>CVSS (0–10)
                  <input type="number" min="0" max="10" step="0.1" value={form.cvss_score} onChange={(event) => setForm({ ...form, cvss_score: event.target.value })} />
                </label>
              </div>
              <div className="form-two">
                <label>EPSS (0–1)
                  <input type="number" min="0" max="1" step="0.001" value={form.epss_score} onChange={(event) => setForm({ ...form, epss_score: event.target.value })} />
                </label>
                <label className="checkbox-label"><input type="checkbox" checked={form.in_kev} onChange={(event) => setForm({ ...form, in_kev: event.target.checked })} /> Listed in CISA KEV</label>
              </div>
              <div className="modal-actions">
                <button type="button" className="secondary" onClick={() => setShowAdd(false)}>Cancel</button>
                <button className="primary" type="submit">Calculate baseline risk <ArrowUpRight size={16} /></button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

function NavButton({ page, active, onSelect, icon, count }: {
  page: Page; active: Page; onSelect: (page: Page) => void; icon: ReactNode; count?: number;
}) {
  return (
    <button className={`nav-item ${active === page ? 'selected' : ''}`} onClick={() => onSelect(page)}>
      {icon} {page} {count !== undefined && <span className="nav-count">{count}</span>}
    </button>
  );
}

function FindingActions({ onFile, onAdd }: { onFile: (event: ChangeEvent<HTMLInputElement>) => void; onAdd: () => void }) {
  return (
    <div className="table-actions">
      <label className="secondary upload-btn"><CloudUpload size={16} /> Import CSV<input type="file" accept=".csv,text/csv" onChange={onFile} hidden /></label>
      <button className="primary" onClick={onAdd}><Plus size={16} /> Add finding</button>
    </div>
  );
}

function FindingsTable({ items, filter, setFilter, loading, onEnrich, onStatus, compact = false }: {
  items: Vulnerability[]; filter: RiskFilter; setFilter: (filter: RiskFilter) => void; loading: boolean;
  onEnrich: (item: Vulnerability) => void; onStatus: (item: Vulnerability) => void; compact?: boolean;
}) {
  return (
    <div className="panel table-panel">
      <div className="table-toolbar">
        <span>{items.length} records displayed{compact ? ' (latest 10)' : ''}</span>
        <div className="filters">
          {(['all', 'critical', 'high', 'medium', 'low', 'unknown'] as RiskFilter[]).map((value) => (
            <button key={value} className={filter === value ? 'active' : ''} onClick={() => setFilter(value)}>{value === 'all' ? 'All' : value}</button>
          ))}
        </div>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>VULNERABILITY</th><th>ASSET</th><th>CVSS</th><th>EPSS</th><th>RISK</th><th>STATUS</th><th>ACTIONS</th></tr></thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.id}>
                <td><b className="cve">{item.cve_id}</b><small>{item.title || 'No description provided'}</small>{item.in_kev && <span className="kev-tag">CISA KEV</span>}</td>
                <td>{item.asset_name}<small>Criticality {item.asset_criticality}/5</small></td>
                <td>{item.cvss_score ?? '—'}</td>
                <td>{item.epss_score === null ? '—' : `${(item.epss_score * 100).toFixed(1)}%`}</td>
                <td><span className={`risk-pill ${item.risk_level}`}>{item.risk_level}</span><small>{item.risk_score.toFixed(1)} / 100</small></td>
                <td><span className={`status ${item.status}`}>{item.status.replace('_', ' ')}</span></td>
                <td><div className="row-buttons">
                  <button className="row-action" title="Enrich from NVD, EPSS and CISA KEV" aria-label={`Enrich ${item.cve_id}`} onClick={() => onEnrich(item)}><Sparkles size={15} /></button>
                  <button className="row-action" title="Advance status" aria-label={`Advance status for ${item.cve_id}`} onClick={() => onStatus(item)}><ArrowUpRight size={16} /></button>
                </div></td>
              </tr>
            ))}
            {items.length === 0 && <tr><td colSpan={7} className="empty">{loading ? 'Loading records…' : 'No vulnerabilities found. Add a finding or import a CSV dataset.'}</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="table-foot"><span>Baseline score is a prioritization heuristic, not a probability of compromise.</span><span>{loading ? 'Refreshing…' : 'Data from local API'}</span></div>
    </div>
  );
}

function AuditPage({ items, loading }: { items: AuditEvent[]; loading: boolean }) {
  return (
    <div className="panel table-panel">
      <div className="research-panel">
        <div className="eyebrow">TRACEABILITY</div>
        <h2>Audit events</h2>
        <p>Recent authentication, vulnerability-management and intelligence-enrichment events recorded by the API.</p>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>DATE / TIME (UTC)</th><th>USER</th><th>ACTION</th><th>DETAIL</th></tr></thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.id}><td>{new Date(item.created_at).toLocaleString()}</td><td>{item.username}</td><td><span className="status">{item.action.replaceAll('_', ' ')}</span></td><td>{item.detail}</td></tr>
            ))}
            {items.length === 0 && <tr><td colSpan={4} className="empty">{loading ? 'Loading audit events…' : 'No audit events recorded yet.'}</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="table-foot"><span>Latest 100 events</span><span>Audit trail · authenticated access</span></div>
    </div>
  );
}

function ResearchPage() {
  return (
    <div className="panel research-panel">
      <div className="section-heading"><div><div className="eyebrow">RESEARCH TRACK</div><h2>Research programme</h2></div></div>
      <p>This workspace supports the independent research project: <b>AI-assisted vulnerability prioritization</b>.</p>
      <div className="research-grid">
        <div><b>Research question</b><p>To what extent does combining vulnerability indicators, exploitation probability and asset context improve prioritization compared with CVSS-only approaches?</p></div>
        <div><b>Experimental discipline</b><p>Use chronological 60/20/20 train/validation/test partitions with a 30-day label-horizon purge. Enforce feature timestamps, preserve EPSS model versions and record dataset hashes.</p></div>
        <div><b>Current baseline</b><p>Transparent weighted scoring using CVSS, EPSS, CISA KEV and asset criticality. This is a comparison baseline, not a validated ML model.</p></div>
      </div>
    </div>
  );
}

function IntelligencePage() {
  return (
    <div className="panel research-panel">
      <div className="eyebrow">DATA SOURCES</div>
      <h2>Threat intelligence integrations</h2>
      <p>Authenticated, on-demand read-only enrichment is available from the NIST NVD, FIRST EPSS and CISA KEV public services. Results may be incomplete when a source is unavailable; each enrichment response reports available source data and any warnings. MITRE ATT&amp;CK is provided as a reference knowledge base in this release, not as an automated ingestion connector.</p>
      <div className="source-list">
        <a href="https://nvd.nist.gov/" target="_blank" rel="noreferrer"><Database /> NIST National Vulnerability Database <ArrowUpRight /></a>
        <a href="https://www.first.org/epss/" target="_blank" rel="noreferrer"><Activity /> FIRST EPSS <ArrowUpRight /></a>
        <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noreferrer"><Siren /> CISA Known Exploited Vulnerabilities <ArrowUpRight /></a>
        <a href="https://attack.mitre.org/" target="_blank" rel="noreferrer"><Crosshair /> MITRE ATT&amp;CK <ArrowUpRight /></a>
      </div>
    </div>
  );
}

function Metric({ icon, label, value, sub, tone = 'blue' }: {
  icon: ReactNode; label: string; value: number; sub: string; tone?: string;
}) {
  return (
    <div className="metric-card">
      <div className={`metric-icon ${tone}`}>{icon}</div>
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value.toLocaleString()}</div>
      <div className="metric-sub">{sub}</div>
    </div>
  );
}

export default App;
