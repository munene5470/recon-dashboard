import { useEffect, useMemo, useState } from 'react';

const terminalStatuses = ['completed', 'completed_with_warnings', 'failed', 'cancelled', 'timed_out', 'simulated'];
const statusClass = (status) => `status status-${status}`;
const stageClass = (status) => `stage-status stage-${status}`;
const stageArtifactPrefixes = {
  '01-subdomains': ['subs/'],
  '02-dns': ['dns/'],
  '03-alive': ['alive/'],
  '04-ports': ['ports/'],
  '05-crawl': ['crawl/'],
  '06-params': ['params/'],
  '07-tech': ['tech/', 'js/'],
  '08-tls': ['tls/'],
  '09-api': ['api/', 'graphql/'],
  '10-misconfig': ['misconfig/'],
  '11-injection': ['simulation/11-injection'],
  '12-access-control': ['simulation/12-access-control'],
  '13-takeover': ['simulation/13-takeover'],
  '14-secrets': ['simulation/14-secrets'],
  '15-nuclei': ['vulns/'],
  '16-report': ['findings/', 'report/'],
};
const stageGroups = [
  { title: 'Discovery', phases: [1, 2, 3, 4, 5, 6, 7] },
  { title: 'Response analysis', phases: [8, 9, 10] },
  { title: 'Security phases', phases: [11, 12, 13, 14, 15] },
  { title: 'Reporting', phases: [16] },
];

function Icon({ name, size = 18 }) {
  const paths = {
    activity: <><path d="M3 12h4l3-8 4 16 3-8h4" /></>,
    arrow: <><path d="M7 17 17 7" /><path d="M8 7h9v9" /></>,
    check: <><path d="m5 12 4 4L19 6" /></>,
    clock: <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>,
    file: <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><path d="M14 2v6h6M8 13h8M8 17h8" /></>,
    refresh: <><path d="M20 7v5h-5" /><path d="M4 17v-5h5" /><path d="M5.6 9A7 7 0 0 1 18 6l2 6M4 12l2 6a7 7 0 0 0 12.4-3" /></>,
    shield: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11" /><path d="m9 12 2 2 4-4" /></>,
    trash: <><path d="M3 6h18M8 6V4h8v2m3 0-1 14H6L5 6m4 4v6m6-6v6" /></>,
    x: <><path d="m18 6-12 12M6 6l12 12" /></>,
  };
  return <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{paths[name]}</svg>;
}

function StatusBadge({ status }) {
  return <span className={statusClass(status)}><i />{status.replaceAll('_', ' ')}</span>;
}

function formatTime(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function App() {
  const [scans, setScans] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [selected, setSelected] = useState(null);
  const [activeStageKey, setActiveStageKey] = useState(null);
  const [artifacts, setArtifacts] = useState([]);
  const [artifact, setArtifact] = useState('');
  const [artifactText, setArtifactText] = useState('');
  const [toolStatuses, setToolStatuses] = useState([]);
  const [form, setForm] = useState({ target: '' });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);

  const fetchScans = async () => {
    try {
      const response = await fetch('/api/scans');
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Unable to load scans');
      setScans(data.scans || []);
      if (!selectedId && data.scans?.length) setSelectedId(data.scans[0].id);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const fetchSelected = async (scanId) => {
    if (!scanId) return;
    try {
      const response = await fetch(`/api/scans/${scanId}`);
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Unable to load scan details');
      setSelected({ ...data.scan, stages: data.stages || [] });

      const artifactResponse = await fetch(`/api/scans/${scanId}/artifacts`);
      const artifactData = await artifactResponse.json();
      if (!artifactResponse.ok) throw new Error(artifactData.error || 'Unable to load artifacts');
      const files = artifactData.artifacts || [];
      setArtifacts(files);
      const statusFile = files.find((file) => file.path === 'subs/tool-status.ndjson');
      if (statusFile) {
        const statusResponse = await fetch(`/api/scans/${scanId}/artifacts/${statusFile.path}`);
        const statusText = await statusResponse.text();
        if (!statusResponse.ok) throw new Error(statusText || 'Unable to load tool status');
        setToolStatuses(statusText.split(/\r?\n/).filter(Boolean).flatMap((line) => {
          try { return [JSON.parse(line)]; } catch { return []; }
        }));
      } else {
        setToolStatuses([]);
      }
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    fetchScans();
    const timer = setInterval(fetchScans, 2500);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!selectedId) {
      setSelected(null);
      return undefined;
    }
    fetchSelected(selectedId);
    const timer = setInterval(() => fetchSelected(selectedId), 1500);
    return () => clearInterval(timer);
  }, [selectedId]);

  useEffect(() => {
    if (!artifact || !selectedId) {
      setArtifactText('');
      return;
    }
    fetch(`/api/scans/${selectedId}/artifacts/${artifact}`).then(async (response) => {
      const text = await response.text();
      if (!response.ok) throw new Error(text || 'Unable to read artifact');
      setArtifactText(text);
    }).catch((err) => setArtifactText(err.message));
  }, [artifact, selectedId, artifacts]);

  const submit = async (event) => {
    event.preventDefault();
    setError('');
    try {
      const response = await fetch('/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: form.target }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Unable to start scan');
      setForm({ target: '' });
      setSelectedId(data.scan.id);
      setActiveStageKey(null);
      setArtifact('');
      await fetchScans();
    } catch (err) {
      setError(err.message);
    }
  };

  const copyResults = async () => {
    await navigator.clipboard.writeText(artifactText);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const deleteScan = async () => {
    if (!selected || !window.confirm(`Delete scan ${selected.target} and all results?`)) return;
    try {
      const response = await fetch(`/api/scans/${selected.id}`, { method: 'DELETE' });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Unable to delete scan');
      setSelected(null);
      setSelectedId(null);
      setArtifacts([]);
      setArtifact('');
      setToolStatuses([]);
      await fetchScans();
    } catch (err) {
      setError(err.message);
    }
  };

  const cancelScan = async () => {
    if (!selected) return;
    setError('');
    try {
      const response = await fetch(`/api/scans/${selected.id}/cancel`, { method: 'POST' });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Unable to cancel scan');
      await fetchSelected(selected.id);
      await fetchScans();
    } catch (err) {
      setError(err.message);
    }
  };

  const stages = selected?.stages || [];
  const activeStage = stages.find((stage) => stage.stage_key === activeStageKey)
    || stages.find((stage) => stage.status === 'running')
    || stages[0];
  const processed = stages.filter((stage) => ['completed', 'skipped', 'failed', 'simulated'].includes(stage.status)).length;
  const completed = stages.filter((stage) => stage.status === 'completed').length;
  const simulated = stages.filter((stage) => stage.status === 'simulated').length;
  const skipped = stages.filter((stage) => stage.status === 'skipped').length;
  const running = stages.find((stage) => stage.status === 'running');
  const progress = stages.length ? Math.round((processed / stages.length) * 100) : 0;
  const toolsProcessed = toolStatuses.filter((tool) => ['completed', 'skipped', 'failed'].includes(tool.status)).length;
  const toolsTotal = toolStatuses.length;
  const toolsPercent = toolsTotal ? Math.round((toolsProcessed / toolsTotal) * 100) : 0;
  const resultFiles = useMemo(
    () => artifacts.filter((item) => !item.path.startsWith('logs/')),
    [artifacts],
  );
  const stageFiles = useMemo(() => {
    const prefixes = stageArtifactPrefixes[activeStage?.stage_key] || [];
    return resultFiles.filter((item) => prefixes.some((prefix) => item.path.startsWith(prefix)));
  }, [activeStage, resultFiles]);
  const activeCount = scans.filter((scan) => ['queued', 'running'].includes(scan.status)).length;
  const finishedCount = scans.filter((scan) => terminalStatuses.includes(scan.status)).length;
  const errorCount = scans.filter((scan) => ['failed', 'timed_out'].includes(scan.status)).length;
  const selectedSummary = (() => {
    try { return JSON.parse(selected?.summary || '{}').summary || {}; } catch { return {}; }
  })();

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-block">
          <div className="brand-mark"><Icon name="activity" size={21} /></div>
          <div><h1>Recon<span>Ops</span></h1><small>Security workspace</small></div>
        </div>

        <div className="sidebar-label">WORKSPACE</div>
        <div className="sidebar-link active"><Icon name="activity" /><span>Scan overview</span><span className="nav-indicator" /></div>
        <form className="scan-form" onSubmit={submit}>
          <div className="form-heading"><span className="form-icon"><Icon name="shield" /></span><div><strong>New scan</strong><small>Authorized targets only</small></div></div>
          <label htmlFor="target-domain">Root domain</label>
          <input id="target-domain" required value={form.target} onChange={(event) => setForm({ target: event.target.value })} placeholder="example.com" autoComplete="url" />
          <button className="primary-button" type="submit"><span>Start inventory</span><Icon name="arrow" size={16} /></button>
        </form>

        <div className="sidebar-divider" />
        <div className="stage-nav-heading"><span className="sidebar-label">STAGE REPORTS</span><span>{stages.length || 16}</span></div>
        {!selected && <div className="stage-nav-empty">Select a scan to view stage reports.</div>}
        {selected && <nav className="stage-nav" aria-label="Pipeline stage reports">
          {stageGroups.map((group) => {
            const groupStages = stages.filter((stage) => group.phases.includes(stage.phase));
            if (!groupStages.length) return null;
            return <div className="stage-nav-group" key={group.title}>
              <p>{group.title}</p>
              {groupStages.map((stage) => (
                <button
                  type="button"
                  key={stage.stage_key}
                  className={`stage-nav-item ${activeStage?.stage_key === stage.stage_key ? 'active' : ''}`}
                  onClick={() => { setActiveStageKey(stage.stage_key); setArtifact(''); }}
                  aria-current={activeStage?.stage_key === stage.stage_key ? 'page' : undefined}
                >
                  <span className="stage-nav-number">{String(stage.phase).padStart(2, '0')}</span>
                  <span className="stage-nav-name">{stage.name}</span>
                  <span className={`stage-nav-dot dot-${stage.status}`} title={stage.status} />
                </button>
              ))}
            </div>;
          })}
        </nav>}

        <div className="sidebar-note"><Icon name="shield" size={16} /><p>Only assess systems you own or have explicit permission to test.</p></div>
        <div className="sidebar-footer"><span className="connection-dot" /> API connected <span className="version-tag">LOCAL</span></div>
      </aside>

      <main className="main-panel">
        <header className="topbar">
          <div className="breadcrumb"><span>Workspace</span><b>/</b><strong>{activeStage?.name || 'Scan overview'}</strong></div>
          <div className="topbar-actions"><span className="live-indicator"><i /> LIVE UPDATES</span><button className="icon-button" type="button" onClick={fetchScans} aria-label="Refresh scans"><Icon name="refresh" /></button></div>
        </header>

        <section className="page-heading">
          <div><p className="eyebrow">{selected ? `SCAN #${selected.id} · ${selected.target}` : 'RECONNAISSANCE'}</p><h2>{activeStage ? activeStage.name : 'Scan overview'}</h2><p className="page-subtitle">{activeStage ? 'Track this phase and review its artifacts as they become available.' : 'Monitor discovery jobs, inspect pipeline stages, and review collected artifacts.'}</p></div>
          <div className="heading-date"><span>LOCAL TIME</span><strong>{new Date().toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric' })}</strong></div>
        </section>

        {error && <div className="error-box"><span><Icon name="x" size={16} /></span>{error}<button type="button" aria-label="Dismiss error" onClick={() => setError('')}><Icon name="x" size={16} /></button></div>}

        <section className="metrics-grid" aria-label="Scan summary">
          <article className="metric-card"><div className="metric-top"><span>Total scans</span><span className="metric-icon blue"><Icon name="activity" /></span></div><strong>{scans.length}</strong><small>All recorded jobs</small></article>
          <article className="metric-card"><div className="metric-top"><span>In progress</span><span className="metric-icon violet"><Icon name="clock" /></span></div><strong>{activeCount}</strong><small>Queued or running</small></article>
          <article className="metric-card"><div className="metric-top"><span>Finished</span><span className="metric-icon green"><Icon name="check" /></span></div><strong>{finishedCount}</strong><small>Terminal scan states</small></article>
          <article className="metric-card"><div className="metric-top"><span>Needs attention</span><span className="metric-icon amber"><Icon name="shield" /></span></div><strong>{errorCount}</strong><small>Failed or timed out</small></article>
        </section>

        <div className="workspace-grid">
          <section className="card scans-card">
            <div className="card-heading"><div><p className="eyebrow">JOB QUEUE</p><h3>Recent scans</h3></div><span className="count-pill">{scans.length}</span></div>
            {loading ? <div className="list-empty"><span className="loading-spinner" />Loading scan history…</div>
              : scans.length ? <div className="scan-list">{scans.map((scan) => (
                <button type="button" key={scan.id} className={`scan-item ${selectedId === scan.id ? 'active' : ''}`} onClick={() => { setSelectedId(scan.id); setArtifact(''); setActiveStageKey(null); }}>
                  <span className="scan-avatar"><Icon name="activity" size={17} /></span>
                  <span className="scan-item-main"><strong>{scan.target}</strong><small>{formatTime(scan.created_at)}</small></span>
                  <StatusBadge status={scan.status} />
                </button>
              ))}</div>
                : <div className="list-empty"><span className="empty-icon"><Icon name="activity" size={22} /></span><strong>No scans yet</strong><span>Start an inventory scan to see it here.</span></div>}
            <div className="card-footnote"><span className="connection-dot" /> Refreshes automatically</div>
          </section>

          <section className="card detail-card">
            {!selected ? <div className="detail-empty"><span className="empty-icon"><Icon name="file" size={24} /></span><h3>Select a scan</h3><p>Choose a recent scan to review its progress and artifacts.</p></div>
              : <>
                <div className="detail-heading">
                  <div className="target-heading"><p className="eyebrow">SELECTED SCAN <span>#{selected.id}</span></p><h3>{selected.target}</h3><small>Created {formatTime(selected.created_at)}</small></div>
                  <div className="detail-actions"><StatusBadge status={selected.status} />{terminalStatuses.includes(selected.status) && <a className="secondary-button pdf-download" href={`/api/scans/${selected.id}/report.pdf`} download>Download PDF</a>}{['queued', 'running'].includes(selected.status)
                    ? <button className="icon-button danger" type="button" onClick={cancelScan} aria-label="Cancel scan" title="Cancel scan"><Icon name="x" /></button>
                    : <button className="icon-button danger" type="button" onClick={deleteScan} aria-label="Delete scan" title="Delete scan"><Icon name="trash" /></button>}</div>
                </div>
                {selected.status === 'simulated' && <div className="simulation-notice"><Icon name="shield" size={17} /><span><strong>Offline simulation</strong> — synthetic artifacts only. No target was contacted and no security checks were performed.</span></div>}

                <div className="progress-card">
                  <div className="progress-top"><div><span>Pipeline progress</span><strong>{selected.status === 'simulated' ? `${simulated} simulated · ${skipped} skipped` : `${processed} of ${stages.length || 16} stages processed`}</strong></div><b>{progress}<small>%</small></b></div>
                  <div className="progress-track"><div style={{ width: `${progress}%` }} /></div>
                  <div className="progress-legend"><span><i className="legend-complete" />{completed} completed</span><span><i className="legend-running" />{running ? '1 running' : 'No active stage'}</span><span><i className="legend-skipped" />{skipped} skipped</span></div>
                </div>

                <div className="detail-stats">
                  <div><span>Hosts</span><strong>{selectedSummary.subdomains ?? '—'}</strong></div>
                  <div><span>Live URLs</span><strong>{selectedSummary.alive_urls ?? '—'}</strong></div>
                  <div><span>API candidates</span><strong>{selectedSummary.api_candidates ?? '—'}</strong></div>
                  <div><span>Findings</span><strong>{selectedSummary.nuclei_findings ?? selectedSummary.header_findings ?? '—'}</strong></div>
                </div>

                {toolsTotal > 0 && <div className="tool-progress"><div className="section-title-row"><div><p className="eyebrow">DISCOVERY TOOLS</p><h4>Enumeration status</h4></div><span className="subtle-count">{toolsProcessed}/{toolsTotal}</span></div><div className="tool-progress-line"><div style={{ width: `${toolsPercent}%` }} /></div><div className="tool-badges">{toolStatuses.map((tool) => <span className={`tool-badge tool-${tool.status}`} key={tool.tool}><b>{tool.tool}</b><small>{tool.status}{tool.count !== undefined ? ` · ${tool.count}` : ''}</small></span>)}</div></div>}

                <div className="stage-report">
                  {activeStage ? <>
                    <div className="stage-report-heading">
                      <div><p className="eyebrow">PHASE {String(activeStage.phase).padStart(2, '0')} REPORT</p><h4>{activeStage.name}</h4></div>
                      <span className={stageClass(activeStage.status)}><i />{activeStage.status}</span>
                    </div>
                    <div className={`stage-progress-card stage-progress-${activeStage.status}`}>
                      <span className={activeStage.status === 'running' ? 'pulse-dot' : 'stage-progress-marker'} />
                      <div><strong>{activeStage.status === 'running' ? 'Stage in progress' : activeStage.status === 'queued' ? 'Waiting to run' : `Stage ${activeStage.status}`}</strong><small>{activeStage.message || `${activeStage.priority} priority · Progress updates automatically`}</small></div>
                    </div>
                    <div className="stage-artifact-heading"><div><p className="eyebrow">STAGE OUTPUT</p><h5>Reports &amp; artifacts</h5></div><span className="subtle-count">{stageFiles.length} files</span></div>
                    {stageFiles.length > 0
                      ? <div className="stage-artifact-list">
                        {stageFiles.map((item) => <button key={item.path} type="button" className={`stage-artifact-item ${artifact === item.path ? 'active' : ''}`} onClick={() => setArtifact(item.path)}><Icon name="file" size={16} /><span><strong>{item.path}</strong><small>{item.size.toLocaleString()} bytes</small></span><Icon name="arrow" size={14} /></button>)}
                      </div>
                      : <div className="artifact-placeholder"><Icon name="file" size={17} /><span>{activeStage.status === 'queued' || activeStage.status === 'running' ? 'Stage output will appear here as this phase runs.' : 'No artifacts were produced for this stage.'}</span></div>}
                    {artifact && <div className="stage-preview"><div className="stage-preview-heading"><span>{artifact}</span><button className="secondary-button" type="button" disabled={!artifactText} onClick={copyResults}>{copied ? <><Icon name="check" size={14} /> Copied</> : 'Copy'}</button></div><pre className="artifact-output">{artifactText || 'Loading artifact…'}</pre></div>}
                  </> : <div className="detail-empty"><span className="empty-icon"><Icon name="file" size={24} /></span><h3>Waiting for pipeline stages</h3><p>Stage report tabs appear here as soon as a scan is selected.</p></div>}
                </div>
              </>}
          </section>
        </div>
        <footer className="page-footer"><span>ReconOps <b>·</b> Local security workspace</span><span><Icon name="shield" size={14} /> Authorized use only</span></footer>
      </main>
    </div>
  );
}
