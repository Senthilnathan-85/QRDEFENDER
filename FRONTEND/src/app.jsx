import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BarChart3,
  Check,
  ChevronRight,
  Clock3,
  History,
  LayoutDashboard,
  QrCode,
  ScanLine,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import Navbar from './components/navbar.jsx';
import ScannerComponent from './components/scannercomponent.jsx';
import ResultCard from './components/resultcard.jsx';
import './app.css';

const STORAGE_KEY = 'qrdefender-scan-history';

function readStoredScans() {
  try {
    const storedScans = window.localStorage.getItem(STORAGE_KEY);
    const parsedScans = storedScans ? JSON.parse(storedScans) : [];
    return {
      scans: Array.isArray(parsedScans) ? parsedScans : [],
      warning: false,
    };
  } catch {
    return { scans: [], warning: true };
  }
}

function getClassification(scan) {
  if (!scan?.url) return 'Unverified';
  return scan.riskAssessment?.classification || 'Unverified';
}

function formatDate(value) {
  if (!value) return 'Just now';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unknown date' : date.toLocaleString();
}

function App() {
  const [initialHistory] = useState(readStoredScans);
  const [scans, setScans] = useState(initialHistory.scans);
  const [storageWarning, setStorageWarning] = useState(initialHistory.warning);
  const [scanResult, setScanResult] = useState(null);
  const [isDark, setIsDark] = useState(false);
  const [activeSection, setActiveSection] = useState('overview');
  const [activeFilter, setActiveFilter] = useState('All');
  const [searchQuery, setSearchQuery] = useState('');

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(scans));
      setStorageWarning(false);
    } catch {
      setStorageWarning(true);
    }
  }, [scans]);

  const counts = useMemo(() => {
    const safe = scans.filter((scan) => getClassification(scan) === 'Safe').length;
    const threats = scans.filter((scan) => ['Suspicious', 'Malicious'].includes(getClassification(scan))).length;
    const unverified = scans.filter((scan) => getClassification(scan) === 'Unverified').length;
    const scoredScans = scans.filter((scan) => scan.url && Number.isFinite(Number(scan.riskAssessment?.risk_score)));
    const averageRisk = scoredScans.length
      ? Math.round(scoredScans.reduce((total, scan) => total + Number(scan.riskAssessment.risk_score), 0) / scoredScans.length)
      : null;

    return { safe, threats, unverified, averageRisk, scoredCount: scoredScans.length };
  }, [scans]);

  const visibleScans = useMemo(() => scans.filter((scan) => {
    const classification = getClassification(scan);
    const matchesFilter = activeFilter === 'All'
      || (activeFilter === 'Threats' && ['Suspicious', 'Malicious'].includes(classification))
      || classification === activeFilter;
    const query = searchQuery.trim().toLowerCase();
    const matchesSearch = !query
      || String(scan.url || scan.data || '').toLowerCase().includes(query);
    return matchesFilter && matchesSearch;
  }), [activeFilter, scans, searchQuery]);

  function handleScanComplete(result) {
    const record = {
      ...result,
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      url: result.extraction?.target_url || null,
      payloadType: result.extraction?.payload_type || result.type || 'Unknown',
      riskAssessment: result.riskAssessment || {},
      scannedAt: result.scannedAt || new Date().toISOString(),
    };
    setScanResult(record);
    setScans((currentScans) => [record, ...currentScans].slice(0, 100));
  }

  function openScan(scan) {
    setScanResult(scan);
    document.getElementById('quick-scan')?.scrollIntoView({ behavior: 'smooth' });
  }

  const totalScans = scans.length;
  const safePercent = totalScans ? Math.round((counts.safe / totalScans) * 100) : 0;
  const threatPercent = totalScans ? Math.round((counts.threats / totalScans) * 100) : 0;
  const unverifiedPercent = totalScans ? Math.round((counts.unverified / totalScans) * 100) : 0;

  return (
    <div className={`app-shell${isDark ? ' theme-dark' : ''}`}>
      <aside className="sidebar">
        <a className="brand" href="#overview" aria-label="QRDefender dashboard">
          <span className="brand-mark"><ShieldCheck size={21} /></span>
          <span>QR<span>Defender</span></span>
        </a>

        <p className="sidebar-label">WORKSPACE</p>
        <nav className="side-nav" aria-label="Main navigation">
          <a className={`nav-link${activeSection === 'overview' ? ' active' : ''}`} href="#overview" onClick={() => setActiveSection('overview')}><LayoutDashboard size={17} />Dashboard</a>
          <a className={`nav-link${activeSection === 'quick-scan' ? ' active' : ''}`} href="#quick-scan" onClick={() => setActiveSection('quick-scan')}><ScanLine size={17} />Scan QR code</a>
          <a className={`nav-link${activeSection === 'scan-history' ? ' active' : ''}`} href="#scan-history" onClick={() => setActiveSection('scan-history')}><History size={17} />Scan history</a>
          <a className={`nav-link${activeSection === 'analytics' ? ' active' : ''}`} href="#analytics" onClick={() => setActiveSection('analytics')}><BarChart3 size={17} />Analytics</a>
        </nav>

        <div className="sidebar-tip">
          <span className="tip-icon"><Shield size={17} /></span>
          <strong>Browse with care</strong>
          <p>Check a QR destination before opening it.</p>
          <a href="#quick-scan">Scan a code <ArrowRight size={14} /></a>
        </div>
        <p className="sidebar-version">QRDefender · Personal workspace</p>
      </aside>

      <div className="page-column">
        <Navbar isDark={isDark} onToggleTheme={() => setIsDark((current) => !current)} />
        <main className="dashboard-main">
          {storageWarning && (
            <div className="storage-warning" role="status">
              Scan history could not be read or saved in this browser. Current scans will remain visible until you leave this page.
            </div>
          )}

          <section className="welcome-panel" id="overview">
            <div>
              <p className="eyebrow">QR SECURITY WORKSPACE</p>
              <h1>Dashboard</h1>
              <p className="welcome-copy">A clear view of your QR scans, destinations, and detected risk.</p>
            </div>
            <a className="primary-button" href="#quick-scan">Check a QR code <ArrowRight size={16} /></a>
          </section>

          <section className="stats-grid" aria-label="Scan summary">
            <article className="stat-card">
              <span className="stat-icon blue"><QrCode size={18} /></span>
              <p>Total scanned</p>
              <strong>{totalScans}</strong>
              <span className="stat-note">QR codes checked</span>
            </article>
            <article className="stat-card">
              <span className="stat-icon green"><ShieldCheck size={18} /></span>
              <p>Low-risk URLs</p>
              <strong>{counts.safe}</strong>
              <span className="stat-note">No immediate indicators found</span>
            </article>
            <article className="stat-card">
              <span className="stat-icon red"><ShieldAlert size={18} /></span>
              <p>Threats flagged</p>
              <strong>{counts.threats}</strong>
              <span className="stat-note">Suspicious or malicious results</span>
            </article>
            <article className="stat-card">
              <span className="stat-icon amber"><Activity size={18} /></span>
              <p>Average risk score</p>
              <strong>{counts.averageRisk === null ? '—' : `${counts.averageRisk}%`}</strong>
              <span className="stat-note">{counts.scoredCount} URL{counts.scoredCount === 1 ? '' : 's'} assessed</span>
            </article>
          </section>

          <section className="overview-grid" id="analytics">
            <article className="panel risk-panel">
              <div className="panel-heading">
                <div>
                  <p className="eyebrow">RISK OVERVIEW</p>
                  <h2>Scan breakdown</h2>
                </div>
                <span className="heading-icon"><BarChart3 size={18} /></span>
              </div>
              <p className="panel-subtitle">Results from {totalScans} scan{totalScans === 1 ? '' : 's'} saved in this browser.</p>
              <div className="breakdown-bar" aria-label={`${safePercent}% low risk, ${threatPercent}% flagged, ${unverifiedPercent}% unverified`}>
                <span className="bar-safe" style={{ width: `${safePercent}%` }} />
                <span className="bar-threat" style={{ width: `${threatPercent}%` }} />
                <span className="bar-unknown" style={{ width: `${unverifiedPercent}%` }} />
              </div>
              <div className="breakdown-legend">
                <span><i className="legend-dot safe-dot" />Low risk <strong>{counts.safe}</strong></span>
                <span><i className="legend-dot threat-dot" />Flagged <strong>{counts.threats}</strong></span>
                <span><i className="legend-dot unknown-dot" />Unverified <strong>{counts.unverified}</strong></span>
              </div>
              <p className="risk-disclaimer">A low risk score is not a guarantee that a website is safe.</p>
            </article>

            <article className="panel recent-panel">
              <div className="panel-heading">
                <div>
                  <p className="eyebrow">RECENT ACTIVITY</p>
                  <h2>Latest scans</h2>
                </div>
                <a className="text-link" href="#scan-history">View history <ChevronRight size={15} /></a>
              </div>
              {scans.length ? (
                <div className="recent-list">
                  {scans.slice(0, 3).map((scan) => {
                    const classification = getClassification(scan);
                    return (
                      <button className="recent-item" key={scan.id} onClick={() => openScan(scan)}>
                        <span className={`status-mini ${classification.toLowerCase()}`}>
                          {classification === 'Safe' ? <Check size={15} /> : classification === 'Unverified' ? <QrCode size={15} /> : <AlertTriangle size={15} />}
                        </span>
                        <span className="recent-detail">
                          <strong>{scan.url || scan.data || 'QR payload'}</strong>
                          <small>{formatDate(scan.scannedAt)}</small>
                        </span>
                        <span className={`status-pill ${classification.toLowerCase()}`}>{classification}</span>
                      </button>
                    );
                  })}
                </div>
              ) : (
                <div className="empty-recent">
                  <Clock3 size={22} />
                  <span>Your recent scans will appear here.</span>
                </div>
              )}
            </article>
          </section>

          <section className="scan-section" id="quick-scan">
            <div className="section-title">
              <div>
                <p className="eyebrow">QUICK SCAN</p>
                <h2>Check a QR code</h2>
                <p>Upload an image to decode the destination and assess URL risk.</p>
              </div>
              <span className="section-icon"><ScanLine size={20} /></span>
            </div>
            <div className="scan-grid">
              <ScannerComponent onScanComplete={handleScanComplete} />
              <ResultCard result={scanResult} />
            </div>
          </section>

          <section className="panel history-panel" id="scan-history">
            <div className="panel-heading history-heading">
              <div>
                <p className="eyebrow">YOUR WORKSPACE</p>
                <h2>Scan history</h2>
              </div>
              <label className="search-field">
                <span className="sr-only">Search scan history</span>
                <input
                  type="search"
                  placeholder="Search URLs or text"
                  value={searchQuery}
                  onChange={(event) => setSearchQuery(event.target.value)}
                />
              </label>
            </div>
            <div className="filter-row" aria-label="Filter scan history">
              {['All', 'Safe', 'Threats', 'Unverified'].map((filter) => (
                <button
                  className={`filter-button${activeFilter === filter ? ' selected' : ''}`}
                  key={filter}
                  onClick={() => setActiveFilter(filter)}
                >
                  {filter}
                </button>
              ))}
            </div>
            {visibleScans.length ? (
              <div className="table-scroll">
                <table className="history-table">
                  <thead>
                    <tr><th>Destination / QR content</th><th>Type</th><th>Result</th><th>Risk score</th><th>Scanned</th><th /></tr>
                  </thead>
                  <tbody>
                    {visibleScans.map((scan) => {
                      const classification = getClassification(scan);
                      const score = scan.url ? scan.riskAssessment?.risk_score : null;
                      return (
                        <tr key={scan.id}>
                          <td className="url-cell" title={scan.url || scan.data}>{scan.url || scan.data || 'QR payload'}</td>
                          <td>{scan.payloadType || 'Unknown'}</td>
                          <td><span className={`status-pill ${classification.toLowerCase()}`}>{classification}</span></td>
                          <td>{score === null || score === undefined ? '—' : `${score}%`}</td>
                          <td>{formatDate(scan.scannedAt)}</td>
                          <td><button className="view-button" onClick={() => openScan(scan)} aria-label="View scan details"><ChevronRight size={17} /></button></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="empty-history">
                <QrCode size={24} />
                <strong>{scans.length ? 'No matching scans' : 'No scans yet'}</strong>
                <span>{scans.length ? 'Try another filter or search term.' : 'Your scanned QR codes and their results will be saved here.'}</span>
                {!scans.length && <a className="text-link" href="#quick-scan">Start your first scan <ArrowRight size={15} /></a>}
              </div>
            )}
          </section>
          <footer className="page-footer">
            <span>QRDefender</span>
            <span>Check the destination before you open it.</span>
          </footer>
        </main>
      </div>
    </div>
  );
}

export default App;
