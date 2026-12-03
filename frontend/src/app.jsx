import React, { Suspense, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BarChart3,
  Check,
  ChevronLeft,
  ChevronRight,
  Clock3,
  FileSpreadsheet,
  FileText,
  History,
  LayoutDashboard,
  Layers,
  Link2,
  QrCode,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import Navbar from './components/navbar.jsx';
import BatchScanner from './components/batchscanner.jsx';
import ManualUrlChecker from './components/manualurlchecker.jsx';
import ScannerComponent from './components/scannercomponent.jsx';
import ResultCard from './components/resultcard.jsx';
import './app.css';

const STORAGE_KEY = 'qrdefender-scan-history';
const HISTORY_PAGE_SIZE = 10;
const DashboardCharts = React.lazy(() => import('./components/dashboardcharts.jsx'));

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

function csvCell(value) {
  const text = String(value ?? '');
  const safeText = /^[\t\r\n ]*[=+\-@]/.test(text) ? `'${text}` : text;
  return `"${safeText.replace(/"/g, '""')}"`;
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character]);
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
  const [exportError, setExportError] = useState('');
  const [historyPage, setHistoryPage] = useState(1);

  useEffect(() => {
    let cancelled = false;
    async function loadServerHistory() {
      try {
        const response = await fetch('/api/history?limit=100');
        if (!response.ok) return;
        const payload = await response.json();
        if (cancelled || !payload.success || !Array.isArray(payload.records)) return;

        const serverRecords = payload.records.map((record, index) => ({
          id: `server-${record.timestamp || index}-${record.url || index}`,
          data: record.url,
          url: record.url,
          payloadType: 'URL',
          riskAssessment: {
            risk_score: record.risk_score,
            classification: record.classification,
            reasons: Array.isArray(record.reasons) ? record.reasons : [],
            recommendations: [],
          },
          scannedAt: record.timestamp,
          source: 'server',
        }));

        setScans((current) => {
          const keys = new Set(
            current.map((scan) => `${scan.url || scan.data}|${scan.scannedAt || ''}`)
          );
          const uniqueServerRecords = serverRecords.filter(
            (scan) => !keys.has(`${scan.url || scan.data}|${scan.scannedAt || ''}`)
          );
          return [...uniqueServerRecords, ...current].slice(0, 100);
        });
      } catch {
        // Browser history remains available when MongoDB is unavailable.
      }
    }
    loadServerHistory();
    return () => {
      cancelled = true;
    };
  }, []);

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
    const suspicious = scans.filter((scan) => getClassification(scan) === 'Suspicious').length;
    const malicious = scans.filter((scan) => getClassification(scan) === 'Malicious').length;
    const threats = suspicious + malicious;
    const unverified = scans.filter((scan) => getClassification(scan) === 'Unverified').length;
    const scoredScans = scans.filter((scan) => scan.url && Number.isFinite(Number(scan.riskAssessment?.risk_score)));
    const averageRisk = scoredScans.length
      ? Math.round(scoredScans.reduce((total, scan) => total + Number(scan.riskAssessment.risk_score), 0) / scoredScans.length)
      : null;

    return { safe, suspicious, malicious, threats, unverified, averageRisk, scoredCount: scoredScans.length };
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
  const historyPageCount = Math.max(1, Math.ceil(visibleScans.length / HISTORY_PAGE_SIZE));
  const currentHistoryPage = Math.min(historyPage, historyPageCount);
  const firstHistoryIndex = (currentHistoryPage - 1) * HISTORY_PAGE_SIZE;
  const paginatedScans = visibleScans.slice(
    firstHistoryIndex,
    firstHistoryIndex + HISTORY_PAGE_SIZE
  );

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
    setHistoryPage(1);
  }

  function navigateTo(section) {
    setActiveSection(section);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function openScan(scan) {
    setScanResult(scan);
    navigateTo('quick-scan');
  }

  function getExportValues(scan) {
    const riskAssessment = scan.riskAssessment || {};
    const score = scan.url ? riskAssessment.risk_score : null;
    const reasons = Array.isArray(riskAssessment.reasons)
      ? riskAssessment.reasons.join('; ')
      : '';
    return [
      scan.url || scan.data || 'QR payload',
      scan.payloadType || scan.type || 'Unknown',
      getClassification(scan),
      score === null || score === undefined ? '—' : `${score}%`,
      formatDate(scan.scannedAt),
      reasons,
    ];
  }

  function handleExportExcel() {
    setExportError('');
    try {
      const rows = [
        ['Destination / QR content', 'Type', 'Result', 'Risk score', 'Scanned', 'Assessment notes'],
        ...visibleScans.map(getExportValues),
      ];
      const csv = `\uFEFF${rows.map((row) => row.map(csvCell).join(',')).join('\r\n')}`;
      const fileUrl = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
      const link = document.createElement('a');
      link.href = fileUrl;
      link.download = `qrdefender-scan-history-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(fileUrl), 1000);
    } catch {
      setExportError('Could not export the scan history spreadsheet.');
    }
  }

  function handleExportPdf() {
    setExportError('');
    const printWindow = window.open('', '_blank');
    if (!printWindow) {
      setExportError('Allow pop-ups to create a PDF from the print dialog.');
      return;
    }

    const rows = visibleScans.map((scan) => {
      const values = getExportValues(scan);
      return `<tr>${values.map((value) => `<td>${escapeHtml(value)}</td>`).join('')}</tr>`;
    }).join('');
    const reportTitle = `QRDefender Scan History (${visibleScans.length} scans)`;

    printWindow.document.write(`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8">
          <title>${escapeHtml(reportTitle)}</title>
          <style>
            @page { size: landscape; margin: 14mm; }
            body { color: #202938; font: 12px Arial, sans-serif; }
            h1 { margin: 0 0 6px; font-size: 22px; }
            p { margin: 0 0 18px; color: #667085; }
            table { width: 100%; border-collapse: collapse; table-layout: fixed; }
            th, td { padding: 8px; border: 1px solid #d9e0e8; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
            th { background: #eff6ff; }
            tr { break-inside: avoid; }
          </style>
        </head>
        <body>
          <h1>${escapeHtml(reportTitle)}</h1>
          <p>Generated ${escapeHtml(new Date().toLocaleString())}</p>
          <table>
            <thead><tr><th>Destination / QR content</th><th>Type</th><th>Result</th><th>Risk score</th><th>Scanned</th><th>Assessment notes</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </body>
      </html>`);
    printWindow.document.close();
    window.setTimeout(() => {
      if (!printWindow.closed) {
        printWindow.focus();
        printWindow.print();
      }
    }, 300);
  }

  const totalScans = scans.length;
  const safePercent = totalScans ? Math.round((counts.safe / totalScans) * 100) : 0;
  const threatPercent = totalScans ? Math.round((counts.threats / totalScans) * 100) : 0;
  const unverifiedPercent = totalScans ? Math.round((counts.unverified / totalScans) * 100) : 0;
  const analyticsCategories = [
    { label: 'Safe', count: counts.safe, className: 'safe' },
    { label: 'Suspicious', count: counts.suspicious, className: 'suspicious' },
    { label: 'Malicious', count: counts.malicious, className: 'malicious' },
    { label: 'Unverified', count: counts.unverified, className: 'unverified' },
  ].map((category) => ({
    ...category,
    percentage: totalScans ? Math.round((category.count / totalScans) * 100) : 0,
  }));

  return (
    <div className={`app-shell${isDark ? ' theme-dark' : ''}`}>
      <aside className="sidebar">
        <button className="brand" type="button" onClick={() => navigateTo('overview')} aria-label="QRDefender dashboard">
          <span className="brand-mark"><ShieldCheck size={21} /></span>
          <span>QR<span>Defender</span></span>
        </button>

        <p className="sidebar-label">WORKSPACE</p>
        <nav className="side-nav" aria-label="Main navigation">
          <button type="button" className={`nav-link${activeSection === 'overview' ? ' active' : ''}`} aria-current={activeSection === 'overview' ? 'page' : undefined} onClick={() => navigateTo('overview')}><LayoutDashboard size={17} />Dashboard</button>
          <button type="button" className={`nav-link${activeSection === 'quick-scan' ? ' active' : ''}`} aria-current={activeSection === 'quick-scan' ? 'page' : undefined} onClick={() => navigateTo('quick-scan')}><ScanLine size={17} />Scan QR code</button>
          <button type="button" className={`nav-link${activeSection === 'batch-scan' ? ' active' : ''}`} aria-current={activeSection === 'batch-scan' ? 'page' : undefined} onClick={() => navigateTo('batch-scan')}><Layers size={17} />Batch scan</button>
          <button type="button" className={`nav-link${activeSection === 'url-check' ? ' active' : ''}`} aria-current={activeSection === 'url-check' ? 'page' : undefined} onClick={() => navigateTo('url-check')}><Link2 size={17} />Check URL</button>
          <button type="button" className={`nav-link${activeSection === 'scan-history' ? ' active' : ''}`} aria-current={activeSection === 'scan-history' ? 'page' : undefined} onClick={() => navigateTo('scan-history')}><History size={17} />Scan history</button>
          <button type="button" className={`nav-link${activeSection === 'analytics' ? ' active' : ''}`} aria-current={activeSection === 'analytics' ? 'page' : undefined} onClick={() => navigateTo('analytics')}><BarChart3 size={17} />Analytics</button>
        </nav>

        <p className="sidebar-version">QRDefender · Personal workspace</p>
      </aside>

      <div className="page-column">
        <main className="dashboard-main">
          <Navbar isDark={isDark} onToggleTheme={() => setIsDark((current) => !current)} />
          {storageWarning && (
            <div className="storage-warning" role="status">
              Scan history could not be read or saved in this browser. Current scans will remain visible until you leave this page.
            </div>
          )}

          {activeSection === 'overview' && <section className="welcome-panel" id="overview">
            <div>
              <p className="eyebrow">QR SECURITY WORKSPACE</p>
              <h1>Dashboard</h1>
              <p className="welcome-copy">A clear view of your QR scans, destinations, and detected risk.</p>
            </div>
            <button className="primary-button" type="button" onClick={() => navigateTo('quick-scan')}>Check a QR code <ArrowRight size={16} /></button>
          </section>}

          {activeSection === 'overview' && <section className="stats-grid" aria-label="Scan summary">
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
          </section>}

          {activeSection === 'analytics' && <>
            <section className="analytics-heading">
              <p className="eyebrow">YOUR SCAN DATA</p>
              <h1>Security analytics</h1>
              <p>Understand how your scanned QR destinations are being classified.</p>
            </section>
            <section className="stats-grid analytics-stats" aria-label="Analytics summary">
              <article className="stat-card">
                <span className="stat-icon blue"><QrCode size={18} /></span>
                <p>Total scans</p>
                <strong>{totalScans}</strong>
                <span className="stat-note">Saved in this browser</span>
              </article>
              <article className="stat-card">
                <span className="stat-icon green"><ShieldCheck size={18} /></span>
                <p>Safe</p>
                <strong>{counts.safe}</strong>
                <span className="stat-note">{safePercent}% of all scans</span>
              </article>
              <article className="stat-card">
                <span className="stat-icon amber"><AlertTriangle size={18} /></span>
                <p>Suspicious</p>
                <strong>{counts.suspicious}</strong>
                <span className="stat-note">Needs extra caution</span>
              </article>
              <article className="stat-card">
                <span className="stat-icon red"><ShieldAlert size={18} /></span>
                <p>Malicious</p>
                <strong>{counts.malicious}</strong>
                <span className="stat-note">Avoid opening these destinations</span>
              </article>
              <article className="stat-card">
                <span className="stat-icon amber"><Activity size={18} /></span>
                <p>Average risk</p>
                <strong>{counts.averageRisk === null ? '—' : `${counts.averageRisk}%`}</strong>
                <span className="stat-note">Across {counts.scoredCount} assessed URLs</span>
              </article>
            </section>
          </>}

          {(activeSection === 'overview' || activeSection === 'analytics') && <section className={`overview-grid${activeSection === 'analytics' ? ' analytics-grid' : ''}`} id="analytics">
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
              {activeSection === 'analytics' && (
                <div className="category-breakdown" aria-label="Detailed scan classification results">
                  {analyticsCategories.map((category) => (
                    <div className={`category-row ${category.className}`} key={category.label}>
                      <div className="category-label">
                        <span><i className="legend-dot" />{category.label}</span>
                        <strong>{category.count} <small>({category.percentage}%)</small></strong>
                      </div>
                      <div
                        className="category-track"
                        role="progressbar"
                        aria-label={`${category.label} scans`}
                        aria-valuemin="0"
                        aria-valuemax="100"
                        aria-valuenow={category.percentage}
                      >
                        <span style={{ width: `${category.percentage}%` }} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
              <p className="risk-disclaimer">A low risk score is not a guarantee that a website is safe.</p>
            </article>

            {activeSection === 'overview' && <article className="panel recent-panel">
              <div className="panel-heading">
                <div>
                  <p className="eyebrow">RECENT ACTIVITY</p>
                  <h2>Latest scans</h2>
                </div>
                <button className="text-link" type="button" onClick={() => navigateTo('scan-history')}>View history <ChevronRight size={15} /></button>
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
            </article>}
          </section>}

          {(activeSection === 'overview' || activeSection === 'analytics') && (
            <Suspense fallback={<p className="dashboard-chart-loading" role="status">Loading charts…</p>}>
              <DashboardCharts scans={scans} counts={counts} />
            </Suspense>
          )}

          {activeSection === 'url-check' && (
            <section className="url-check-page">
              <div className="analytics-heading">
                <p className="eyebrow">URL SECURITY</p>
                <h1>Check a URL</h1>
                <p>Enter a website address directly to assess its risk.</p>
              </div>
              <ManualUrlChecker
                onCheckComplete={(result) => handleScanComplete({
                  ...result,
                  extraction: { target_url: result.url, payload_type: 'URL' },
                })}
              />
            </section>
          )}

          {activeSection === 'batch-scan' && (
            <BatchScanner onScanComplete={handleScanComplete} />
          )}

          {activeSection === 'quick-scan' && <section className="scan-section" id="quick-scan">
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
          </section>}

          {activeSection === 'scan-history' && <section className="panel history-panel" id="scan-history">
            <div className="panel-heading history-heading">
              <div>
                <p className="eyebrow">YOUR WORKSPACE</p>
                <h2>Scan history</h2>
              </div>
              <div className="history-tools">
                <label className="search-field">
                  <span className="sr-only">Search scan history</span>
                  <input
                    type="search"
                    placeholder="Search URLs or text"
                    value={searchQuery}
                    onChange={(event) => {
                      setSearchQuery(event.target.value);
                      setHistoryPage(1);
                    }}
                  />
                </label>
                <div className="export-actions" aria-label="Export scan history">
                  <button
                    className="export-button"
                    type="button"
                    onClick={handleExportExcel}
                    disabled={!visibleScans.length}
                    title="Download an Excel-compatible CSV file"
                  >
                    <FileSpreadsheet size={15} />
                    <span>Export Excel</span>
                  </button>
                  <button
                    className="export-button"
                    type="button"
                    onClick={handleExportPdf}
                    disabled={!visibleScans.length}
                    title="Print or save the scan history as PDF"
                  >
                    <FileText size={15} />
                    <span>Export PDF</span>
                  </button>
                </div>
                {exportError && <p className="export-error" role="alert">{exportError}</p>}
              </div>
            </div>
            <div className="filter-row" aria-label="Filter scan history">
              {['All', 'Safe', 'Threats', 'Unverified'].map((filter) => (
                <button
                  className={`filter-button${activeFilter === filter ? ' selected' : ''}`}
                  key={filter}
                  onClick={() => {
                    setActiveFilter(filter);
                    setHistoryPage(1);
                  }}
                >
                  {filter}
                </button>
              ))}
            </div>
            {visibleScans.length ? (
              <>
                <div className="table-scroll">
                  <table className="history-table">
                    <thead>
                      <tr><th>Destination / QR content</th><th>Type</th><th>Result</th><th>Risk score</th><th>Scanned</th><th /></tr>
                    </thead>
                    <tbody>
                      {paginatedScans.map((scan) => {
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
                {visibleScans.length > HISTORY_PAGE_SIZE && (
                  <nav className="history-pagination" aria-label="Scan history pages">
                    <span>
                      Showing {firstHistoryIndex + 1}-{Math.min(firstHistoryIndex + HISTORY_PAGE_SIZE, visibleScans.length)} of {visibleScans.length}
                    </span>
                    <div className="pagination-controls">
                      <button
                        type="button"
                        className="pagination-button"
                        onClick={() => setHistoryPage((page) => Math.max(1, page - 1))}
                        disabled={currentHistoryPage === 1}
                        aria-label="Previous page"
                      >
                        <ChevronLeft size={15} />
                        <span>Previous</span>
                      </button>
                      <span className="pagination-page">Page {currentHistoryPage} of {historyPageCount}</span>
                      <button
                        type="button"
                        className="pagination-button"
                        onClick={() => setHistoryPage((page) => Math.min(historyPageCount, page + 1))}
                        disabled={currentHistoryPage === historyPageCount}
                        aria-label="Next page"
                      >
                        <span>Next</span>
                        <ChevronRight size={15} />
                      </button>
                    </div>
                  </nav>
                )}
              </>
            ) : (
              <div className="empty-history">
                <QrCode size={24} />
                <strong>{scans.length ? 'No matching scans' : 'No scans yet'}</strong>
                <span>{scans.length ? 'Try another filter or search term.' : 'Your scanned QR codes and their results will be saved here.'}</span>
                {!scans.length && <button className="text-link" type="button" onClick={() => navigateTo('quick-scan')}>Start your first scan <ArrowRight size={15} /></button>}
              </div>
            )}
          </section>}
          {activeSection === 'overview' && <footer className="page-footer">
            <span>QRDefender</span>
            <span>Check the destination before you open it.</span>
          </footer>}
        </main>
      </div>
    </div>
  );
}

export default App;
