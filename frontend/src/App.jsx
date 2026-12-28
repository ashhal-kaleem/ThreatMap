import { useState, useEffect } from 'react';
import Sidebar from './components/Sidebar';
import ReportHeader from './components/ReportHeader';
import IndicatorsView from './components/IndicatorsView';
import AttackMappingView from './components/AttackMappingView';
import AISummaryView from './components/AISummaryView';
import HistoryView from './components/HistoryView';
import SettingsView from './components/SettingsView';
import AnalyzeModal from './components/AnalyzeModal';
import CommandPalette from './components/CommandPalette';
import { INITIAL_REPORTS } from './data/reportsData';
import { DEFAULT_MAX_UPLOAD_MB, DEMO_MODE } from './config';
import { apiFetch } from './lib/api';
import { defang, downloadFile, toCSV } from './lib/iocs';
import { reportFromListItem, reportFromResults } from './lib/reportMapper';

export default function App() {
  // Start empty — populated from the live backend on mount.
  // Demo data only with VITE_DEMO_MODE=true; otherwise empty/error state.
  const [reports, setReports] = useState([]);
  const [activeReportId, setActiveReportId] = useState(null);
  const [activeView, setActiveView] = useState('reports');
  const [activeTab, setActiveTab] = useState('indicators');
  const [selectedCategoryFilter, setSelectedCategoryFilter] = useState('all');
  const [isAnalyzeOpen, setIsAnalyzeOpen] = useState(false);
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const [backendOnline, setBackendOnline] = useState(null);
  const [maxUploadMb, setMaxUploadMb] = useState(DEFAULT_MAX_UPLOAD_MB);
  const [pdfNotice, setPdfNotice] = useState(null);

  const handleOpenPdfPage = (pageNum) => {
    setPdfNotice(`Navigated to Page ${pageNum}. Verified source context is highlighted in the Source Evidence panel.`);
    setTimeout(() => { setPdfNotice(null); }, 4500);
  };

  const loadReportResults = async (id) => {
    try {
      const data = await apiFetch(`/reports/${id}/results`);
      const hydrated = reportFromResults(data);
      setReports((prev) => prev.map((r) => (r.id === id ? hydrated : r)));
    } catch (err) {
      console.error('Failed to load report results from backend:', err);
    }
  };

  // On mount: health-check the backend, then load real reports and hydrate the first one.
  // Backend unreachable: empty state (demo data only in DEMO_MODE).
  useEffect(() => {
    let cancelled = false;

    async function init() {
      try {
        const health = await apiFetch('/health');
        if (cancelled) return;
        setBackendOnline(true);
        if (health?.max_upload_mb) {
          setMaxUploadMb(Number(health.max_upload_mb));
        }

        const backendReports = await apiFetch('/reports');
        if (cancelled) return;

        if (Array.isArray(backendReports) && backendReports.length > 0) {
          const liveReports = backendReports.map(reportFromListItem);
          setReports(liveReports);
          setActiveReportId(liveReports[0].id);

          try {
            const firstResults = await apiFetch(`/reports/${liveReports[0].id}/results`);
            if (!cancelled) {
              const hydrated = reportFromResults(firstResults);
              setReports((prev) => prev.map((r) => (r.id === hydrated.id ? hydrated : r)));
            }
          } catch (err) {
            console.warn('Could not load initial report results:', err);
          }
        }
      } catch {
        if (cancelled) return;
        // Backend offline. Demo data only when explicitly enabled;
        // otherwise stay empty so sample IOCs are never mistaken for real.
        setBackendOnline(false);
        if (DEMO_MODE) {
          setReports(INITIAL_REPORTS);
          setActiveReportId(INITIAL_REPORTS[0].id);
        }
      }
    }

    init();
    return () => {
      cancelled = true;
    };
  }, []);

  // Ctrl+K — command palette
  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setIsSearchOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const activeReport = reports.find((r) => r.id === activeReportId) || reports[0] || null;

  const handleSelectReport = async (id) => {
    setActiveReportId(id);
    setActiveView('reports');
    const target = reports.find((r) => r.id === id);
    if (target && target.needsResultsFetch) {
      await loadReportResults(id);
    }
  };

  const handleUploadComplete = async (reportId) => {
    try {
      const data = await apiFetch(`/reports/${reportId}/results`);
      const newReport = reportFromResults(data);
      setReports((prev) => [newReport, ...prev.filter((r) => !r.isDemo && r.id !== newReport.id)]);
      setActiveReportId(newReport.id);
      setActiveView('reports');
      setActiveTab('indicators');
      setSelectedCategoryFilter('all');
    } catch (err) {
      console.error('Failed to load analyzed report results:', err);
    }
  };

  const handleDeleteReport = async (id) => {
    const target = reports.find((r) => r.id === id);
    if (target && !target.isDemo) {
      try {
        await apiFetch(`/reports/${id}`, { method: 'DELETE' });
      } catch (err) {
        console.error('Failed to delete report from backend:', err);
        return;
      }
    }
    setReports((prev) => {
      const next = prev.filter((r) => r.id !== id);
      if (activeReportId === id) {
        setActiveReportId(next[0]?.id ?? null);
      }
      return next;
    });
  };

  const handleExport = (format) => {
    if (!activeReport) return;
    const titleSlug = activeReport.title.toLowerCase().replace(/[^a-z0-9]+/g, '_');
    const indicators = activeReport.indicators || [];
    if (format === 'csv') {
      const rows = indicators.map((i) => ({
        type: i.type,
        value: i.value,
        source_page: i.pages || i.sourcePage,
        evidence: i.evidence || i.sourceLines?.[0]?.text || '',
      }));
      downloadFile(`${titleSlug}_iocs.csv`, toCSV(rows), 'text/csv;charset=utf-8');
    } else if (format === 'json') {
      downloadFile(`${titleSlug}_report.json`, JSON.stringify(activeReport, null, 2), 'application/json');
    } else if (format === 'defanged') {
      const txt = indicators
        .map((i) => `${String(i.type || '').toUpperCase()}: ${i.asWritten || defang(i.value, i.type)}`)
        .join('\n');
      downloadFile(`${titleSlug}_defanged_indicators.txt`, txt, 'text/plain;charset=utf-8');
    }
  };

  return (
    <div className="threatmap-app-shell">
      <Sidebar
        reports={reports}
        activeReportId={activeReportId}
        onSelectReport={handleSelectReport}
        activeView={activeView}
        setActiveView={setActiveView}
        onOpenAnalyze={() => setIsAnalyzeOpen(true)}
        onOpenSearch={() => setIsSearchOpen(true)}
        backendOnline={backendOnline}
      />
      <main className="threatmap-main-content">
        {activeView === 'reports' && (
          <div className="report-workspace-container">
            {activeReport ? (
              <>
                <ReportHeader
                  report={activeReport}
                  activeTab={activeTab}
                  setActiveTab={setActiveTab}
                  onOpenAnalyze={() => setIsAnalyzeOpen(true)}
                  onSelectCategoryFilter={(cat) => setSelectedCategoryFilter(cat)}
                  selectedCategoryFilter={selectedCategoryFilter}
                  onExport={handleExport}
                />
                <div className="tab-content-area">
                  {activeTab === 'indicators' && (
                    <IndicatorsView
                      indicators={activeReport.indicators || []}
                      selectedCategory={selectedCategoryFilter}
                      onSelectCategory={setSelectedCategoryFilter}
                      onOpenPdfPage={handleOpenPdfPage}
                    />
                  )}
                  {activeTab === 'attack' && (
                    <AttackMappingView mappings={activeReport.attackMappings || []} abstentions={activeReport.abstentions || []} />
                  )}
                  {activeTab === 'ai' && (
                    <AISummaryView aiAnalysis={activeReport.aiAnalysis} />
                  )}
                </div>
              </>
            ) : (
              <div className="empty-state">
                <p>No reports yet. Upload a PDF to get started.</p>
                <button type="button" className="btn-primary" onClick={() => setIsAnalyzeOpen(true)}>
                  Upload PDF
                </button>
              </div>
            )}
          </div>
        )}
        {activeView === 'history' && (
          <HistoryView reports={reports} onSelectReport={handleSelectReport} onDeleteReport={handleDeleteReport} />
        )}
        {activeView === 'settings' && <SettingsView backendOnline={backendOnline} />}
      </main>
      <AnalyzeModal
        isOpen={isAnalyzeOpen}
        onClose={() => setIsAnalyzeOpen(false)}
        onUploadComplete={handleUploadComplete}
        maxUploadMb={maxUploadMb}
      />
      <CommandPalette isOpen={isSearchOpen} onClose={() => setIsSearchOpen(false)} reports={reports} onSelectReport={handleSelectReport} />
      {pdfNotice && (
        <div className="pdf-page-toast" role="status">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" strokeWidth="2">
            <circle cx="12" cy="12" r="10" /><line x1="12" y1="16" x2="12" y2="12" /><line x1="12" y1="8" x2="12.01" y2="8" />
          </svg>
          <span>{pdfNotice}</span>
          <button type="button" onClick={() => setPdfNotice(null)} className="toast-dismiss-btn" aria-label="Dismiss notification">×</button>
        </div>
      )}
    </div>
  );
}
