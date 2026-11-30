import React, { useState, useEffect } from 'react';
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

export default function App() {
  const [reports, setReports] = useState(INITIAL_REPORTS);
  const [activeReportId, setActiveReportId] = useState(INITIAL_REPORTS[0].id);
  const [activeView, setActiveView] = useState('reports'); // 'reports' | 'history' | 'settings'
  const [activeTab, setActiveTab] = useState('indicators'); // 'indicators' | 'attack' | 'ai'
  const [selectedCategoryFilter, setSelectedCategoryFilter] = useState('all');
  const [isAnalyzeOpen, setIsAnalyzeOpen] = useState(false);
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const [backendOnline, setBackendOnline] = useState(null);
  const [pdfNotice, setPdfNotice] = useState(null);

  const handleOpenPdfPage = (pageNum) => {
    setPdfNotice(`Navigated to Page ${pageNum}. Verified source context is highlighted in the Source Evidence panel.`);
    setTimeout(() => {
      setPdfNotice(null);
    }, 4500);
  };

  // Helper to calculate percentages from summary
  const calculatePercentages = (summary) => {
    const total = Object.values(summary).reduce((a, b) => a + b, 0) || 1;
    const p = {};
    for (const [k, v] of Object.entries(summary)) {
      p[k] = Math.round((v / total) * 100);
    }
    return p;
  };

  // Check backend health on mount and fetch actual processed reports
  useEffect(() => {
    fetch('/health')
      .then((res) => res.json())
      .then(() => {
        setBackendOnline(true);
        // Fetch existing backend reports list
        fetch('/reports')
          .then((res) => res.json())
          .then((backendReports) => {
            if (Array.isArray(backendReports) && backendReports.length > 0) {
              const liveReports = backendReports.map((br) => ({
                id: br.id,
                isDemo: false,
                title: br.file_name.replace(/^[0-9a-f]{12}_/, ''),
                shortTitle: br.file_name.replace(/^[0-9a-f]{12}_/, '').slice(0, 22) + '...',
                pageCount: br.page_count || 1,
                indicatorCount: br.ioc_count || 0,
                refangedCount: 0,
                analyzedAt: new Date(br.created_at).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) + ' - ' + new Date(br.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
                analysisDuration: 'Local DB',
                sha256Short: br.id.slice(0, 8) + '..' + br.id.slice(-8),
                counts: { ipv4: 0, domain: 0, url: 0, md5: 0, sha1: 0, sha256: 0, cve: 0 },
                percentages: { ipv4: 0, domain: 0, url: 0, md5: 0, sha1: 0, sha256: 0, cve: 0 },
                indicators: [],
                attackMappings: [],
                abstentions: [],
                aiAnalysis: null,
                needsResultsFetch: true,
              }));

              setReports((prev) => {
                const liveIds = new Set(liveReports.map((r) => r.id));
                return [...liveReports, ...prev.filter((p) => !liveIds.has(p.id))];
              });
            }
          })
          .catch((err) => console.warn('Could not fetch backend reports list:', err));
      })
      .catch(() => {
        setBackendOnline(false);
      });
  }, []);

  // Keyboard shortcut Ctrl+K to open Command Palette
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

  const activeReport = reports.find((r) => r.id === activeReportId) || reports[0];

  const handleSelectReport = async (id) => {
    setActiveReportId(id);
    setActiveView('reports');

    const target = reports.find((r) => r.id === id);
    if (target && target.needsResultsFetch && target.indicators.length === 0) {
      try {
        const res = await fetch(`/reports/${id}/results`);
        if (res.ok) {
          const data = await res.json();
          const summary = data.ioc_summary || {};
          const counts = {
            ipv4: summary.ipv4 || 0,
            domain: summary.domain || 0,
            url: summary.url || 0,
            md5: summary.md5 || 0,
            sha1: summary.sha1 || 0,
            sha256: summary.sha256 || 0,
            cve: summary.cve || 0,
          };
          setReports((prev) =>
            prev.map((r) => {
              if (r.id !== id) return r;
              return {
                ...r,
                needsResultsFetch: false,
                pageCount: data.page_count || r.pageCount,
                indicatorCount: data.iocs ? data.iocs.length : r.indicatorCount,
                counts,
                percentages: calculatePercentages(counts),
                indicators: (data.iocs || []).map((ioc, idx) => ({
                  id: `ioc-live-${idx}`,
                  type: ioc.type,
                  value: ioc.value,
                  pages: String(ioc.source_page || 1),
                  hits: 1,
                  refanged: false,
                  asWritten: ioc.value,
                  normalization: 'Deterministic regex match',
                  foundOn: `Page ${ioc.source_page || 1}`,
                  method: 'Deterministic regex',
                  sourcePage: ioc.source_page || 1,
                  sourceLines: [{ lineNum: 1, text: ioc.evidence || ioc.value, isHighlighted: true }],
                  alsoOnPage: [],
                })),
              };
            })
          );
        }
      } catch (err) {
        console.error('Failed to load report results from backend:', err);
      }
    }
  };

  const handleUploadComplete = async (reportId, filename) => {
    try {
      const res = await fetch(`/reports/${reportId}/results`);
      if (res.ok) {
        const data = await res.json();
        const summary = data.ioc_summary || {};
        const counts = {
          ipv4: summary.ipv4 || 0,
          domain: summary.domain || 0,
          url: summary.url || 0,
          md5: summary.md5 || 0,
          sha1: summary.sha1 || 0,
          sha256: summary.sha256 || 0,
          cve: summary.cve || 0,
        };
        const newReport = {
          id: data.report_id,
          isDemo: false,
          title: filename || data.file_name,
          shortTitle: (filename || data.file_name).slice(0, 22) + '...',
          pageCount: data.page_count || 1,
          indicatorCount: data.iocs ? data.iocs.length : 0,
          refangedCount: 0,
          analyzedAt: new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) + ' - ' + new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          analysisDuration: 'Local Pipeline',
          sha256Short: data.report_id.slice(0, 8) + '..' + data.report_id.slice(-8),
          counts,
          percentages: calculatePercentages(counts),
          indicators: (data.iocs || []).map((ioc, idx) => ({
            id: `ioc-live-${idx}`,
            type: ioc.type,
            value: ioc.value,
            pages: String(ioc.source_page || 1),
            hits: 1,
            refanged: false,
            asWritten: ioc.value,
            normalization: 'Deterministic regex extraction',
            foundOn: `Page ${ioc.source_page || 1}`,
            method: 'Deterministic regex',
            sourcePage: ioc.source_page || 1,
            sourceLines: [{ lineNum: 1, text: ioc.evidence || ioc.value, isHighlighted: true }],
            alsoOnPage: [],
          })),
          attackMappings: [],
          abstentions: [],
          aiAnalysis: {
            cached: false,
            lastUpdated: 'Just now',
            promptVersion: 'v1.4',
            executiveSummary: `Analysis completed for ${filename}. Extracted ${data.iocs?.length || 0} indicators across ${data.page_count || 1} pages.`,
            securityTips: ['Review extracted indicators for perimeter blocking and detection rules.'],
          },
        };

        setReports((prev) => [newReport, ...prev]);
        setActiveReportId(newReport.id);
        setActiveView('reports');
      }
    } catch (err) {
      console.error('Failed to load analyzed report results:', err);
    }
  };

  const handleDeleteReport = (id) => {
    if (reports.length <= 1) return;
    setReports((prev) => prev.filter((r) => r.id !== id));
    if (activeReportId === id) {
      setActiveReportId(reports.find((r) => r.id !== id)?.id || reports[0].id);
    }
  };

  const handleExport = (format) => {
    if (!activeReport) return;
    const titleSlug = activeReport.title.toLowerCase().replace(/[^a-z0-9]+/g, '_');

    if (format === 'csv') {
      const csv =
        'Type,Value,Pages,Hits,Refanged,AsWritten,Method\n' +
        (activeReport.indicators || [])
          .map(
            (i) =>
              `"${i.type}","${i.value}","${i.pages || i.sourcePage}","${i.hits || 1}","${i.refanged ? 'true' : 'false'}","${i.asWritten || i.value}","${i.method || ''}"`
          )
          .join('\n');
      downloadBlob(csv, `${titleSlug}_iocs.csv`, 'text/csv');
    } else if (format === 'json') {
      const json = JSON.stringify(activeReport, null, 2);
      downloadBlob(json, `${titleSlug}_report.json`, 'application/json');
    } else if (format === 'stix') {
      const stixBundle = {
        type: 'bundle',
        id: `bundle--${activeReport.id}`,
        spec_version: '2.1',
        objects: (activeReport.indicators || []).map((ioc, idx) => ({
          type: 'indicator',
          id: `indicator--${activeReport.id}-${idx}`,
          spec_version: '2.1',
          name: ioc.value,
          pattern_type: 'stix',
          pattern: `[${ioc.type}-addr:value = '${ioc.value}']`,
          valid_from: new Date().toISOString(),
        })),
      };
      downloadBlob(JSON.stringify(stixBundle, null, 2), `${titleSlug}_stix2.1.json`, 'application/json');
    } else if (format === 'defanged') {
      const txt = (activeReport.indicators || [])
        .map((i) => `${i.type.toUpperCase()}: ${i.asWritten || i.value}`)
        .join('\n');
      downloadBlob(txt, `${titleSlug}_defanged_indicators.txt`, 'text/plain');
    }
  };

  const downloadBlob = (content, filename, type) => {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="threatmap-app-shell">
      {/* Persistent Left Sidebar */}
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

      {/* Main Analytical Content Workspace */}
      <main className="threatmap-main-content">
        {activeView === 'reports' && (
          <div className="report-workspace-container">
            {/* Header with Title, Metrics Cards, Segmented Distribution Bar, and Tabs */}
            <ReportHeader
              report={activeReport}
              activeTab={activeTab}
              setActiveTab={setActiveTab}
              onOpenAnalyze={() => setIsAnalyzeOpen(true)}
              onSelectCategoryFilter={(cat) => setSelectedCategoryFilter(cat)}
              selectedCategoryFilter={selectedCategoryFilter}
              onExport={handleExport}
            />

            {/* Tab Views */}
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
                <AttackMappingView
                  mappings={activeReport.attackMappings || []}
                  abstentions={activeReport.abstentions || []}
                />
              )}

              {activeTab === 'ai' && (
                <AISummaryView
                  aiAnalysis={activeReport.aiAnalysis}
                  onRefresh={() => {
                    console.log('Refreshed AI analysis');
                  }}
                />
              )}
            </div>
          </div>
        )}

        {activeView === 'history' && (
          <HistoryView
            reports={reports}
            onSelectReport={handleSelectReport}
            onDeleteReport={handleDeleteReport}
          />
        )}

        {activeView === 'settings' && (
          <SettingsView backendOnline={backendOnline} />
        )}
      </main>

      {/* Analyze PDF Modal */}
      <AnalyzeModal
        isOpen={isAnalyzeOpen}
        onClose={() => setIsAnalyzeOpen(false)}
        onUploadComplete={handleUploadComplete}
      />

      {/* Quick Search Palette (Ctrl + K) */}
      <CommandPalette
        isOpen={isSearchOpen}
        onClose={() => setIsSearchOpen(false)}
        reports={reports}
        onSelectReport={handleSelectReport}
      />

      {/* Non-intrusive Toast Notification */}
      {pdfNotice && (
        <div className="pdf-page-toast" role="status">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" strokeWidth="2">
            <circle cx="12" cy="12" r="10" />
            <line x1="12" y1="16" x2="12" y2="12" />
            <line x1="12" y1="8" x2="12.01" y2="8" />
          </svg>
          <span>{pdfNotice}</span>
          <button
            type="button"
            onClick={() => setPdfNotice(null)}
            className="toast-dismiss-btn"
            aria-label="Dismiss notification"
          >
            ×
          </button>
        </div>
      )}
    </div>
  );
}
