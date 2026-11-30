import { useState } from 'react';
import { emptyCounts } from '../lib/reportMapper';

export default function ReportHeader({
  report,
  activeTab,
  setActiveTab,
  onOpenAnalyze,
  onSelectCategoryFilter,
  selectedCategoryFilter,
  onExport,
}) {
  const [showExportMenu, setShowExportMenu] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);

  const counts = report?.counts || emptyCounts();
  const percentages = report?.percentages || emptyCounts();

  const copySha = () => {
    if (!report?.sha256) return;
    navigator.clipboard.writeText(report.sha256);
    setCopiedSha(true);
    setTimeout(() => setCopiedSha(false), 2000);
  };

  return (
    <header className="report-main-header">
      {/* Top Breadcrumb & Action Row */}
      <div className="report-top-bar">
        <div className="breadcrumb-nav">
          <span className="breadcrumb-crumb">Reports</span>
          <span className="breadcrumb-separator">/</span>
          <span className="breadcrumb-current">{report?.title || 'Report Overview'}</span>
        </div>

        <div className="report-top-actions">
          {/* Export Dropdown Button */}
          <div className="export-dropdown-wrapper">
            <button
              type="button"
              className="top-action-btn export-btn"
              onClick={() => setShowExportMenu(!showExportMenu)}
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                <polyline points="7 10 12 15 17 10" />
                <line x1="12" y1="15" x2="12" y2="3" />
              </svg>
              <span>Export</span>
              <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="6 9 12 15 18 9" />
              </svg>
            </button>

            {showExportMenu && (
              <div className="export-menu-popup">
                <button
                  type="button"
                  onClick={() => {
                    onExport('csv');
                    setShowExportMenu(false);
                  }}
                >
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                    <polyline points="14 2 14 8 20 8" />
                  </svg>
                  Export Normalized CSV
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onExport('json');
                    setShowExportMenu(false);
                  }}
                >
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <polyline points="16 18 22 12 16 6" />
                    <polyline points="8 6 2 12 8 18" />
                  </svg>
                  Export Structured JSON
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onExport('defanged');
                    setShowExportMenu(false);
                  }}
                >
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                  </svg>
                  Export Defanged TXT
                </button>
              </div>
            )}
          </div>

          {/* Analyze PDF Primary Pill Button */}
          <button
            type="button"
            className="top-action-btn analyze-pdf-btn"
            onClick={onOpenAnalyze}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
              <polyline points="17 8 12 3 7 8" />
              <line x1="12" y1="3" x2="12" y2="15" />
            </svg>
            <span>Analyze PDF</span>
          </button>
        </div>
      </div>

      {/* Main Report Title & Metadata */}
      <div className="report-title-section">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '0.4rem' }}>
          <h1 className="report-main-title" style={{ marginBottom: 0 }}>{report?.title || 'Report Overview'}</h1>
          {report?.isDemo ? (
            <span className="demo-provenance-pill" title="Preloaded forensic reference dataset for demonstration">
              Sample / Demo Dataset
            </span>
          ) : (
            <span className="live-provenance-pill" title="Extracted live from backend extraction pipeline">
              Verified Pipeline Analysis
            </span>
          )}
        </div>
        
        <div className="report-meta-line">
          <div className="meta-specs">
            <span>{report?.pageCount ?? 0} pages</span>
            <span className="dot-sep">•</span>
            <span>{report?.indicatorCount ?? 0} indicators</span>
            <span className="dot-sep">•</span>
            <span>{report?.refangedCount ?? 0} refanged</span>
            {report?.analyzedAt && (
              <>
                <span className="dot-sep">•</span>
                <span>Analyzed {report.analyzedAt}</span>
              </>
            )}
            {report?.analysisDuration && (
              <>
                <span className="dot-sep">•</span>
                <span>{report.analysisDuration}</span>
              </>
            )}
          </div>

          {(report?.sha256 || report?.sha256Short) && (
            <button
              type="button"
              className="sha-badge-btn"
              onClick={copySha}
              title={report?.sha256 ? `Click to copy full SHA-256:\n${report.sha256}` : 'SHA-256 digest'}
            >
              <span className="sha-lock-icon">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                  <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                </svg>
              </span>
              <span className="sha-label">SHA-256</span>
              <span className="sha-value">{copiedSha ? 'Copied full hash!' : report.sha256Short}</span>
            </button>
          )}
        </div>
      </div>

      {/* Indicator Breakdown Stat Cards */}
      <div className="indicator-stat-cards-grid">
        {/* IPv4 */}
        <div
          className={`stat-card ${selectedCategoryFilter === 'ipv4' ? 'active-filter' : ''}`}
          onClick={() => onSelectCategoryFilter?.(selectedCategoryFilter === 'ipv4' ? 'all' : 'ipv4')}
        >
          <div className="stat-card-header">
            <span className="stat-dot dot-ipv4" />
            <span className="stat-type-label">IPv4</span>
          </div>
          <div className="stat-values">
            <span className="stat-number">{counts.ipv4}</span>
            <span className="stat-percent">{percentages.ipv4}%</span>
          </div>
        </div>

        {/* Domain */}
        <div
          className={`stat-card ${selectedCategoryFilter === 'domain' ? 'active-filter' : ''}`}
          onClick={() => onSelectCategoryFilter?.(selectedCategoryFilter === 'domain' ? 'all' : 'domain')}
        >
          <div className="stat-card-header">
            <span className="stat-dot dot-domain" />
            <span className="stat-type-label">Domain</span>
          </div>
          <div className="stat-values">
            <span className="stat-number">{counts.domain}</span>
            <span className="stat-percent">{percentages.domain}%</span>
          </div>
        </div>

        {/* URL */}
        <div
          className={`stat-card ${selectedCategoryFilter === 'url' ? 'active-filter' : ''}`}
          onClick={() => onSelectCategoryFilter?.(selectedCategoryFilter === 'url' ? 'all' : 'url')}
        >
          <div className="stat-card-header">
            <span className="stat-dot dot-url" />
            <span className="stat-type-label">URL</span>
          </div>
          <div className="stat-values">
            <span className="stat-number">{counts.url}</span>
            <span className="stat-percent">{percentages.url}%</span>
          </div>
        </div>

        {/* MD5 */}
        <div
          className={`stat-card ${selectedCategoryFilter === 'md5' ? 'active-filter' : ''}`}
          onClick={() => onSelectCategoryFilter?.(selectedCategoryFilter === 'md5' ? 'all' : 'md5')}
        >
          <div className="stat-card-header">
            <span className="stat-dot dot-md5" />
            <span className="stat-type-label">MD5</span>
          </div>
          <div className="stat-values">
            <span className="stat-number">{counts.md5}</span>
            <span className="stat-percent">{percentages.md5}%</span>
          </div>
        </div>

        {/* SHA-1 */}
        <div
          className={`stat-card ${selectedCategoryFilter === 'sha1' ? 'active-filter' : ''}`}
          onClick={() => onSelectCategoryFilter?.(selectedCategoryFilter === 'sha1' ? 'all' : 'sha1')}
        >
          <div className="stat-card-header">
            <span className="stat-dot dot-sha1" />
            <span className="stat-type-label">SHA-1</span>
          </div>
          <div className="stat-values">
            <span className="stat-number">{counts.sha1}</span>
            <span className="stat-percent">{percentages.sha1}%</span>
          </div>
        </div>

        {/* SHA-256 */}
        <div
          className={`stat-card ${selectedCategoryFilter === 'sha256' ? 'active-filter' : ''}`}
          onClick={() => onSelectCategoryFilter?.(selectedCategoryFilter === 'sha256' ? 'all' : 'sha256')}
        >
          <div className="stat-card-header">
            <span className="stat-dot dot-sha256" />
            <span className="stat-type-label">SHA-256</span>
          </div>
          <div className="stat-values">
            <span className="stat-number">{counts.sha256}</span>
            <span className="stat-percent">{percentages.sha256}%</span>
          </div>
        </div>

        {/* CVE */}
        <div
          className={`stat-card ${selectedCategoryFilter === 'cve' ? 'active-filter' : ''}`}
          onClick={() => onSelectCategoryFilter?.(selectedCategoryFilter === 'cve' ? 'all' : 'cve')}
        >
          <div className="stat-card-header">
            <span className="stat-dot dot-cve" />
            <span className="stat-type-label">CVE</span>
          </div>
          <div className="stat-values">
            <span className="stat-number">{counts.cve}</span>
            <span className="stat-percent">{percentages.cve}%</span>
          </div>
        </div>
      </div>

      {/* Proportional Segmented Progress Bar */}
      <div className="segmented-distribution-bar">
        <div
          className="dist-segment seg-ipv4"
          style={{ width: `${percentages.ipv4}%` }}
          title={`IPv4: ${percentages.ipv4}% (${counts.ipv4})`}
        />
        <div
          className="dist-segment seg-domain"
          style={{ width: `${percentages.domain}%` }}
          title={`Domain: ${percentages.domain}% (${counts.domain})`}
        />
        <div
          className="dist-segment seg-url"
          style={{ width: `${percentages.url}%` }}
          title={`URL: ${percentages.url}% (${counts.url})`}
        />
        <div
          className="dist-segment seg-md5"
          style={{ width: `${percentages.md5}%` }}
          title={`MD5: ${percentages.md5}% (${counts.md5})`}
        />
        <div
          className="dist-segment seg-sha1"
          style={{ width: `${percentages.sha1}%` }}
          title={`SHA-1: ${percentages.sha1}% (${counts.sha1})`}
        />
        <div
          className="dist-segment seg-sha256"
          style={{ width: `${percentages.sha256}%` }}
          title={`SHA-256: ${percentages.sha256}% (${counts.sha256})`}
        />
        <div
          className="dist-segment seg-cve"
          style={{ width: `${percentages.cve}%` }}
          title={`CVE: ${percentages.cve}% (${counts.cve})`}
        />
      </div>

      {/* Tabs Navigation Bar */}
      <div className="report-tabs-bar">
        <button
          type="button"
          className={`tab-btn ${activeTab === 'indicators' ? 'active' : ''}`}
          onClick={() => setActiveTab('indicators')}
        >
          <span>Indicators</span>
          <span className="tab-badge">{report?.indicatorCount ?? 0}</span>
        </button>

        <button
          type="button"
          className={`tab-btn ${activeTab === 'attack' ? 'active' : ''}`}
          onClick={() => setActiveTab('attack')}
        >
          <span>ATT&CK mapping</span>
          <span className="tab-badge">{report?.attackMappings?.length ?? 0}</span>
        </button>

        <button
          type="button"
          className={`tab-btn ${activeTab === 'ai' ? 'active' : ''}`}
          onClick={() => setActiveTab('ai')}
        >
          <span>AI summary</span>
        </button>
      </div>
    </header>
  );
}
