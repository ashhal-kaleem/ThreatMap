import React from 'react';

export default function Sidebar({
  reports = [],
  activeReportId,
  onSelectReport,
  activeView,
  setActiveView,
  onOpenAnalyze,
  onOpenSearch,
  backendOnline,
}) {
  return (
    <aside className="app-sidebar">
      {/* Brand Header */}
      <div className="sidebar-brand-wrapper">
        <div className="sidebar-brand">
          <div className="brand-icon-hex">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 2L3 7v10l9 5 9-5V7l-9-5z" />
              <circle cx="12" cy="12" r="3" />
              <line x1="12" y1="9" x2="12" y2="9.01" />
            </svg>
          </div>
          <span className="brand-name">ThreatMap</span>
          <span className="brand-chevron">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <polyline points="6 9 12 15 18 9" />
            </svg>
          </span>
        </div>

        {/* Global Search Bar */}
        <button
          type="button"
          className="sidebar-search-btn"
          onClick={onOpenSearch}
          title="Search reports, indicators, or ATT&CK techniques (Ctrl+K)"
        >
          <div className="search-left">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            <span>Search</span>
          </div>
          <kbd className="search-kbd">Ctrl K</kbd>
        </button>
      </div>

      {/* Main Navigation Links */}
      <nav className="sidebar-nav">
        <button
          type="button"
          className={`nav-item ${activeView === 'reports' ? 'active' : ''}`}
          onClick={() => setActiveView('reports')}
        >
          <span className="nav-icon">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="3" width="7" height="7" rx="1.5" />
              <rect x="14" y="3" width="7" height="7" rx="1.5" />
              <rect x="14" y="14" width="7" height="7" rx="1.5" />
              <rect x="3" y="14" width="7" height="7" rx="1.5" />
            </svg>
          </span>
          <span className="nav-label">Reports</span>
        </button>

        <button
          type="button"
          className="nav-item"
          onClick={onOpenAnalyze}
        >
          <span className="nav-icon">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
              <polyline points="17 8 12 3 7 8" />
              <line x1="12" y1="3" x2="12" y2="15" />
            </svg>
          </span>
          <span className="nav-label">Analyze PDF</span>
        </button>

        <button
          type="button"
          className={`nav-item ${activeView === 'history' ? 'active' : ''}`}
          onClick={() => setActiveView('history')}
        >
          <span className="nav-icon">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="10" />
              <polyline points="12 6 12 12 16 14" />
            </svg>
          </span>
          <span className="nav-label">History</span>
        </button>

        <button
          type="button"
          className={`nav-item ${activeView === 'settings' ? 'active' : ''}`}
          onClick={() => setActiveView('settings')}
        >
          <span className="nav-icon">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="12" cy="12" r="3" />
              <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z" />
            </svg>
          </span>
          <span className="nav-label">Settings</span>
        </button>
      </nav>

      {/* Recent Reports Section */}
      <div className="sidebar-recent-section">
        <div className="recent-section-header">Recent</div>
        <div className="recent-reports-list">
          {reports.map((report) => {
            const isSelected = report.id === activeReportId;
            return (
              <button
                key={report.id}
                type="button"
                className={`recent-report-item ${isSelected ? 'active' : ''}`}
                onClick={() => {
                  onSelectReport(report.id);
                  setActiveView('reports');
                }}
              >
                <div className="recent-item-left">
                  <span className="doc-icon">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                      <polyline points="14 2 14 8 20 8" />
                      <line x1="16" y1="13" x2="8" y2="13" />
                      <line x1="16" y1="17" x2="8" y2="17" />
                      <polyline points="10 9 9 9 8 9" />
                    </svg>
                  </span>
                  <span className="recent-title" title={report.title}>
                    {report.shortTitle || report.title}
                  </span>
                  {report.isDemo && (
                    <span className="recent-demo-tag" title="Preloaded sample report">
                      DEMO
                    </span>
                  )}
                </div>
                <span className="recent-count-pill">
                  {report.indicatorCount ?? (report.indicators ? report.indicators.length : 0)}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* User Profile Footer */}
      <div className="sidebar-user-footer">
        <div className="user-avatar" title="Local Analyst Session">AS</div>
        <div className="user-details">
          <div className="user-name">Analyst Session</div>
          <div className="user-status">
            <span
              className="user-status-dot"
              style={{
                backgroundColor:
                  backendOnline === true
                    ? 'var(--color-green)'
                    : backendOnline === false
                    ? 'var(--color-yellow)'
                    : '#71788e',
                boxShadow:
                  backendOnline === true
                    ? '0 0 8px rgba(52, 211, 153, 0.6)'
                    : backendOnline === false
                    ? '0 0 6px rgba(245, 158, 11, 0.5)'
                    : 'none',
              }}
            />
            <span>
              {backendOnline === true
                ? 'API connected'
                : backendOnline === false
                ? 'API offline (Demo mode)'
                : 'Connecting to API...'}
            </span>
          </div>
        </div>
      </div>
    </aside>
  );
}
