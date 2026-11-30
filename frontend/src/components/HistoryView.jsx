
export default function HistoryView({ reports = [], onSelectReport, onDeleteReport }) {
  return (
    <div className="history-page-view">
      <div className="history-header">
        <div>
          <h2>Report Analysis History</h2>
          <p className="history-subtitle">
            Historical threat reports processed through ThreatMap extraction pipeline
          </p>
        </div>
      </div>

      <div className="history-table-card">
        <table className="history-table">
          <thead>
            <tr>
              <th>Report Title</th>
              <th>Pages</th>
              <th>Indicators</th>
              <th>Refanged</th>
              <th>Analyzed At</th>
              <th>SHA-256</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {reports.length === 0 ? (
              <tr>
                <td colSpan="7" className="empty-table-row">
                  No reports analyzed yet. Upload a PDF to get started.
                </td>
              </tr>
            ) : (
              reports.map((report) => (
                <tr key={report.id}>
                  <td>
                    <div className="history-title-cell">
                      <span className="history-doc-icon">📄</span>
                      <strong className="history-report-title">{report.title}</strong>
                    </div>
                  </td>
                  <td>{report.pageCount ?? '—'}</td>
                  <td>
                    <span className="history-count-badge">{report.indicatorCount ?? 0}</span>
                  </td>
                  <td>
                    <span className="history-refanged-badge">{report.refangedCount ?? 0}</span>
                  </td>
                  <td className="history-date-cell">{report.analyzedAt || '—'}</td>
                  <td className="mono-val history-sha-cell">{report.sha256Short || '—'}</td>
                  <td>
                    <div className="history-actions-row">
                      <button
                        type="button"
                        className="history-view-btn"
                        onClick={() => onSelectReport(report.id)}
                      >
                        View Report
                      </button>
                      {onDeleteReport && (
                        <button
                          type="button"
                          className="history-del-btn"
                          onClick={() => onDeleteReport(report.id)}
                          title="Delete report"
                        >
                          🗑️
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
