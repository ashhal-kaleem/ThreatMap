import React, { useState } from 'react';

export default function AISummaryView({ aiAnalysis, onRefresh }) {
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [refreshNotice, setRefreshNotice] = useState(null);

  const handleRefresh = async () => {
    setIsRefreshing(true);
    setRefreshNotice(null);
    try {
      if (onRefresh) {
        await onRefresh();
      } else {
        setRefreshNotice('Dynamic AI generation requires Gemini integration service (configured in backend/.env). Currently displaying verified baseline cache.');
      }
    } catch (err) {
      setRefreshNotice(err.message || 'AI service unavailable.');
    } finally {
      setIsRefreshing(false);
    }
  };

  if (!aiAnalysis) {
    return (
      <div className="ai-summary-view empty-ai-state">
        <p>No AI analysis cache available for this report.</p>
      </div>
    );
  }

  return (
    <div className="ai-summary-view">
      {/* Executive Threat Summary Card */}
      <div className="ai-card executive-card">
        <div className="ai-card-header">
          <div className="ai-card-title-group">
            <span className="ai-card-icon">🛡️</span>
            <h2 className="ai-card-title">Executive Threat Summary</h2>
          </div>
          <div className="ai-card-tags">
            {aiAnalysis.cached && <span className="cache-tag">Cached</span>}
            <span className="ai-gen-tag">✨ AI-generated</span>
          </div>
        </div>

        <div className="ai-card-body">
          {isRefreshing ? (
            <div className="shimmer-placeholder">
              <div className="shimmer-line line-1" />
              <div className="shimmer-line line-2" />
              <div className="shimmer-line line-3" />
            </div>
          ) : (
            <p className="executive-text">{aiAnalysis.executiveSummary}</p>
          )}
        </div>
      </div>

      {/* Supplementary Security Tips Card */}
      <div className="ai-card tips-card">
        <div className="ai-card-header">
          <div className="ai-card-title-group">
            <span className="ai-card-icon">💡</span>
            <h2 className="ai-card-title">Supplementary Security Tips</h2>
          </div>
          <div className="ai-card-tags">
            <span className="ai-gen-tag">✨ AI-generated</span>
          </div>
        </div>

        <div className="ai-card-body">
          {isRefreshing ? (
            <div className="shimmer-placeholder">
              <div className="shimmer-line line-1" />
              <div className="shimmer-line line-2" />
            </div>
          ) : (
            <ul className="security-tips-list">
              {aiAnalysis.securityTips?.map((tip, idx) => (
                <li key={idx} className="tip-bullet-item">
                  <span className="tip-bullet">›</span>
                  <span className="tip-text">{tip}</span>
                </li>
              ))}
            </ul>
          )}

          <div className="ai-disclaimer-box">
            <div className="disclaimer-icon">⚠️</div>
            <div className="disclaimer-text">
              <strong>Advisory Guidance:</strong> AI-generated security tips are supplementary synthesized recommendations and do not replace official MITRE ATT&CK mitigation requirements. Always verify report-specific claims against primary report text before taking action.
            </div>
          </div>

          {refreshNotice && (
            <div className="ai-notice-box" style={{ background: '#181b28', border: '1px solid #2e354e', borderRadius: '6px', padding: '0.65rem 0.85rem', marginBottom: '1rem', fontSize: '0.78rem', color: '#93c5fd' }}>
              ℹ️ {refreshNotice}
            </div>
          )}

          <div className="ai-footer-actions">
            <button
              type="button"
              className="refresh-ai-btn"
              onClick={handleRefresh}
              disabled={isRefreshing}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className={isRefreshing ? 'spin-anim' : ''}
              >
                <path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67" />
              </svg>
              <span>{isRefreshing ? 'Refreshing with Gemini...' : 'Refresh AI Analysis'}</span>
            </button>
            <span className="ai-prompt-version">Prompt {aiAnalysis.promptVersion || 'v1.4'} · Updated {aiAnalysis.lastUpdated}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
