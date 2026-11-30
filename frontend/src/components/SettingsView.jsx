import React, { useState } from 'react';

export default function SettingsView({ backendOnline }) {
  const [similarityThreshold, setSimilarityThreshold] = useState(0.55);
  const [autoRefang, setAutoRefang] = useState(true);

  return (
    <div className="settings-page-view">
      <div className="settings-header">
        <h2>Intelligence Pipeline Settings</h2>
        <p className="settings-subtitle">Configure extraction parameters, backend connectivity, and MITRE mapping thresholds</p>
      </div>

      <div className="settings-cards-list">
        {/* Backend Connectivity */}
        <div className="settings-card">
          <div className="settings-card-header">
            <h3>API & Backend Health</h3>
            <span
              className="settings-status-pill"
              style={{
                backgroundColor: backendOnline ? 'rgba(52, 211, 153, 0.15)' : 'rgba(245, 158, 11, 0.15)',
                color: backendOnline ? 'var(--color-green)' : 'var(--color-yellow)',
                border: `1px solid ${backendOnline ? 'var(--color-green)' : 'var(--color-yellow)'}`,
              }}
            >
              {backendOnline ? '● FastAPI Server Online (Port 8000)' : '● Standalone In-Memory Mode'}
            </span>
          </div>
          <p className="settings-desc">
            ThreatMap uses FastAPI on <code>http://127.0.0.1:8000</code> with SQLite backend. When server is unreachable, high-fidelity caching and client-side extraction are automatically activated.
          </p>
        </div>

        {/* MITRE ATT&CK Threshold */}
        <div className="settings-card">
          <div className="settings-card-header">
            <h3>MITRE ATT&CK Semantic Similarity Threshold</h3>
            <span className="settings-val-badge mono-val">{similarityThreshold.toFixed(2)}</span>
          </div>
          <p className="settings-desc">
            Empirical cutoff for sentence-transformers cosine similarity. Sentences scoring below this threshold generate explicit abstentions and never receive unverified techniques or mitigations.
          </p>
          <input
            type="range"
            min="0.30"
            max="0.85"
            step="0.05"
            value={similarityThreshold}
            onChange={(e) => setSimilarityThreshold(parseFloat(e.target.value))}
            className="settings-slider"
          />
          <div className="slider-labels">
            <span>0.30 (Permissive)</span>
            <span>0.55 (Empirical Optimal)</span>
            <span>0.85 (Strict)</span>
          </div>
        </div>

        {/* Gemini AI Configuration */}
        <div className="settings-card">
          <div className="settings-card-header">
            <h3>Gemini AI Analysis Engine</h3>
            <span className="ai-gen-tag">✨ Model: Gemini 1.5 Pro</span>
          </div>
          <p className="settings-desc">
            Generates executive threat summaries and advisory security tips. All output is strictly tagged with AI provenance and verified against report text.
          </p>
          <div className="settings-secure-note" style={{ background: '#12151f', border: '1px solid #1f2538', borderRadius: '6px', padding: '0.75rem 1rem', fontSize: '0.8rem', color: '#8b92a7' }}>
            🔒 <strong>Secure Credential Policy:</strong> API keys are never stored in client-side bundles or browser storage. To enable dynamic Gemini analysis, set <code>GEMINI_API_KEY</code> in your private local <code>backend/.env</code> file.
          </div>
        </div>

        {/* Deterministic Refanging */}
        <div className="settings-card">
          <div className="settings-card-header">
            <h3>Automatic Indicator Refanging</h3>
            <label className="switch">
              <input
                type="checkbox"
                checked={autoRefang}
                onChange={(e) => setAutoRefang(e.target.checked)}
              />
              <span className="slider round" />
            </label>
          </div>
          <p className="settings-desc">
            Automatically refangs defanged artifacts (e.g. <code>hxxp</code> &rarr; <code>http</code>, <code>[.]</code> &rarr; <code>.</code>) while preserving the original verbatim text in the provenance record.
          </p>
        </div>
      </div>
    </div>
  );
}
