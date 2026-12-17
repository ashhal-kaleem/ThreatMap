import React, { useRef, useState } from 'react';
import MappingList from './MappingList';

export default function MappingWorkspace() {
  const inputRef = useRef(null);
  const [status, setStatus] = useState('idle');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [dragging, setDragging] = useState(false);

  const analyze = async (file) => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.pdf')) {
      setError('Please choose a PDF file.');
      setStatus('error');
      return;
    }
    setStatus('loading');
    setError('');
    const body = new FormData();
    body.append('file', file);
    try {
      const response = await fetch('/reports/behavior-analysis', { method: 'POST', body });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof data.detail === 'string' ? data.detail : `Request failed (${response.status})`
        );
      }
      setResult(data);
      setStatus('done');
    } catch (err) {
      setError(err.message || 'Analysis failed.');
      setStatus('error');
    }
  };

  const reset = () => {
    setStatus('idle');
    setResult(null);
    setError('');
  };

  if (status === 'done' && result) {
    return (
      <div>
        <div className="report-summary-bar">
          <div className="report-meta-info">
            <h2>{result.file_name}</h2>
            <div className="report-meta-details">
              <span>{result.page_count} Pages</span>
              <span>{result.behavior_count} Behavior Sentences</span>
              <span>Threshold {result.threshold.toFixed(2)}</span>
            </div>
          </div>
          <div className="workspace-actions">
            <div className="summary-badges">
              <span className="stat-pill">
                MAPPED: <strong>{result.mapped_count}</strong>
              </span>
              <span className="stat-pill">
                NO CONFIDENT MAPPING: <strong>{result.abstained_count}</strong>
              </span>
            </div>
            <button type="button" className="filter-btn" onClick={reset}>
              Analyze Another Report
            </button>
          </div>
        </div>
        {result.behavior_count === 0 ? (
          <div className="empty-state">
            No attacker behavior sentences were detected in this report.
          </div>
        ) : (
          <>
            <p className="workspace-note">
              Similarity scores show how close a sentence is to a technique description. They are
              not probabilities.
            </p>
            <MappingList mappings={result.mappings} threshold={result.threshold} />
          </>
        )}
      </div>
    );
  }

  const loading = status === 'loading';

  return (
    <div
      className={`workspace-drop ${dragging ? 'dragging' : ''}`}
      onDragOver={(event) => {
        event.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(event) => {
        event.preventDefault();
        setDragging(false);
        analyze(event.dataTransfer.files[0]);
      }}
    >
      <h2 className="workspace-title">
        {loading ? 'Analyzing report...' : 'Drop Threat Report PDF Here'}
      </h2>
      <p className="workspace-hint">
        {loading
          ? 'Extracting behavior sentences and mapping them to MITRE ATT&CK. The first run loads the language model and can take a minute.'
          : 'Detects attacker behavior and maps it to a curated set of 39 MITRE ATT&CK techniques.'}
      </p>
      <button
        type="button"
        className="filter-btn active"
        disabled={loading}
        onClick={() => inputRef.current && inputRef.current.click()}
      >
        Browse Computer
      </button>
      <input
        ref={inputRef}
        type="file"
        accept="application/pdf"
        hidden
        onChange={(event) => {
          analyze(event.target.files[0]);
          event.target.value = '';
        }}
      />
      {status === 'error' && <div className="workspace-error">{error}</div>}
    </div>
  );
}