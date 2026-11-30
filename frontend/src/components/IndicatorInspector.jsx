import { useState } from 'react';
import { defang } from '../lib/iocs';

export default function IndicatorInspector({
  indicator,
  currentIndex = 1,
  totalCount = 0,
  onPrev,
  onNext,
  onSelectIndicatorByValue,
  onOpenPdfPage,
}) {
  const [copiedValue, setCopiedValue] = useState(false);
  const [copiedDefanged, setCopiedDefanged] = useState(false);
  const [showSafeInspect, setShowSafeInspect] = useState(false);

  if (!indicator) {
    return (
      <div className="inspector-panel empty-inspector">
        <p>Select an indicator from the table to view its evidence, provenance, and source extraction context.</p>
      </div>
    );
  }

  const handleCopyValue = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(indicator.value);
        setCopiedValue(true);
        setTimeout(() => setCopiedValue(false), 2000);
      }
    } catch {
      // Clipboard API unavailable
    }
  };

  const handleCopyDefanged = async () => {
    const defanged = indicator.asWritten || defang(indicator.value, indicator.type);
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(defanged);
        setCopiedDefanged(true);
        setTimeout(() => setCopiedDefanged(false), 2000);
      }
    } catch {
      // Clipboard API unavailable
    }
  };

  const getTypeDotClass = (type) => {
    const t = (type || '').toLowerCase();
    return `dot-${t}`;
  };

  const getTypeName = (type) => {
    const t = (type || '').toLowerCase();
    if (t === 'ipv4') return 'IPv4';
    if (t === 'domain') return 'Domain';
    if (t === 'url') return 'URL';
    if (t === 'md5') return 'MD5';
    if (t === 'sha1') return 'SHA-1';
    if (t === 'sha256') return 'SHA-256';
    if (t === 'cve') return 'CVE';
    return type?.toUpperCase() || 'IOC';
  };

  return (
    <div className="inspector-panel">
      {/* Top Header Row */}
      <div className="inspector-header">
        <span className="inspector-tag-label">Indicator</span>
        <div className="inspector-counter-group">
          <span className="inspector-counter-text">
            {currentIndex} of {totalCount}
          </span>
          <div className="counter-nav-btns">
            <button
              type="button"
              className="counter-nav-btn"
              onClick={onPrev}
              disabled={currentIndex <= 1}
              title="Previous indicator"
            >
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="15 18 9 12 15 6" />
              </svg>
            </button>
            <button
              type="button"
              className="counter-nav-btn"
              onClick={onNext}
              disabled={currentIndex >= totalCount}
              title="Next indicator"
            >
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="9 18 15 12 9 6" />
              </svg>
            </button>
          </div>
        </div>
      </div>

      {/* Indicator Type Badge */}
      <div className="inspector-type-badge">
        <span className={`stat-dot ${getTypeDotClass(indicator.type)}`} />
        <span>{getTypeName(indicator.type)}</span>
      </div>

      {/* Indicator Value */}
      <div className="inspector-value-display">
        {indicator.value}
      </div>

      {/* Action Buttons */}
      <div className="inspector-actions">
        <button
          type="button"
          className="inspector-action-btn copy-main-btn"
          onClick={handleCopyValue}
        >
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
          </svg>
          <span>{copiedValue ? 'Copied!' : 'Copy'}</span>
        </button>

        <button
          type="button"
          className="inspector-action-btn copy-defanged-btn"
          onClick={handleCopyDefanged}
        >
          <span>{copiedDefanged ? 'Copied defanged!' : 'Copy defanged'}</span>
        </button>

        <button
          type="button"
          className={`inspector-action-btn ext-btn ${showSafeInspect ? 'active-inspect' : ''}`}
          title="Safe Inspection & Defanging Provenance"
          onClick={() => setShowSafeInspect(!showSafeInspect)}
        >
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
            <polyline points="15 3 21 3 21 9" />
            <line x1="10" y1="14" x2="21" y2="3" />
          </svg>
        </button>
      </div>

      {showSafeInspect && (
        <div className="safe-inspect-callout" style={{ background: '#171d2b', border: '1px solid #2e3a54', borderRadius: '6px', padding: '0.65rem 0.75rem', fontSize: '0.76rem', color: '#cbd5e1' }}>
          🛡️ <strong>Safe Inspection Policy:</strong> External network resolution and VirusTotal/Whois lookups are disabled in local analysis mode to prevent potential telemetry leakage to adversary infrastructure. Indicator is safely defanged.
        </div>
      )}

      {/* Metadata Provenance Properties */}
      <div className="inspector-meta-grid">
        <div className="meta-prop-row">
          <span className="prop-name">As written</span>
          <span className="prop-val mono-val">{indicator.asWritten || indicator.value}</span>
        </div>

        <div className="meta-prop-row">
          <span className="prop-name">Normalized</span>
          <span className="prop-val">{indicator.normalization || 'Standard regex normalization'}</span>
        </div>

        <div className="meta-prop-row">
          <span className="prop-name">Found on</span>
          <span className="prop-val">{indicator.foundOn || (indicator.sourcePage ? `Page ${indicator.sourcePage}` : '—')}</span>
        </div>

        <div className="meta-prop-row">
          <span className="prop-name">Method</span>
          <span className="prop-val">{indicator.method || 'Deterministic regex - not enriched'}</span>
        </div>
      </div>

      {/* Source Code Evidence Box */}
      <div className="source-evidence-wrapper">
        <div className="source-box-header">
          <div className="source-header-left">
            <span className="source-label">Source</span>
            <span className="source-page-tag">page {indicator.sourcePage ?? '—'}</span>
          </div>
          <button
            type="button"
            className="open-pdf-link"
            onClick={() => onOpenPdfPage?.(indicator.sourcePage ?? 1)}
          >
            Open in PDF
          </button>
        </div>

        <div className="source-code-editor">
          {indicator.sourceLines && indicator.sourceLines.length > 0 ? (
            indicator.sourceLines.map((line, idx) => (
              <div
                key={idx}
                className={`code-line-row ${line.isHighlighted ? 'highlighted-line' : ''}`}
              >
                <span className="line-num">{line.lineNum}</span>
                <span className="line-text">{line.text}</span>
              </div>
            ))
          ) : (
            <div className="code-line-row highlighted-line">
              <span className="line-num">1</span>
              <span className="line-text">{indicator.evidence || indicator.value}</span>
            </div>
          )}
        </div>
      </div>

      {/* Also On Page Section */}
      <div className="also-on-page-section">
        <div className="also-header">
          <span className="also-title">Also on page {indicator.sourcePage ?? '—'}</span>
          <span className="also-count">
            {indicator.alsoOnPage ? indicator.alsoOnPage.length : 0}
          </span>
        </div>

        <div className="also-items-list">
          {indicator.alsoOnPage && indicator.alsoOnPage.length > 0 ? (
            indicator.alsoOnPage.map((item, idx) => (
              <div
                key={idx}
                className="also-item-row"
                onClick={() => onSelectIndicatorByValue?.(item.value)}
                title="Click to view indicator details"
              >
                <div className="also-item-type">
                  <span className={`stat-dot ${getTypeDotClass(item.type)}`} />
                  <span className="also-type-name">{getTypeName(item.type)}</span>
                </div>
                <div className="also-item-val mono-val">{item.value}</div>
              </div>
            ))
          ) : (
            <div className="also-empty">No other indicators on this page.</div>
          )}
        </div>
      </div>
    </div>
  );
}
