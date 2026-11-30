import { useState, useEffect, useRef } from 'react';

export default function CommandPalette({
  isOpen,
  onClose,
  reports = [],
  onSelectReport,
  onSelectIndicator,
}) {
  const [query, setQuery] = useState('');
  const inputRef = useRef(null);

  useEffect(() => {
    if (isOpen) {
      setTimeout(() => inputRef.current?.focus(), 50);
    } else {
      setQuery('');
    }
  }, [isOpen]);

  // Keyboard shortcut ESC to close
  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const q = query.toLowerCase().trim();

  // Search reports
  const matchingReports = reports.filter(
    (r) => r.title.toLowerCase().includes(q) || (r.sha256 && r.sha256.toLowerCase().includes(q))
  );

  // Search indicators across active reports
  const allIndicators = [];
  reports.forEach((r) => {
    (r.indicators || []).forEach((ind) => {
      if (ind.value.toLowerCase().includes(q) || (ind.asWritten && ind.asWritten.toLowerCase().includes(q))) {
        allIndicators.push({ ...ind, reportTitle: r.title, reportId: r.id });
      }
    });
  });

  return (
    <div className="modal-backdrop search-palette-backdrop" onClick={onClose}>
      <div className="search-palette-card" onClick={(e) => e.stopPropagation()}>
        <div className="palette-input-row">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="11" cy="11" r="8" />
            <line x1="21" y1="21" x2="16.65" y2="16.65" />
          </svg>
          <input
            ref={inputRef}
            type="text"
            className="palette-search-input"
            placeholder="Search reports, indicators, hashes, or CVEs..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <kbd className="palette-esc-kbd">Esc</kbd>
        </div>

        <div className="palette-results-list">
          {matchingReports.length > 0 && (
            <div className="palette-group">
              <div className="palette-group-title">Reports</div>
              {matchingReports.slice(0, 5).map((r) => (
                <div
                  key={r.id}
                  className="palette-result-item"
                  onClick={() => {
                    onSelectReport(r.id);
                    onClose();
                  }}
                >
                  <span className="palette-item-icon">📄</span>
                  <div className="palette-item-info">
                    <span className="palette-item-title">{r.title}</span>
                    <span className="palette-item-sub">
                      {r.pageCount} pages · {r.indicatorCount} indicators · SHA-256: {r.sha256Short}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}

          {allIndicators.length > 0 && (
            <div className="palette-group">
              <div className="palette-group-title">Indicators</div>
              {allIndicators.slice(0, 8).map((ind, idx) => (
                <div
                  key={idx}
                  className="palette-result-item"
                  onClick={() => {
                    onSelectReport(ind.reportId);
                    onSelectIndicator?.(ind.id);
                    onClose();
                  }}
                >
                  <span className={`stat-dot dot-${ind.type.toLowerCase()}`} />
                  <div className="palette-item-info">
                    <div className="palette-item-title mono-val">{ind.value}</div>
                    <span className="palette-item-sub">
                      {ind.type.toUpperCase()} in {ind.reportTitle} · Page {ind.sourcePage}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}

          {matchingReports.length === 0 && allIndicators.length === 0 && (
            <div className="palette-empty-msg">
              No matching threat reports or indicators found for &ldquo;{query}&rdquo;.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
