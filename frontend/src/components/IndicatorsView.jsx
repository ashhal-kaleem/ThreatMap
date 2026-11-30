import React, { useState, useMemo, useRef, useEffect } from 'react';
import IndicatorInspector from './IndicatorInspector';

export default function IndicatorsView({
  indicators = [],
  selectedCategory = 'all',
  onSelectCategory,
  onOpenPdfPage,
}) {
  const [activeFilter, setActiveFilter] = useState(selectedCategory || 'all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedIndicatorId, setSelectedIndicatorId] = useState(
    indicators.length > 4 ? indicators[4].id : (indicators[0]?.id || null) // Defaults to indicator #5 (Maui beacon URL) as shown in screenshot
  );
  const [copiedAll, setCopiedAll] = useState(false);
  const searchInputRef = useRef(null);

  // Sync category filter if changed from header cards
  useEffect(() => {
    if (selectedCategory) {
      setActiveFilter(selectedCategory);
    }
  }, [selectedCategory]);

  // Keyboard shortcut '/' to focus search
  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === '/' && document.activeElement !== searchInputRef.current && e.target.tagName !== 'INPUT') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const isHashType = (type) => ['md5', 'sha1', 'sha256'].includes((type || '').toLowerCase());

  // Filtered indicators based on category filter and search query
  const filteredList = useMemo(() => {
    return indicators.filter((item) => {
      const type = (item.type || '').toLowerCase();
      let matchesCategory = true;

      if (activeFilter === 'ipv4') matchesCategory = type === 'ipv4';
      else if (activeFilter === 'domain') matchesCategory = type === 'domain';
      else if (activeFilter === 'url') matchesCategory = type === 'url';
      else if (activeFilter === 'hash') matchesCategory = isHashType(type);
      else if (activeFilter === 'cve') matchesCategory = type === 'cve';

      if (!matchesCategory) return false;

      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase().trim();
        const inVal = (item.value || '').toLowerCase().includes(q);
        const inWritten = (item.asWritten || '').toLowerCase().includes(q);
        const inEvidence = (item.evidence || '').toLowerCase().includes(q);
        const inType = type.includes(q);
        const inPages = String(item.pages || item.sourcePage || '').includes(q);
        return inVal || inWritten || inEvidence || inType || inPages;
      }

      return true;
    });
  }, [indicators, activeFilter, searchQuery]);

  // Ensure an indicator is selected in filtered view
  useEffect(() => {
    if (filteredList.length > 0) {
      const exists = filteredList.some((item) => item.id === selectedIndicatorId);
      if (!exists) {
        setSelectedIndicatorId(filteredList[0].id);
      }
    }
  }, [filteredList, selectedIndicatorId]);

  const activeIndicator = useMemo(() => {
    return indicators.find((item) => item.id === selectedIndicatorId) || filteredList[0] || null;
  }, [indicators, selectedIndicatorId, filteredList]);

  const currentIndex = useMemo(() => {
    if (!activeIndicator) return 1;
    const idx = indicators.findIndex((item) => item.id === activeIndicator.id);
    return idx >= 0 ? idx + 1 : 1;
  }, [indicators, activeIndicator]);

  const handlePrev = () => {
    const idx = indicators.findIndex((item) => item.id === activeIndicator?.id);
    if (idx > 0) {
      setSelectedIndicatorId(indicators[idx - 1].id);
    }
  };

  const handleNext = () => {
    const idx = indicators.findIndex((item) => item.id === activeIndicator?.id);
    if (idx >= 0 && idx < indicators.length - 1) {
      setSelectedIndicatorId(indicators[idx + 1].id);
    }
  };

  const handleSelectByValue = (val) => {
    const found = indicators.find((item) => item.value === val);
    if (found) {
      setSelectedIndicatorId(found.id);
    }
  };

  const handleCopyFiltered = () => {
    const text = filteredList.map((item) => `${item.type.toUpperCase()}\t${item.value}`).join('\n');
    navigator.clipboard.writeText(text);
    setCopiedAll(true);
    setTimeout(() => setCopiedAll(false), 2000);
  };

  const handleDownloadFiltered = () => {
    const csvContent =
      'data:text/csv;charset=utf-8,' +
      ['Type,Value,Pages,Hits,Refanged,AsWritten']
        .concat(
          filteredList.map(
            (i) =>
              `"${i.type}","${i.value}","${i.pages || i.sourcePage}","${i.hits || 1}","${i.refanged ? 'true' : 'false'}","${i.asWritten || i.value}"`
          )
        )
        .join('\n');
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `threatmap_filtered_iocs_${activeFilter}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const getTypeDotClass = (type) => `dot-${(type || '').toLowerCase()}`;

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
    <div className="indicators-tab-view">
      {/* Sub-toolbar */}
      <div className="indicators-subtoolbar">
        {/* Category Filter Pills */}
        <div className="filter-pills-group">
          <button
            type="button"
            className={`filter-pill-btn ${activeFilter === 'all' ? 'active' : ''}`}
            onClick={() => {
              setActiveFilter('all');
              onSelectCategory?.('all');
            }}
          >
            All
          </button>
          <button
            type="button"
            className={`filter-pill-btn ${activeFilter === 'ipv4' ? 'active' : ''}`}
            onClick={() => {
              setActiveFilter('ipv4');
              onSelectCategory?.('ipv4');
            }}
          >
            IPv4
          </button>
          <button
            type="button"
            className={`filter-pill-btn ${activeFilter === 'domain' ? 'active' : ''}`}
            onClick={() => {
              setActiveFilter('domain');
              onSelectCategory?.('domain');
            }}
          >
            Domain
          </button>
          <button
            type="button"
            className={`filter-pill-btn ${activeFilter === 'url' ? 'active' : ''}`}
            onClick={() => {
              setActiveFilter('url');
              onSelectCategory?.('url');
            }}
          >
            URL
          </button>
          <button
            type="button"
            className={`filter-pill-btn ${activeFilter === 'hash' ? 'active' : ''}`}
            onClick={() => {
              setActiveFilter('hash');
              onSelectCategory?.('hash');
            }}
          >
            Hash
          </button>
          <button
            type="button"
            className={`filter-pill-btn ${activeFilter === 'cve' ? 'active' : ''}`}
            onClick={() => {
              setActiveFilter('cve');
              onSelectCategory?.('cve');
            }}
          >
            CVE
          </button>
        </div>

        {/* Search Input Box */}
        <div className="search-box-wrapper">
          <div className="search-box-inner">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            <input
              ref={searchInputRef}
              type="text"
              className="filter-search-input"
              placeholder="Filter indicators or evidence"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <span className="search-slash-badge">/</span>
          </div>
        </div>

        {/* Action Toolbar Icons */}
        <div className="subtoolbar-actions">
          <button
            type="button"
            className="subtool-btn"
            onClick={handleCopyFiltered}
            title={copiedAll ? 'Copied filtered list!' : 'Copy filtered IOCs to clipboard'}
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
              <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
            </svg>
          </button>

          <button
            type="button"
            className="subtool-btn"
            onClick={handleDownloadFiltered}
            title="Download filtered CSV"
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
              <polyline points="7 10 12 15 17 10" />
              <line x1="12" y1="15" x2="12" y2="3" />
            </svg>
          </button>
        </div>
      </div>

      {/* Main Two-Column Split Layout */}
      <div className="indicators-split-layout">
        {/* Left Column: IOC Table */}
        <div className="ioc-table-pane">
          <table className="threat-ioc-table">
            <thead>
              <tr>
                <th className="col-type">Type</th>
                <th className="col-value">Value</th>
                <th className="col-pages">Pages</th>
                <th className="col-hits">Hits</th>
              </tr>
            </thead>
            <tbody>
              {filteredList.length === 0 ? (
                <tr>
                  <td colSpan="4" className="empty-table-row">
                    No indicators match your filter criteria.
                  </td>
                </tr>
              ) : (
                filteredList.map((ioc) => {
                  const isSelected = ioc.id === selectedIndicatorId;
                  return (
                    <tr
                      key={ioc.id}
                      className={`ioc-row ${isSelected ? 'selected-row' : ''}`}
                      onClick={() => setSelectedIndicatorId(ioc.id)}
                    >
                      <td className="col-type">
                        <div className="type-cell-content">
                          <span className={`stat-dot ${getTypeDotClass(ioc.type)}`} />
                          <span className="type-text">{getTypeName(ioc.type)}</span>
                        </div>
                      </td>
                      <td className="col-value">
                        <div className="value-cell-content">
                          <span className="ioc-val mono-val" title={ioc.value}>
                            {ioc.displayValue || ioc.value}
                          </span>
                          {ioc.refanged && (
                            <span className="refanged-tag" title="Originally defanged in report (e.g. hxxp / [.])">
                              refanged
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="col-pages">
                        <span className="pages-text">
                          {ioc.pages || ioc.sourcePage || '3'}
                        </span>
                      </td>
                      <td className="col-hits">
                        <span className="hits-text">{ioc.hits || 1}</span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Right Column: Evidence / Provenance Inspector */}
        <div className="ioc-inspector-pane">
          <IndicatorInspector
            indicator={activeIndicator}
            currentIndex={currentIndex}
            totalCount={indicators.length}
            onPrev={handlePrev}
            onNext={handleNext}
            onSelectIndicatorByValue={handleSelectByValue}
            onOpenPdfPage={onOpenPdfPage}
          />
        </div>
      </div>
    </div>
  );
}
