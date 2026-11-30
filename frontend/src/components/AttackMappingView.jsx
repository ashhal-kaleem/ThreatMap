import { useState } from 'react';

export default function AttackMappingView({ mappings = [], abstentions = [] }) {
  const [expandedMitigations, setExpandedMitigations] = useState({
    'T1059.001': true, // First expanded by default for showcase
  });

  const toggleMitigations = (id) => {
    setExpandedMitigations((prev) => ({
      ...prev,
      [id]: !prev[id],
    }));
  };

  const getConfidenceBadge = (confidence, score) => {
    const c = (confidence || '').toUpperCase();
    if (c === 'HIGH') {
      return (
        <span className="conf-badge conf-high">
          <span className="conf-dots">●●●●</span> HIGH ({score.toFixed(2)})
        </span>
      );
    }
    if (c === 'MED') {
      return (
        <span className="conf-badge conf-med">
          <span className="conf-dots">●●●○</span> MED ({score.toFixed(2)})
        </span>
      );
    }
    return (
      <span className="conf-badge conf-low">
        <span className="conf-dots">●●○○</span> LOW ({score.toFixed(2)})
      </span>
    );
  };

  return (
    <div className="attack-mapping-view">
      {/* Subheader with statistics */}
      <div className="attack-view-meta">
        <span className="meta-highlight">{mappings.length} techniques mapped</span>
        <span className="meta-sep">·</span>
        <span className="meta-abstain">{abstentions.length} abstentions recorded</span>
        <span className="meta-note">(strict threshold: 0.55 cosine similarity)</span>
      </div>

      <div className="mapping-cards-container">
        {mappings.length === 0 && abstentions.length === 0 && (
          <div className="empty-state">
            <p>No ATT&CK mappings available yet for this report.</p>
          </div>
        )}

        {/* Semantic Technique Mappings */}
        {mappings.map((item) => {
          const isExpanded = expandedMitigations[item.techniqueId];
          return (
            <div key={item.techniqueId} className="mapping-card">
              <div className="mapping-card-header">
                <div className="technique-id-line">
                  <span className="technique-id mono-val">{item.techniqueId}</span>
                  <span className="technique-sep">·</span>
                  <span className="technique-name">{item.techniqueName}</span>
                </div>
                <div className="technique-scores">
                  {getConfidenceBadge(item.confidence, item.score)}
                  <span className="ai-semantic-tag">AI Semantic</span>
                </div>
              </div>

              <div className="mapping-tactic-row">
                <span className="tactic-label">Tactic:</span>
                <span className="tactic-name">{item.tactic}</span>
                <span className="tactic-sep">·</span>
                <span className="tactic-page">Found on Page {item.sourcePage}</span>
              </div>

              {/* Evidence Sentence Quote */}
              <div className="mapping-evidence-box">
                <div className="evidence-header">Evidence Sentence (Page {item.sourcePage}):</div>
                <blockquote className="evidence-quote">
                  &ldquo;{item.evidenceSentence}&rdquo;
                </blockquote>
              </div>

              {/* Official MITRE ATT&CK Mitigations Accordion */}
              {item.mitigations && item.mitigations.length > 0 && (
                <div className="mitigations-section">
                  <button
                    type="button"
                    className="mitigations-toggle-btn"
                    onClick={() => toggleMitigations(item.techniqueId)}
                  >
                    <span className="mitigation-chevron">
                      {isExpanded ? '▾' : '▸'}
                    </span>
                    <span className="mitigation-heading">Recommended Mitigations</span>
                    <span className="mitigation-source-tag">From MITRE ATT&CK Mitigations</span>
                    <span className="official-pill">Official</span>
                  </button>

                  {isExpanded && (
                    <div className="mitigations-list">
                      {item.mitigations.map((m) => (
                        <div key={m.id} className="mitigation-item">
                          <div className="mitigation-item-header">
                            <span className="mitigation-id mono-val">{m.id}</span>
                            <span className="mitigation-name">· {m.name}</span>
                          </div>
                          <p className="mitigation-desc">{m.description}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}

        {/* Explicit Abstentions Cards */}
        {abstentions.map((item) => (
          <div key={item.id} className="mapping-card abstention-card">
            <div className="abstention-header">
              <div className="abstention-title">
                <span className="abstain-symbol">⊘</span>
                <span>No reliable ATT&CK mapping found</span>
              </div>
              <span className="abstain-page">Page {item.sourcePage}</span>
            </div>

            <div className="mapping-evidence-box">
              <div className="evidence-header">Evidence Sentence:</div>
              <blockquote className="evidence-quote">&ldquo;{item.sentence}&rdquo;</blockquote>
            </div>

            <div className="abstention-reason-row">
              <span className="reason-label">Reason:</span>
              <span className="reason-text">{item.reason}</span>
            </div>
            <div className="abstention-guardrail-note">
              (Abstention Guarantee: No false technique or official mitigations assigned)
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
