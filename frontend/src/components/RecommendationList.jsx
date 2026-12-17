import React, { useState } from 'react';

export default function RecommendationList({ recommendations = [], limit = 3 }) {
  const [showAll, setShowAll] = useState(false);

  if (recommendations.length === 0) {
    return <p className="recommendation-empty">No mitigations are listed for this technique.</p>;
  }

  const visible = showAll ? recommendations : recommendations.slice(0, limit);

  return (
    <div className="recommendation-list">
      <h4 className="recommendation-heading">{'Recommended mitigations (MITRE ATT&CK)'}</h4>
      <ul>
        {visible.map((item) => (
          <li key={item.mitigation_id} className="recommendation-item">
            <div className="recommendation-title">
              <a
                className="mitre-id"
                href={`https://attack.mitre.org/mitigations/${item.mitigation_id}/`}
                target="_blank"
                rel="noopener noreferrer"
              >
                {item.mitigation_id}
              </a>
              <span className="recommendation-name">{item.name}</span>
            </div>
            {(item.usage_description || item.description) && (
              <p className="recommendation-usage">
                {item.usage_description || item.description}
              </p>
            )}
          </li>
        ))}
      </ul>
      {recommendations.length > limit && (
        <button type="button" className="filter-btn" onClick={() => setShowAll((value) => !value)}>
          {showAll ? 'Show fewer' : `Show all (${recommendations.length})`}
        </button>
      )}
    </div>
  );
}