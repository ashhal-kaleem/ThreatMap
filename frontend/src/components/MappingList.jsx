import React, { useMemo, useState } from 'react';
import MappingCard from './MappingCard';
import AbstentionCard from './AbstentionCard';

const FILTERS = [
  ['ALL', 'All'],
  ['MAPPED', 'Mapped'],
  ['ABSTAINED', 'No confident mapping'],
];

const isAbstained = (mapping) => mapping.abstained === true || !mapping.technique_id;

export default function MappingList({ mappings = [], threshold }) {
  const [filter, setFilter] = useState('ALL');

  const counts = useMemo(() => {
    const abstained = mappings.filter(isAbstained).length;
    return { ALL: mappings.length, MAPPED: mappings.length - abstained, ABSTAINED: abstained };
  }, [mappings]);

  const visible = useMemo(
    () =>
      mappings.filter((mapping) => {
        if (filter === 'MAPPED') return !isAbstained(mapping);
        if (filter === 'ABSTAINED') return isAbstained(mapping);
        return true;
      }),
    [mappings, filter]
  );

  return (
    <div className="mapping-section">
      <div className="mapping-toolbar">
        <div className="filter-group">
          {FILTERS.map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`filter-btn ${filter === key ? 'active' : ''}`}
              onClick={() => setFilter(key)}
            >
              {label} ({counts[key]})
            </button>
          ))}
        </div>
      </div>

      {visible.length === 0 ? (
        <div className="empty-state">No behavior sentences match this filter.</div>
      ) : (
        <div className="mapping-list">
          {visible.map((mapping, index) =>
            isAbstained(mapping) ? (
              <AbstentionCard key={index} mapping={mapping} threshold={threshold} />
            ) : (
              <MappingCard key={index} mapping={mapping} />
            )
          )}
        </div>
      )}
    </div>
  );
}