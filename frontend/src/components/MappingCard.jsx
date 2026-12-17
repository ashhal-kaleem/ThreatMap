import React from 'react';
import ConfidenceBadge from './ConfidenceBadge';
import RecommendationList from './RecommendationList';

function techniqueUrl(techniqueId) {
  return `https://attack.mitre.org/techniques/${techniqueId.replace('.', '/')}/`;
}

export default function MappingCard({ mapping }) {
  const score = mapping.similarity ?? mapping.score;
  const page = mapping.source_page ?? mapping.page;
  const recommendations = mapping.recommendations ?? mapping.mitigations ?? [];

  return (
    <article className="mapping-card">
      <header className="mapping-card-header">
        <div className="mapping-technique">
          <a
            className="technique-id"
            href={techniqueUrl(mapping.technique_id)}
            target="_blank"
            rel="noopener noreferrer"
          >
            {mapping.technique_id}
          </a>
          <span className="technique-name">{mapping.technique_name}</span>
        </div>
        <ConfidenceBadge score={score} />
      </header>
      <blockquote className="mapping-sentence">{mapping.sentence}</blockquote>
      {page ? <div className="mapping-meta">Page {page}</div> : null}
      <RecommendationList recommendations={recommendations} />
    </article>
  );
}