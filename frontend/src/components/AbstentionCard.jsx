import React from 'react';

export default function AbstentionCard({ mapping, threshold }) {
  const score = mapping.similarity ?? mapping.score;
  const page = mapping.source_page ?? mapping.page;

  return (
    <article className="mapping-card mapping-card-abstained">
      <header className="mapping-card-header">
        <span className="abstain-badge">No confident mapping</span>
        {typeof score === 'number' && (
          <span className="abstain-score" title="Highest similarity found among the curated techniques">
            Best similarity {score.toFixed(2)}
            {typeof threshold === 'number' ? ` (threshold ${threshold.toFixed(2)})` : ''}
          </span>
        )}
      </header>
      <blockquote className="mapping-sentence">{mapping.sentence}</blockquote>
      {page ? <div className="mapping-meta">Page {page}</div> : null}
      <p className="abstain-note">
        The best match is below the confidence threshold, or this behavior may fall outside the
        curated technique set. No technique is shown, to avoid a misleading mapping.
      </p>
    </article>
  );
}