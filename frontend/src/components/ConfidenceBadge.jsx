import React from 'react';

function similarityLevel(score) {
  if (score >= 0.55) return { key: 'strong', label: 'Strong match' };
  if (score >= 0.45) return { key: 'moderate', label: 'Moderate match' };
  return { key: 'weak', label: 'Weak match' };
}

export default function ConfidenceBadge({ score }) {
  if (typeof score !== 'number' || Number.isNaN(score)) return null;
  const level = similarityLevel(score);
  return (
    <span
      className={`confidence-badge confidence-${level.key}`}
      title="Cosine similarity between the sentence and the technique description. It is a similarity score, not a probability."
    >
      {level.label} ({score.toFixed(2)})
    </span>
  );
}