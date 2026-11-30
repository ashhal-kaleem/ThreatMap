// Maps backend API payloads to the report objects the UI renders.
// Every value here comes from the backend; nothing is invented. Fields the
// backend does not provide (file hash, original defanged text, AI output, ATT&CK
// mappings) stay empty/null so the UI can say "not available" instead of faking them.

export const IOC_TYPES = ['ipv4', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve'];

const MAX_ALSO_ON_PAGE = 8;

export function emptyCounts() {
  return Object.fromEntries(IOC_TYPES.map((t) => [t, 0]));
}

export function buildCounts(summary = {}) {
  const counts = emptyCounts();
  for (const t of IOC_TYPES) counts[t] = Number(summary[t]) || 0;
  return counts;
}

export function buildPercentages(counts) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const pct = emptyCounts();
  if (!total) return pct;
  for (const [k, v] of Object.entries(counts)) pct[k] = Math.round((v / total) * 100);
  return pct;
}

/** Upload names are stored as "<12 hex>_<original name>"; show the original. */
export function cleanFileName(name = '') {
  return String(name).replace(/^[0-9a-f]{12}_/, '');
}

export function shortTitle(title, max = 24) {
  return title.length > max ? `${title.slice(0, max)}...` : title;
}

export function formatAnalyzedAt(iso) {
  if (!iso) return '';
  // The backend stores naive UTC timestamps; mark them as UTC before parsing.
  const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : `${iso}Z`);
  if (Number.isNaN(d.getTime())) return '';
  const date = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return `${date} - ${time}`;
}

/**
 * Group raw backend IOC rows (one per type/value/page) into one indicator per
 * unique type+value, with real page lists, hit counts and evidence snippets.
 */
export function groupIndicators(rawIocs = []) {
  const groups = new Map();
  for (const ioc of rawIocs) {
    const key = `${ioc.type}|${ioc.value}`;
    let g = groups.get(key);
    if (!g) {
      g = { type: ioc.type, value: ioc.value, hits: 0, pages: new Set(), evidence: [] };
      groups.set(key, g);
    }
    g.hits += 1;
    const page = ioc.source_page || 1;
    g.pages.add(page);
    g.evidence.push({ page, text: ioc.evidence || ioc.value });
  }

  const list = [...groups.values()].map((g, idx) => {
    const pages = [...g.pages].sort((a, b) => a - b);
    const multiPage = pages.length > 1;
    const firstPage = pages[0] ?? 1;
    return {
      id: `ioc-${idx}`,
      type: g.type,
      value: g.value,
      asWritten: null,
      refanged: false,
      pages: pages.join(', '),
      pageList: pages,
      sourcePage: firstPage,
      foundOn: multiPage ? `Pages ${pages.join(', ')}` : `Page ${firstPage}`,
      hits: g.hits,
      normalization: 'Canonical value stored by the extractor',
      method: 'Deterministic regex - not enriched',
      evidence: g.evidence[0]?.text || g.value,
      sourceLines: g.evidence.map((e, i) => ({
        lineNum: i + 1,
        text: multiPage ? `[p.${e.page}] ${e.text}` : e.text,
        isHighlighted: true,
      })),
      alsoOnPage: [],
    };
  });

  // Other indicators found on the same (first) page, derived from real data.
  const byPage = new Map();
  for (const ind of list) {
    for (const p of ind.pageList) {
      if (!byPage.has(p)) byPage.set(p, []);
      byPage.get(p).push(ind);
    }
  }
  for (const ind of list) {
    ind.alsoOnPage = (byPage.get(ind.sourcePage) || [])
      .filter((o) => o.id !== ind.id)
      .slice(0, MAX_ALSO_ON_PAGE)
      .map((o) => ({ type: o.type, value: o.value }));
  }
  return list;
}

/** Build a report from GET /reports/{id}/results. */
export function reportFromResults(data) {
  const title = cleanFileName(data.file_name);
  const indicators = groupIndicators(data.iocs || []);
  // Count unique indicators (not per-page rows) so cards match the table.
  const counts = emptyCounts();
  for (const ind of indicators) if (ind.type in counts) counts[ind.type] += 1;
  // Backend does not produce ATT&CK mappings yet; only pass through entries the view can render.
  const mappings = (Array.isArray(data.mappings) ? data.mappings : []).filter((m) => m && m.techniqueId);
  return {
    id: data.report_id,
    isDemo: false,
    needsResultsFetch: false,
    status: data.status,
    title,
    shortTitle: shortTitle(title),
    pageCount: data.page_count ?? null,
    indicatorCount: indicators.length,
    totalMatches: (data.iocs || []).length,
    refangedCount: 0,
    analyzedAt: formatAnalyzedAt(data.created_at),
    analysisDuration: 'Local DB',
    counts,
    percentages: buildPercentages(counts),
    indicators,
    attackMappings: mappings,
    abstentions: [],
    aiAnalysis: data.ai_analysis || null,
  };
}

/** Fallback when only GET /reports (list) data is available for a report. */
export function reportFromListItem(item) {
  const title = cleanFileName(item.file_name);
  return {
    id: item.id,
    isDemo: false,
    needsResultsFetch: true,
    status: item.status,
    title,
    shortTitle: shortTitle(title),
    pageCount: item.page_count ?? null,
    indicatorCount: item.ioc_count ?? 0,
    totalMatches: item.ioc_count ?? 0,
    refangedCount: 0,
    analyzedAt: formatAnalyzedAt(item.created_at),
    analysisDuration: 'Local DB',
    counts: emptyCounts(),
    percentages: emptyCounts(),
    indicators: [],
    attackMappings: [],
    abstentions: [],
    aiAnalysis: null,
  };
}
