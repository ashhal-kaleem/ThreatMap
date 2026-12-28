import { describe, it, expect } from 'vitest';
import {
  cleanFileName,
  groupIndicators,
  reportFromListItem,
  reportFromResults,
} from '../lib/reportMapper';

describe('reportMapper', () => {
  it('strips 12-hex upload prefix from file names', () => {
    expect(cleanFileName('a1b2c3d4e5f6_cisa_advisory.pdf')).toBe('cisa_advisory.pdf');
    expect(cleanFileName('plain_report.pdf')).toBe('plain_report.pdf');
  });

  it('groups duplicate IOC occurrences across pages and derives alsoOnPage', () => {
    const grouped = groupIndicators([
      { type: 'ipv4', value: '1.2.3.4', raw_value: '1.2.3.4', refanged: false, source_page: 2, evidence: 'C2 1.2.3.4 on p2' },
      { type: 'ipv4', value: '1.2.3.4', raw_value: '1[.]2.3.4', refanged: true, source_page: 5, evidence: '1[.]2.3.4 seen again' },
      { type: 'cve', value: 'CVE-2024-0001', source_page: 2, evidence: 'Exploits CVE-2024-0001' },
    ]);

    expect(grouped).toHaveLength(2);
    expect(grouped[0]).toMatchObject({
      type: 'ipv4',
      value: '1.2.3.4',
      pages: '2, 5',
      hits: 2,
      sourcePage: 2,
      foundOn: 'Pages 2, 5',
      asWritten: '1[.]2.3.4',
      refanged: true,
    });
    expect(grouped[0].alsoOnPage).toEqual([{ type: 'cve', value: 'CVE-2024-0001' }]);
  });

  it('maps GET /reports/{id}/results without fabricating AI or ATT&CK data', () => {
    const report = reportFromResults({
      report_id: 'rep-1',
      file_name: '001122334455_sample.pdf',
      page_count: 4,
      status: 'complete',
      created_at: '2026-11-30T10:00:00',
      iocs: [
        { type: 'domain', value: 'evil.example', raw_value: 'evil[.]example', refanged: true, source_page: 1, evidence: 'beacon evil[.]example' },
      ],
    });

    expect(report.title).toBe('sample.pdf');
    expect(report.isDemo).toBe(false);
    expect(report.needsResultsFetch).toBe(false);
    expect(report.indicatorCount).toBe(1);
    expect(report.refangedCount).toBe(1);
    expect(report.indicators[0].asWritten).toBe('evil[.]example');
    expect(report.counts.domain).toBe(1);
    expect(report.percentages.domain).toBe(100);
    expect(report.attackMappings).toEqual([]);
    expect(report.aiAnalysis).toBeNull();
  });

  it('marks list items as needing results hydration', () => {
    const item = reportFromListItem({
      id: 'rep-2',
      file_name: 'aabbccddeeff_list.pdf',
      page_count: 3,
      status: 'complete',
      created_at: '2026-11-30T10:00:00',
      ioc_count: 7,
      refanged_count: 2,
    });

    expect(item.needsResultsFetch).toBe(true);
    expect(item.indicatorCount).toBe(7);
    expect(item.refangedCount).toBe(2);
    expect(item.indicators).toEqual([]);
  });
});
