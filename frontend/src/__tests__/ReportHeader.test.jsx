import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import ReportHeader from '../components/ReportHeader';
import { emptyCounts } from '../lib/reportMapper';

afterEach(() => {
  cleanup();
});

describe('ReportHeader', () => {
  it('renders zero counts accurately without demo fallbacks and omits STIX export', () => {
    render(
      <ReportHeader
        report={{
          id: 'rep-empty',
          isDemo: false,
          title: 'empty.pdf',
          pageCount: 2,
          indicatorCount: 0,
          refangedCount: 0,
          counts: emptyCounts(),
          percentages: emptyCounts(),
          attackMappings: [],
        }}
        activeTab="indicators"
        setActiveTab={() => {}}
        onOpenAnalyze={() => {}}
        onExport={() => {}}
      />,
    );

    expect(screen.getByText('2 pages')).toBeTruthy();
    expect(screen.getByText('0 indicators')).toBeTruthy();
    expect(screen.getByText('0 refanged')).toBeTruthy();
    expect(screen.queryByText('40 indicators')).toBeNull();
    expect(screen.queryByText('14')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /export/i }));
    expect(screen.queryByText(/STIX/i)).toBeNull();
    expect(screen.getByText('Export Normalized CSV')).toBeTruthy();
  });
});
