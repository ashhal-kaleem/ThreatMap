import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import AnalyzeModal from '../components/AnalyzeModal';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const pdf = (size = 10) => new File([new Uint8Array(size)], 'report.pdf', { type: 'application/pdf' });

describe('AnalyzeModal', () => {
  it('surfaces backend extraction error when upload returns HTTP 201 with status failed', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(new Response(JSON.stringify({ report_id: 'r1', status: 'failed' }), { status: 201 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ status: 'failed', current_step: 'failed', error_msg: 'PDF contains no extractable text' }), {
          status: 200,
        }),
      );

    const onUploadComplete = vi.fn();
    const onClose = vi.fn();
    const { container } = render(
      <AnalyzeModal isOpen onClose={onClose} onUploadComplete={onUploadComplete} maxUploadMb={1} />,
    );

    const input = container.querySelector('input[type="file"]');
    fireEvent.change(input, { target: { files: [pdf()] } });

    await waitFor(() => expect(screen.getByText(/no extractable text/)).toBeTruthy());
    expect(onUploadComplete).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });
});
