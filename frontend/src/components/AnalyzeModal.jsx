import { useState, useRef } from 'react';
import { DEFAULT_MAX_UPLOAD_MB } from '../config';
import { apiFetch } from '../lib/api';
import { mapBehaviorResponse, saveBehavior } from '../lib/reportMapper';

const BYTES_PER_MB = 1024 * 1024;

const PIPELINE_STEPS = [
  'PDF Upload & Integrity Check',
  'Text Extraction (Page-by-page via PyMuPDF)',
  'Deterministic Regex IOC Extraction & Refanging',
  'ATT&CK Semantic Mapping & Mitigations',
  'Finalization & Complete',
];

export default function AnalyzeModal({
  isOpen,
  onClose,
  onUploadComplete,
  maxUploadMb = DEFAULT_MAX_UPLOAD_MB,
}) {
  const [dragActive, setDragActive] = useState(false);
  const [errorMessage, setErrorMessage] = useState(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [currentStepIndex, setCurrentStepIndex] = useState(0);
  const [selectedFileName, setSelectedFileName] = useState('');
  const fileInputRef = useRef(null);

  if (!isOpen) return null;

  const validateFile = (file) => {
    if (!file) return false;
    if (!file.name.toLowerCase().endsWith('.pdf')) {
      setErrorMessage('Invalid file type: ThreatMap accepts native text-based PDF reports only.');
      return false;
    }
    if (file.size > maxUploadMb * BYTES_PER_MB) {
      setErrorMessage(`File exceeds ${maxUploadMb}MB limit (${(file.size / BYTES_PER_MB).toFixed(1)}MB).`);
      return false;
    }
    if (file.size === 0) {
      setErrorMessage('Uploaded file is empty (0 bytes).');
      return false;
    }
    setErrorMessage(null);
    return true;
  };

  const processFile = async (file) => {
    if (!validateFile(file)) return;

    setSelectedFileName(file.name);
    setIsProcessing(true);
    setCurrentStepIndex(0); // Upload & Integrity Check
    setErrorMessage(null);

    const formData = new FormData();
    formData.append('file', file);

    try {
      const data = await apiFetch('/reports/upload', {
        method: 'POST',
        body: formData,
      });

      setCurrentStepIndex(1); // Text extraction + IOC pipeline
      // Upload is asynchronous: poll status until complete/failed (3 min cap).
      let status = data.status;
      for (let i = 0; status === 'processing' && i < 90; i += 1) {
        await new Promise((resolve) => { setTimeout(resolve, 2000); });
        const info = await apiFetch(`/reports/${data.report_id}/status`);
        status = info.status;
        if (status === 'failed') data.status = 'failed';
      }
      if (status === 'processing') {
        throw new Error('Analysis is taking longer than expected; check History shortly.');
      }

      // Extraction failure surfaces as an error, not a silent empty report
      if (data.status === 'failed') {
        const statusInfo = await apiFetch(`/reports/${data.report_id}/status`).catch(() => null);
        throw new Error(
          (statusInfo && statusInfo.error_msg) ||
            'The PDF was uploaded but text extraction failed. It may be scanned, encrypted, or corrupted.',
        );
      }

      // Step 4: ATT&CK semantic mapping. A failure here must not block the IOC results.
      setCurrentStepIndex(3);
      try {
        const bf = new FormData();
        bf.append('file', file);
        const behavior = await apiFetch('/reports/behavior-analysis', { method: 'POST', body: bf });
        saveBehavior(data.report_id, mapBehaviorResponse(behavior));
      } catch (behaviorErr) {
        console.warn('ATT&CK mapping failed:', behaviorErr);
      }

      setCurrentStepIndex(PIPELINE_STEPS.length - 1);
      setIsProcessing(false);
      await onUploadComplete?.(data.report_id, file.name);
      onClose();
    } catch (err) {
      setIsProcessing(false);
      setErrorMessage(
        err.message?.includes('Failed to fetch')
          ? 'Backend unavailable: The FastAPI extraction service is offline. Please start the backend service on port 8000.'
          : (err.message || 'Analysis pipeline failed.')
      );
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const onDragOver = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (!isProcessing) setDragActive(true);
  };

  const onDragLeave = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
  };

  const onDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (isProcessing) return;
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      processFile(e.dataTransfer.files[0]);
    }
  };

  const onFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      processFile(e.target.files[0]);
    }
  };

  return (
    <div className="modal-backdrop" onClick={!isProcessing ? onClose : undefined}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div className="modal-title-group">
            <span className="modal-header-icon">📄</span>
            <h3>Analyze Threat Report PDF</h3>
          </div>
          {!isProcessing && (
            <button type="button" className="modal-close-btn" onClick={onClose}>
              ✕
            </button>
          )}
        </div>

        <div className="modal-body">
          {!isProcessing ? (
            <div
              className={`modal-dropzone ${dragActive ? 'drag-active' : ''} ${errorMessage ? 'error' : ''}`}
              onDragOver={onDragOver}
              onDragLeave={onDragLeave}
              onDrop={onDrop}
              onClick={() => fileInputRef.current?.click()}
            >
              <input
                type="file"
                ref={fileInputRef}
                onChange={onFileChange}
                accept=".pdf,application/pdf"
                style={{ display: 'none' }}
              />

              <div className="dropzone-icon">
                <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                  <polyline points="17 8 12 3 7 8" />
                  <line x1="12" y1="3" x2="12" y2="15" />
                </svg>
              </div>

              <h4 className="dropzone-title">Drop PDF report here or click to browse</h4>
              <p className="dropzone-subtitle">
                Native text-based PDFs only · Maximum {maxUploadMb}MB · Subprocess PyMuPDF extraction
              </p>

              <button
                type="button"
                className="browse-files-btn"
                onClick={(e) => {
                  e.stopPropagation();
                  fileInputRef.current?.click();
                }}
              >
                Choose Local PDF
              </button>

              {errorMessage && (
                <div className="dropzone-error-msg">⚠️ {errorMessage}</div>
              )}
            </div>
          ) : (
            <div className="pipeline-stepper-view">
              <div className="stepper-header">
                <h4>Analyzing Report: <span className="mono-val">{selectedFileName}</span></h4>
                <span className="stepper-duration-est">Time depends on PDF size and first model load</span>
              </div>

              <div className="stepper-steps-list">
                {PIPELINE_STEPS.map((step, idx) => {
                  const isDone = idx < currentStepIndex;
                  const isCurrent = idx === currentStepIndex;
                  return (
                    <div
                      key={step}
                      className={`stepper-step-row ${isDone ? 'step-done' : ''} ${isCurrent ? 'step-current' : ''}`}
                    >
                      <div className="step-icon-col">
                        {isDone ? (
                          <span className="step-check">✓</span>
                        ) : isCurrent ? (
                          <span className="step-spinner" />
                        ) : (
                          <span className="step-pending-dot">○</span>
                        )}
                      </div>
                      <div className="step-label-col">
                        <span className="step-label">{idx + 1}. {step}</span>
                        {isCurrent && <span className="step-status-tag">Executing...</span>}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
