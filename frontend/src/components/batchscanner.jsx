import React, { useState } from 'react';
import { AlertTriangle, CheckCircle2, FileText, Loader2, Upload } from 'lucide-react';
import axios from 'axios';

const MAX_BATCH_ITEMS = 10;

function getErrorMessage(error) {
  return error.response?.data?.error || error.message || 'Unable to process this item.';
}

export default function BatchScanner({ onScanComplete }) {
  const [files, setFiles] = useState([]);
  const [urlText, setUrlText] = useState('');
  const [results, setResults] = useState([]);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState('');
  const [errorMessage, setErrorMessage] = useState('');

  const urls = urlText.split(/\r?\n/).map((url) => url.trim()).filter(Boolean);
  const inputCount = files.length + urls.length;

  async function handleSubmit(event) {
    event.preventDefault();
    setErrorMessage('');

    if (!inputCount) {
      setErrorMessage('Select QR images or enter at least one URL.');
      return;
    }
    if (inputCount > MAX_BATCH_ITEMS) {
      setErrorMessage(`A batch can contain at most ${MAX_BATCH_ITEMS} inputs.`);
      return;
    }

    setLoading(true);
    setResults([]);
    let completedInputs = 0;
    const totalInputs = inputCount;

    for (const file of files) {
      setProgress(`Scanning image ${completedInputs + 1} of ${totalInputs}: ${file.name}`);
      const formData = new FormData();
      formData.append('file', file);

      try {
        const response = await axios.post('http://localhost:5000/api/scan', formData);
        const scans = Array.isArray(response.data.results)
          ? response.data.results
          : [{
            data: response.data.decoded?.[0]?.data,
            type: response.data.decoded?.[0]?.type,
            extraction: response.data.extraction,
            risk_assessment: response.data.risk_assessment,
          }];

        if (!response.data.success || !scans.length) {
          throw new Error(response.data.error || 'No QR code data was returned.');
        }

        scans.forEach((scan) => {
          const record = {
            data: scan.data,
            url: scan.extraction?.target_url || null,
            extraction: scan.extraction || {},
            payloadType: scan.extraction?.payload_type || scan.type || 'Unknown',
            riskAssessment: scan.risk_assessment || {},
            scannedAt: new Date().toISOString(),
          };
          setResults((current) => [...current, {
            ...record,
            id: `${Date.now()}-${Math.random()}`,
            source: file.name,
            success: true,
          }]);
          onScanComplete(record);
        });
      } catch (error) {
        setResults((current) => [...current, {
          id: `${Date.now()}-${Math.random()}`,
          source: file.name,
          success: false,
          error: getErrorMessage(error),
        }]);
      }

      completedInputs += 1;
    }

    for (const url of urls) {
      setProgress(`Checking URL ${completedInputs + 1} of ${totalInputs}: ${url}`);
      try {
        const response = await axios.post('http://localhost:5000/api/assess-url', { url });
        if (!response.data.success || !response.data.risk_assessment) {
          throw new Error(response.data.error || 'No URL assessment was returned.');
        }

        const record = {
          data: response.data.url,
          url: response.data.url,
          extraction: { target_url: response.data.url, payload_type: 'URL' },
          payloadType: 'URL',
          riskAssessment: response.data.risk_assessment,
          scannedAt: new Date().toISOString(),
        };
        setResults((current) => [...current, {
          ...record,
          id: `${Date.now()}-${Math.random()}`,
          source: url,
          success: true,
        }]);
        onScanComplete(record);
      } catch (error) {
        setResults((current) => [...current, {
          id: `${Date.now()}-${Math.random()}`,
          source: url,
          success: false,
          error: getErrorMessage(error),
        }]);
      }

      completedInputs += 1;
    }

    setProgress(`Finished ${completedInputs} input${completedInputs === 1 ? '' : 's'}.`);
    setLoading(false);
  }

  return (
    <section className="batch-page">
      <div className="analytics-heading">
        <p className="eyebrow">MULTIPLE DESTINATIONS</p>
        <h1>Batch scan</h1>
        <p>Scan several QR images and URLs in one run. Each image can contain multiple QR codes.</p>
      </div>

      <form className="panel batch-form" onSubmit={handleSubmit}>
        <div className="batch-input-grid">
          <div className="batch-input-card">
            <label className="field-label" htmlFor="batch-qr-files">QR CODE IMAGES</label>
            <input
              id="batch-qr-files"
              className="batch-file-input"
              type="file"
              accept="image/png,image/jpeg,image/webp"
              multiple
              onChange={(event) => {
                setFiles(Array.from(event.target.files || []));
                setErrorMessage('');
              }}
            />
            <p className="batch-hint">
              {files.length ? `${files.length} image${files.length === 1 ? '' : 's'} selected` : 'Choose multiple PNG, JPG, or WEBP images.'}
            </p>
          </div>

          <div className="batch-input-card">
            <label className="field-label" htmlFor="batch-urls">URLS</label>
            <textarea
              id="batch-urls"
              className="batch-url-input"
              value={urlText}
              onChange={(event) => {
                setUrlText(event.target.value);
                setErrorMessage('');
              }}
              placeholder={'https://example.com\nhttps://another-example.com'}
              rows={4}
            />
            <p className="batch-hint">{urls.length} URL{urls.length === 1 ? '' : 's'} entered; use one URL per line.</p>
          </div>
        </div>

        <p className="batch-limit">Up to {MAX_BATCH_ITEMS} inputs per batch. A QR image counts as one input.</p>
        {errorMessage && <p className="scan-error" role="alert">{errorMessage}</p>}
        <div className="scanner-actions">
          <button className="primary-button batch-submit" type="submit" disabled={!inputCount || loading}>
            {loading ? <Loader2 className="animate-spin" size={17} /> : <Upload size={17} />}
            <span>{loading ? 'Scanning batch…' : `Scan ${inputCount || ''} item${inputCount === 1 ? '' : 's'}`}</span>
          </button>
        </div>
      </form>

      {(results.length > 0 || loading) && (
        <section className="panel batch-results" aria-live="polite">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">BATCH RESULTS</p>
              <h2>Assessment results</h2>
            </div>
            <span className="heading-icon"><FileText size={18} /></span>
          </div>
          {progress && <p className="batch-progress" role="status">{progress}</p>}
          {results.length > 0 && (
            <div className="batch-results-list">
              {results.map((result) => {
                const classification = result.success
                  ? result.url
                    ? result.riskAssessment?.classification || 'Unverified'
                    : 'Unverified'
                  : 'Failed';
                const riskScore = result.riskAssessment?.risk_score;
                return (
                  <article className="batch-result-row" key={result.id}>
                    <span className={`batch-result-icon ${result.success ? classification.toLowerCase() : 'failed'}`}>
                      {result.success ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
                    </span>
                    <div className="batch-result-content">
                      <strong>{result.url || result.data || result.source}</strong>
                      <small>{result.success ? result.source : result.error}</small>
                    </div>
                    <span className={`status-pill ${classification.toLowerCase()}`}>{classification}</span>
                    {riskScore !== undefined && <span className="batch-risk-score">{riskScore}%</span>}
                  </article>
                );
              })}
            </div>
          )}
        </section>
      )}
    </section>
  );
}
