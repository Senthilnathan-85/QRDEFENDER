import React, { useState } from 'react';
import { AlertTriangle, CheckCircle2, Link2, Loader2, Search } from 'lucide-react';
import axios from 'axios';

export default function ManualUrlChecker({ onCheckComplete }) {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');

  async function handleSubmit(event) {
    event.preventDefault();
    const submittedUrl = url.trim();
    if (!submittedUrl) return;

    setLoading(true);
    setErrorMessage('');
    try {
      const response = await axios.post('http://localhost:5000/api/assess-url', {
        url: submittedUrl,
      });
      if (!response.data.success || !response.data.risk_assessment) {
        setErrorMessage(response.data.error || 'The server did not return a URL assessment.');
        return;
      }

      const assessment = {
        data: response.data.url,
        url: response.data.url,
        payloadType: 'URL',
        source: 'manual-url',
        riskAssessment: response.data.risk_assessment,
        scannedAt: new Date().toISOString(),
      };
      setResult(assessment);
      onCheckComplete(assessment);
    } catch (error) {
      setErrorMessage(
        error.response?.data?.error
          || error.message
          || 'Unable to assess this URL.'
      );
    } finally {
      setLoading(false);
    }
  }

  const classification = result?.riskAssessment?.classification || 'Unverified';
  const riskScore = result?.riskAssessment?.risk_score;
  const reasons = Array.isArray(result?.riskAssessment?.reasons)
    ? result.riskAssessment.reasons
    : [];
  const recommendations = Array.isArray(result?.riskAssessment?.recommendations)
    ? result.riskAssessment.recommendations
    : [];

  return (
    <section className="panel manual-url-card">
      <div className="panel-heading manual-url-heading">
        <div>
          <p className="eyebrow">URL CHECKER</p>
          <h2>Assess a URL</h2>
        </div>
        <span className="heading-icon"><Link2 size={18} /></span>
      </div>
      <p className="manual-url-description">Check a website directly without scanning a QR image.</p>
      <form className="manual-url-form" onSubmit={handleSubmit}>
        <label className="field-label" htmlFor="manual-url-input">WEBSITE ADDRESS</label>
        <input
          id="manual-url-input"
          className="url-entry-input"
          type="text"
          inputMode="url"
          autoComplete="url"
          placeholder="https://example.com"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          maxLength={500}
          required
        />
        <button className="primary-button scan-button" type="submit" disabled={!url.trim() || loading}>
          {loading ? <Loader2 className="animate-spin" size={17} /> : <Search size={17} />}
          <span>{loading ? 'Checking URL…' : 'Check URL risk'}</span>
        </button>
      </form>
      {errorMessage && <p className="scan-error" role="alert">{errorMessage}</p>}

      {result ? (
        <div className={`manual-url-result ${classification.toLowerCase()}`} aria-live="polite">
          <div className="manual-url-result-heading">
            <span>{classification === 'Safe' ? <CheckCircle2 size={18} /> : <AlertTriangle size={18} />}</span>
            <strong>{classification}</strong>
            {riskScore !== undefined && Number.isFinite(Number(riskScore)) && (
              <b>{Number(riskScore)}% risk</b>
            )}
          </div>
          <p className="manual-url-result-address">{result.url}</p>
          {reasons.length > 0 && (
            <ul className="manual-url-reasons">
              {reasons.map((reason, index) => <li key={`${reason}-${index}`}>{reason}</li>)}
            </ul>
          )}
          {recommendations.length > 0 && (
            <p className="manual-url-recommendation">{recommendations[0]}</p>
          )}
        </div>
      ) : (
        <div className="manual-url-placeholder">
          <span><Link2 size={17} /></span>
          <p>Your URL risk assessment will appear here.</p>
        </div>
      )}
    </section>
  );
}
