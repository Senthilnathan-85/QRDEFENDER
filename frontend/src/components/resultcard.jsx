import React from 'react';
import { AlertTriangle, CheckCircle2, CircleHelp, ShieldCheck } from 'lucide-react';

export default function ResultCard({ result, emptyMessage }) {
  if (!result) {
    return (
      <div className="result-card result-empty">
        <span className="result-empty-icon"><ShieldCheck size={25} /></span>
        <h3>Your scan result will appear here</h3>
        <p>{emptyMessage || 'Upload a QR image to decode its contents and review any URL risk indicators.'}</p>
      </div>
    );
  }

  const isUrl = Boolean(result.url);
  const isManualUrl = result.source === 'manual-url';
  const classification = isUrl
    ? result.riskAssessment?.classification || 'Unverified'
    : 'Unverified';
  const riskScore = isUrl && result.riskAssessment?.risk_score !== undefined
    ? Number(result.riskAssessment.risk_score)
    : null;
  const reasons = Array.isArray(result.riskAssessment?.reasons)
    ? result.riskAssessment.reasons
    : [];
  const recommendations = Array.isArray(result.riskAssessment?.recommendations)
    ? result.riskAssessment.recommendations
    : [];
  const statusIcon = classification === 'Safe'
    ? <CheckCircle2 size={20} />
    : classification === 'Unverified'
      ? <CircleHelp size={20} />
      : <AlertTriangle size={20} />;

  return (
    <div className="result-card">
      <div className="result-heading">
        <div>
          <p className="eyebrow">SCAN RESULT</p>
          <h3>{isManualUrl ? 'URL assessment' : 'QR code assessment'}</h3>
        </div>
        <span className={`result-status-icon ${classification.toLowerCase()}`}>{statusIcon}</span>
      </div>

      <div className={`assessment-banner ${classification.toLowerCase()}`}>
        <div>
          <strong>{classification === 'Safe' ? 'No immediate risk detected' : classification === 'Unverified' ? 'Destination not assessed' : `${classification} destination detected`}</strong>
          <span>{isUrl ? 'Based on the available URL checks' : 'This QR code does not contain a website URL'}</span>
        </div>
        {riskScore !== null && Number.isFinite(riskScore) && (
          <div className="risk-score"><strong>{riskScore}%</strong><span>risk</span></div>
        )}
      </div>

      <div className="result-field">
        <span className="field-label">{isManualUrl ? 'SUBMITTED URL' : 'DECODED CONTENT'}</span>
        <p className="decoded-content">{result.data || 'No content returned'}</p>
      </div>
      {isUrl && result.url !== result.data && (
        <div className="result-field">
          <span className="field-label">ASSESSED DESTINATION</span>
          <p className="decoded-content destination-content">{result.url}</p>
        </div>
      )}
      <div className="result-meta">
        <span><span className="field-label">TYPE</span><strong>{result.payloadType || result.type || 'Unknown'}</strong></span>
        <span><span className="field-label">SCANNED</span><strong>{result.scannedAt ? new Date(result.scannedAt).toLocaleTimeString() : 'Just now'}</strong></span>
      </div>

      {isUrl && reasons.length > 0 && (
        <div className="assessment-details">
          <span className="field-label">ASSESSMENT NOTES</span>
          <ul>{reasons.map((reason, index) => <li key={`${reason}-${index}`}>{reason}</li>)}</ul>
        </div>
      )}
      {!isUrl && (
        <p className="unverified-note">No website safety assessment was performed for this payload. Review the decoded content carefully.</p>
      )}
      {isUrl && recommendations.length > 0 && (
        <div className="recommendation-box">
          <strong>Recommended next step</strong>
          <p>{recommendations[0]}</p>
        </div>
      )}
      {isUrl && <p className="result-disclaimer">A low risk score is not a guarantee that a website is safe.</p>}
    </div>
  );
}
