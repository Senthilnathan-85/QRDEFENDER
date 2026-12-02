import React, { useState } from 'react';
import { Upload, Loader2 } from 'lucide-react';
import axios from 'axios';

export default function ScannerComponent({ onScanComplete }) {
  const [loading, setLoading] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [errorMessage, setErrorMessage] = useState('');

  const handleFileChange = (event) => {
    if (event.target.files && event.target.files[0]) {
      setSelectedFile(event.target.files[0]);
      setErrorMessage('');
    }
  };

  const handleUploadAndScan = async () => {
    if (!selectedFile) return;

    setLoading(true);
    const formData = new FormData();
    formData.append('file', selectedFile);

    try {
      const response = await axios.post('http://localhost:5000/api/scan', formData);

      if (response.data.success && Array.isArray(response.data.decoded) && response.data.decoded.length > 0) {
        onScanComplete({
          ...response.data.decoded[0],
          extraction: response.data.extraction || {},
          riskAssessment: response.data.risk_assessment || {},
          scannedAt: new Date().toISOString(),
        });
      } else {
        setErrorMessage(response.data.error || 'The server did not return any decoded QR codes.');
      }
    } catch (error) {
      const serverError = error.response?.data?.error;
      setErrorMessage(
        serverError === 'No QR code detected in the image.'
          ? 'No QR code found. Upload a clear image that contains a readable QR code.'
          : serverError || error.message || 'Failed to process QR code image.'
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="scanner-card">
      <div>
        <h3 className="card-title">QR code image</h3>
        <div className="upload-area">
          <input
            type="file"
            id="qr-file"
            className="visually-hidden"
            accept="image/png, image/jpeg, image/webp"
            onChange={handleFileChange}
          />
          <label htmlFor="qr-file" className="upload-label">
            <span className="upload-icon"><Upload size={23} /></span>
            <span className="upload-title">
              {selectedFile ? selectedFile.name : 'Click to upload a clear image containing a QR code'}
            </span>
            <span className="upload-hint">PNG, JPG, WEBP up to 5MB</span>
          </label>
        </div>
      </div>

      {errorMessage && (
        <p className="scan-error" role="alert">
          {errorMessage}
        </p>
      )}

      <div className="scanner-actions">
        <button
          type="button"
          onClick={handleUploadAndScan}
          disabled={!selectedFile || loading}
          className="primary-button scan-button"
        >
          {loading && <Loader2 className="h-5 w-5 animate-spin" />}
          <span>{loading ? 'Scanning QR code…' : 'Scan QR code'}</span>
        </button>
      </div>
    </div>
  );
}
