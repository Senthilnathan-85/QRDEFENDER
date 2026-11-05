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
        onScanComplete(response.data.decoded[0]);
      } else {
        setErrorMessage(response.data.error || 'The server did not return any decoded QR codes.');
      }
    } catch (error) {
      setErrorMessage(error.response?.data?.error || error.message || 'Failed to process QR code image.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="bg-slate-800 border border-slate-700 rounded-xl p-6 shadow flex flex-col justify-between">
      <div>
        <h2 className="text-lg font-semibold text-white mb-4">QR Code Input &amp; Scanning</h2>
        <div className="border-2 border-dashed border-slate-600 rounded-lg p-8 text-center hover:border-blue-500 transition-colors cursor-pointer bg-slate-900/50">
          <input
            type="file"
            id="qr-file"
            className="hidden"
            accept="image/png, image/jpeg, image/webp"
            onChange={handleFileChange}
          />
          <label htmlFor="qr-file" className="cursor-pointer flex flex-col items-center">
            <Upload className="h-10 w-10 text-blue-400 mb-2" />
            <span className="text-sm font-medium text-slate-200">
              {selectedFile ? selectedFile.name : 'Click to upload or drag & drop QR image'}
            </span>
            <span className="text-xs text-slate-500 mt-1">PNG, JPG, WEBP up to 5MB</span>
          </label>
        </div>
      </div>

      {errorMessage && (
        <p className="mt-4 text-sm text-red-400" role="alert">
          {errorMessage}
        </p>
      )}

      <div className="mt-6 flex gap-4">
        <button
          onClick={handleUploadAndScan}
          disabled={!selectedFile || loading}
          className="flex-1 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-medium py-2.5 px-4 rounded-lg transition-colors flex items-center justify-center space-x-2"
        >
          {loading && <Loader2 className="h-5 w-5 animate-spin" />}
          <span>{loading ? 'Decoding QR Code...' : 'Decode QR Code'}</span>
        </button>
      </div>
    </div>
  );
}
