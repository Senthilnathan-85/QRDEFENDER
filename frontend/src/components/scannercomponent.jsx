import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Camera, Upload, Loader2, Square } from 'lucide-react';
import axios from 'axios';
import jsQR from 'jsqr';

export default function ScannerComponent({ onScanComplete }) {
  const [loading, setLoading] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [errorMessage, setErrorMessage] = useState('');
  const [cameraActive, setCameraActive] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [cameraStatus, setCameraStatus] = useState('');
  const videoRef = useRef(null);
  const streamRef = useRef(null);

  useEffect(() => () => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
    }
  }, []);

  const scanImage = useCallback(async (file) => {
    if (!file) return;
    setSelectedFile(file);
    setLoading(true);
    const formData = new FormData();
    formData.append('file', file);

    try {
      const response = await axios.post('/api/scan', formData);
      if (response.data.success && Array.isArray(response.data.decoded) && response.data.decoded.length > 0) {
        const firstScan = response.data.results?.[0];
        onScanComplete({
          ...response.data.decoded[0],
          extraction: firstScan?.extraction || response.data.extraction || {},
          riskAssessment: firstScan?.risk_assessment || response.data.risk_assessment || {},
          scannedAt: new Date().toISOString(),
        });
        setErrorMessage('');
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
  }, [onScanComplete]);

  useEffect(() => {
    if (!cameraActive || !videoRef.current || !streamRef.current) return undefined;
    const video = videoRef.current;
    const stream = streamRef.current;
    let cancelled = false;
    let animationFrame = 0;
    let lastFallbackScan = 0;
    let detector;
    const fallbackCanvas = document.createElement('canvas');
    const fallbackContext = fallbackCanvas.getContext('2d', { willReadFrequently: true });
    video.srcObject = stream;

    async function detectQrCodes() {
      if (cancelled) return;
      if (video.readyState < HTMLMediaElement.HAVE_CURRENT_DATA) {
        animationFrame = window.requestAnimationFrame(detectQrCodes);
        return;
      }

      try {
        let qrCode;
        if (detector) {
          const detections = await detector.detect(video);
          qrCode = detections.find((detection) => detection.rawValue);
        } else if (fallbackContext && video.videoWidth && video.videoHeight) {
          const now = performance.now();
          if (now - lastFallbackScan >= 120) {
            lastFallbackScan = now;
            const scale = Math.min(1, 640 / video.videoWidth);
            fallbackCanvas.width = Math.round(video.videoWidth * scale);
            fallbackCanvas.height = Math.round(video.videoHeight * scale);
            fallbackContext.drawImage(video, 0, 0, fallbackCanvas.width, fallbackCanvas.height);
            const frame = fallbackContext.getImageData(0, 0, fallbackCanvas.width, fallbackCanvas.height);
            const result = jsQR(frame.data, frame.width, frame.height, { inversionAttempts: 'dontInvert' });
            if (result?.data) qrCode = result;
          }
        }

        if (qrCode) {
          cancelled = true;
          setCameraStatus('QR code detected. Assessing it now…');
          const canvas = document.createElement('canvas');
          canvas.width = video.videoWidth;
          canvas.height = video.videoHeight;
          const context = canvas.getContext('2d');
          if (!context || !canvas.width || !canvas.height) {
            setErrorMessage('Unable to capture the detected QR code.');
            return;
          }
          context.drawImage(video, 0, 0, canvas.width, canvas.height);
          const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
          if (!blob) {
            setErrorMessage('Unable to capture the detected QR code.');
            return;
          }
          stream.getTracks().forEach((track) => track.stop());
          streamRef.current = null;
          setCameraActive(false);
          await scanImage(new File([blob], `camera-${Date.now()}.png`, { type: 'image/png' }));
          return;
        }
      } catch {
        if (detector) {
          detector = null;
          setCameraStatus('Using compatible live QR scanning.');
        } else {
          cancelled = true;
          setCameraStatus('');
          setErrorMessage('Live QR detection failed. Capture a frame or upload an image instead.');
          return;
        }
      }
      animationFrame = window.requestAnimationFrame(detectQrCodes);
    }

    try {
      if ('BarcodeDetector' in window) {
        detector = new window.BarcodeDetector({ formats: ['qr_code'] });
      }
    } catch {
      detector = null;
    }
    if (!detector) {
      if (!fallbackContext) {
        setErrorMessage('Continuous QR scanning is unavailable. Upload an image containing a QR code instead.');
        return () => {
          cancelled = true;
        };
      }
      setCameraStatus('Using compatible live QR scanning.');
    }

    video.play()
      .then(detectQrCodes)
      .catch(() => {
        setErrorMessage('Unable to play the camera stream.');
      });

    return () => {
      cancelled = true;
      window.cancelAnimationFrame(animationFrame);
    };
  }, [cameraActive, scanImage]);

  function selectFile(file) {
    if (file) {
      setSelectedFile(file);
      setErrorMessage('');
      setCameraStatus('');
    }
  }

  const handleFileChange = (event) => {
    if (event.target.files && event.target.files[0]) {
      selectFile(event.target.files[0]);
    }
  };

  async function startCamera() {
    setErrorMessage('');
    if (!navigator.mediaDevices?.getUserMedia) {
      setErrorMessage('Live camera scanning is not supported by this browser.');
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false,
      });
      streamRef.current = stream;
      setCameraStatus('Point the camera at a QR code to scan it automatically.');
      setCameraActive(true);
    } catch (error) {
      setErrorMessage(error.name === 'NotAllowedError'
        ? 'Camera permission was denied. Allow camera access and try again.'
        : 'Unable to start the camera.');
    }
  }

  function stopCamera() {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    setCameraActive(false);
    setCameraStatus('');
  }

  async function captureCameraFrame() {
    if (!videoRef.current) return;
    const video = videoRef.current;
    const canvas = document.createElement('canvas');
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    const context = canvas.getContext('2d');
    if (!context) {
      setErrorMessage('Unable to capture a camera frame.');
      return;
    }
    context.drawImage(video, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
    if (!blob) {
      setErrorMessage('Unable to capture a camera frame.');
      return;
    }
    selectFile(new File([blob], `camera-${Date.now()}.png`, { type: 'image/png' }));
  }

  return (
    <div className="scanner-card">
      <div>
        <h3 className="card-title">QR code image</h3>
        <div
          className={`upload-area${dragActive ? ' drag-active' : ''}`}
          onDragEnter={(event) => {
            event.preventDefault();
            setDragActive(true);
          }}
          onDragOver={(event) => event.preventDefault()}
          onDragLeave={(event) => {
            event.preventDefault();
            if (event.currentTarget === event.target) setDragActive(false);
          }}
          onDrop={(event) => {
            event.preventDefault();
            setDragActive(false);
            selectFile(event.dataTransfer.files?.[0]);
          }}
        >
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
            <span className="upload-hint">PNG, JPG, WEBP up to 5MB or drag and drop</span>
          </label>
        </div>

        {cameraActive ? (
          <div className="camera-preview">
            <video ref={videoRef} muted playsInline aria-label="QR camera preview" />
            {cameraStatus && <p role="status">{cameraStatus}</p>}
            <button type="button" className="primary-button" onClick={captureCameraFrame}>
              <Camera size={17} /> Capture QR
            </button>
            <button type="button" className="primary-button" onClick={stopCamera}>
              <Square size={17} /> Stop camera
            </button>
          </div>
        ) : (
          <button type="button" className="primary-button" onClick={startCamera}>
            <Camera size={17} /> Use camera
          </button>
        )}
      </div>

      {errorMessage && (
        <p className="scan-error" role="alert">
          {errorMessage}
        </p>
      )}

      <div className="scanner-actions">
        <button
          type="button"
        onClick={() => scanImage(selectedFile)}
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
