QRDEFENDER
==========

QRDefender is a web application that detects and analyzes potentially
phishing URLs found in QR codes. It combines threat-reputation heuristics,
domain and URL pattern analysis, a machine-learning phishing classifier,
and a final weighted risk assessment.


FEATURES
========

- Scan one or more QR codes from PNG, JPG, JPEG, or WEBP images.
- Decode QR payloads with OpenCV.
- Detect URLs, Wi-Fi configurations, email addresses, phone numbers, and plain text.
- Normalize decoded URLs and follow redirects for up to five hops.
- Check direct URLs through the manual URL checker.
- Analyze threat reputation, domain age, brand impersonation, suspicious
  keywords, subdomains, IP addresses, HTTPS usage, and URL length.
- Calculate a final risk score from 0 to 100.
- Classify results as Safe, Suspicious, or Malicious.
- Store scan history in the browser and optionally in MongoDB.
- Migrate existing SQLite scan-history records into MongoDB at startup.
- Export the visible browser scan history to CSV or a printable PDF report.


PROJECT STRUCTURE
=================

backend/
  app.py                         Flask API and application startup
  modules/
    upload_module.py             Image validation and upload handling
    decoder_module.py            OpenCV QR-code decoding with optional PyZBar fallback
    url_extraction_module.py     Payload extraction and URL normalization
    reputation_module.py         Reputation cache and threat heuristics
    domain_analysis_module.py    WHOIS and URL/domain pattern analysis
    ml_module.py                 Lexical ML feature extraction and classifier
    risk_assessment_module.py    Combined risk score and classification
  requirements.txt               Python dependencies
  scan_history.db                Legacy SQLite scan history

frontend/
  src/                           React application source
  package.json                   Frontend dependencies and scripts

.env.example                     Example environment configuration
README.txt                       Project documentation


SYSTEM REQUIREMENTS
===================

- Windows
- Python 3.10 or newer
- Node.js and npm
- MongoDB Atlas or another MongoDB deployment (optional)
- Internet access for WHOIS/domain lookups and shortened URL resolution

PyZBar is an optional secondary QR decoder. On Windows, its Python package
requires the native ZBar library to be installed and discoverable by Python.
If ZBar is unavailable, OpenCV decoding continues to work and the PyZBar
fallback is skipped. The decoder registers the PyZBar package directory and
`pyzbar.libs` with Windows DLL search; if the DLLs are installed elsewhere,
set `PYZBAR_DLL_DIR` to their directory before starting the backend. Ensure
that both the ZBar DLL and its matching `libiconv.dll` dependency are present
in that directory (or in the PyZBar package directory).


BACKEND SETUP
=============

1. Open a terminal in the project root.

2. Create and activate a Python virtual environment:

   python -m venv .venv
   .venv\Scripts\activate

3. Install backend dependencies:

   pip install -r backend\requirements.txt

4. Create a root-level .env file:

   MONGODB_URI=your_mongodb_connection_string
   MONGODB_DATABASE=qrdefender
   FLASK_DEBUG=0

   Copy .env.example as a starting point, then replace the sample values
   with your own credentials. Do not commit the real connection string.
   MongoDB is optional. If MONGODB_URI is omitted, the API will still run
   and browser history will still work, but server-side history is disabled.

5. From the project root, start the Flask backend:

   python backend\app.py

   The API runs at http://localhost:5000. MongoDB uses PyMongo; if MongoDB
   is unavailable, scan history is stored in the backend SQLite database.


FRONTEND SETUP
==============

1. Open a second terminal in the project root.

2. Install frontend dependencies:

   cd frontend
   npm install

3. Start the Vite development server:

   npm run dev

4. Open the local URL printed by Vite, usually http://localhost:5173.

The frontend calls the backend directly at http://localhost:5000.


USING THE APPLICATION
=====================

QR IMAGE SCAN
-------------

1. Choose a PNG, JPG, JPEG, or WEBP image containing a QR code.
2. Images can be up to 5 MB.
3. Click "Scan QR code".
4. Review the detected payload, URL details, and risk classification.

The backend tries the original and grayscale image, then also applies median
denoising and adaptive thresholding to improve decoding of noisy or unevenly
lit images. Small images are additionally enlarged before decoding.

MANUAL URL CHECK
----------------

Enter an HTTP or HTTPS URL in the URL checker and submit it for analysis.
The application accepts up to 500 characters and normalizes URLs without a
scheme by adding https://.

HISTORY
-------

The React interface keeps up to 100 recent scans in browser local storage.
History can be filtered, searched, opened, exported to CSV, or printed as PDF.
Server-side history records QR image names and the original decoded payload.
MongoDB is used when configured; otherwise records are stored in SQLite.


BACKEND API
===========

GET /api/health

Returns API status and MongoDB state.

Example response fields:
  success
  status
  database


POST /api/scan

Accepts multipart form data with a file field named "file".
The file must be PNG, JPG, JPEG, or WEBP and no larger than 5 MB.

Returns decoded payloads and assessment details, including:
  decoded
  results
  extraction
  reputation
  domain_analysis
  ml_detection
  risk_assessment


POST /api/assess-url

Accepts a JSON body:

  {"url":"https://example.com"}

Returns:
  url
  reputation
  domain_analysis
  ml_detection
  risk_assessment


RISK ASSESSMENT
===============

The final score uses normalized threat-intelligence, ML, and heuristic
subscores, each from 0 to 100:

- Threat intelligence: 40% weight; 20 points per non-confirmed detection,
  capped at 100. A confirmed feed match immediately classifies the URL as
  Malicious regardless of the weighted score.
- ML phishing probability: 35% weight.
- Heuristics: 25% weight; 20 points per distinct indicator, capped at 100.

The weighted score is
`0.40 * threat_intelligence + 0.35 * ml_probability + 0.25 * heuristics`.

Classification thresholds:

- Malicious: confirmed feed match or score 71 through 100
- Suspicious: score 31 through 70
- Safe: score 0 through 30


IMPLEMENTATION NOTES
====================

- Reputation analysis checks the public OpenPhish and verified PhishTank
  feeds without API keys, and also applies local URL heuristics. OpenPhish
  is cached for six hours and PhishTank for 24 hours. VirusTotal and Google
  Safe Browsing remain optional and require their respective API keys.
- The ML model is trained from verified online phishing URLs in PhishTank and
  benign-domain candidates in the Tranco ranking. Rebuild it from the project
  root with `python backend\train_model.py`; this downloads the current public
  datasets and requires internet access. Tranco-ranked domains are treated as
  benign training examples, which is an approximation, not a guarantee.
- The generated model stores its dataset sources, sample counts, training
  timestamp, feature count, and random holdout balanced accuracy. That metric
  is not independent external validation. The model file is
  `backend/models/phishing_rf_model.pkl`.
- Domain analysis uses WHOIS/public-suffix data, a curated higher-abuse TLD
  list, Unicode UTS #39 confusable mappings, and edit-distance checks against
  known brands. These are risk indicators, not proof that a site is malicious;
  legitimate domains can use flagged TLDs or internationalized names.
- Reputation, domain, and ML URL checks run concurrently. Recommendations
  include finding-specific guidance for newly registered domains, certificate
  problems, lookalike domains, and punycode labels.
- The overview and analytics pages include Recharts classification distribution,
  recent risk scores, and an average-risk gauge.
- The legacy SQLite database is migrated to MongoDB when MONGODB_URI is
  configured and a valid MongoDB connection is available.
- Risk scores are heuristic security indicators, not guarantees. URLs should
  still be evaluated manually before credentials or sensitive data are entered.


BUILD AND VALIDATION
====================

Frontend production build:

  cd frontend
  npm run build

Frontend lint:

  cd frontend
  npm run lint
