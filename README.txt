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
    decoder_module.py            OpenCV QR-code decoding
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

5. From the project root, start the backend:

   python backend\app.py

   The Flask server runs at http://localhost:5000.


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

MANUAL URL CHECK
----------------

Enter an HTTP or HTTPS URL in the URL checker and submit it for analysis.
The application accepts up to 500 characters and normalizes URLs without a
scheme by adding https://.

HISTORY
-------

The React interface keeps up to 100 recent scans in browser local storage.
History can be filtered, searched, opened, exported to CSV, or printed as PDF.
Server-side MongoDB history is also used when configured.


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

The final score is capped between 0 and 100:

- Threat-intelligence malicious result: +50 points
- Threat-intelligence detection count: up to +15 points
- ML phishing probability: up to +30 points
- Domain/pattern indicators: up to +20 points

Classification thresholds:

- Malicious: immediately flagged malicious, or risk score 65 or higher
- Suspicious: risk score 25 through 64
- Safe: risk score below 25


IMPLEMENTATION NOTES
====================

- Reputation analysis currently uses an in-memory cache and heuristic
  pattern matching. VirusTotal and Google Safe Browsing are integration
  points for live threat-feed APIs, not currently live API integrations.
- The ML module loads backend/models/phishing_rf_model.pkl when available.
  If the model file is absent or loading fails, it uses a built-in heuristic
  fallback rather than a trained model.
- Domain analysis uses python-whois and tldextract.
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
