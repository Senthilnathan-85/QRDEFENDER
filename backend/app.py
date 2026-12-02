import os
from pathlib import Path

from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.exc import SQLAlchemyError
from modules.upload_module import validate_and_save_image
from modules.decoder_module import decode_qr_image
from modules.url_extraction_module import extract_and_normalize_payload
from modules.reputation_module import check_url_reputation
from modules.domain_analysis_module import analyze_domain_and_patterns
from modules.ml_module import classify_url_with_ml
from modules.risk_assessment_module import assess_risk

app = Flask(__name__)
CORS(app)


# Database configuration is kept here so the URL can be safely overridden
# after SQLAlchemy is instantiated. DATABASE_URL takes precedence; SQLite is
# the default local database.
database_url = os.getenv("DATABASE_URL")
if database_url and database_url.startswith("mysql://"):
    database_url = database_url.replace("mysql://", "mysql+pymysql://", 1)
if not database_url:
    database_path = Path(__file__).resolve().parent / "scan_history.db"
    database_url = f"sqlite:///{database_path.as_posix()}"
app.config['SQLALCHEMY_DATABASE_URI'] = database_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024
db = SQLAlchemy(app)

# Database Model for Scan History
class ScanHistory(db.Model):
    __tablename__ = 'scan_history'
    
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(500), nullable=False)
    risk_score = db.Column(db.Float, nullable=False)
    classification = db.Column(db.String(50), nullable=False)
    reasons = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, server_default=db.func.current_timestamp())

with app.app_context():
    try:
        db.create_all()
    except SQLAlchemyError as error:
        app.logger.warning("Database initialization failed: %s", error)

UPLOAD_FOLDER = str(Path(__file__).resolve().parent / "temp_uploads")
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

@app.route('/api/health', methods=['GET'])
def health_endpoint():
    return jsonify({"success": True, "status": "ok"}), 200

@app.route('/api/scan', methods=['POST'])
def scan_qr_endpoint():
    if 'file' not in request.files:
        return jsonify({"success": False, "error": "No file part in the request."}), 400

    file = request.files['file']
    if not file or not file.filename:
        return jsonify({"success": False, "error": "No file selected."}), 400

    # Module 2: Validation & Upload
    try:
        upload_res = validate_and_save_image(file, app.config['UPLOAD_FOLDER'])
    except (OSError, IOError):
        app.logger.exception("Unable to save uploaded QR image")
        return jsonify({"success": False, "error": "Unable to save uploaded image."}), 500

    if not upload_res['success']:
        return jsonify(upload_res), 400

    file_path = upload_res['file_path']

    try:
        # Module 3: Decoding
        decode_res = decode_qr_image(file_path)
    finally:
        if os.path.exists(file_path):
            os.remove(file_path)

    if not decode_res['success']:
        return jsonify(decode_res), 400

    # Module 4: Extract and Normalize URL
    decoded_entries = decode_res.get('decoded_data', [])
    if not decoded_entries:
        return jsonify({"success": False, "error": "No decoded QR payload found."}), 400

    raw_payload_data = decoded_entries[0]['data']
    extraction_res = extract_and_normalize_payload(raw_payload_data)

    target_url = extraction_res.get('target_url')
    reputation_res = {}
    domain_analysis_res = {}
    ml_res = {}
    risk_assessment_res = {}

    if target_url:
        # Module 5: URL Reputation Checking
        reputation_res = check_url_reputation(target_url)
        # Module 6: Domain and URL Pattern Analysis
        domain_analysis_res = analyze_domain_and_patterns(target_url)
        # Module 7: Machine Learning Detection Module
        ml_res = classify_url_with_ml(target_url)
        # Module 8: Risk Assessment and Reporting Module
        risk_assessment_res = assess_risk(reputation_res, domain_analysis_res, ml_res)

        # Save scan results to MySQL Database
        try:
            reasons_text = " | ".join(risk_assessment_res.get('reasons', []))
            new_scan = ScanHistory(
                url=target_url,
                risk_score=risk_assessment_res.get('risk_score', 0),
                classification=risk_assessment_res.get('classification', 'Safe'),
                reasons=reasons_text
            )
            db.session.add(new_scan)
            db.session.commit()
        except SQLAlchemyError as error:
            db.session.rollback()
            app.logger.warning("Database write error: %s", error)
    else:
        risk_assessment_res = {
            "success": True,
            "risk_score": 0.0,
            "classification": "Safe",
            "reasons": ["Payload is plain text, Wi-Fi configuration, or non-URL data."],
            "recommendations": ["Review the decoded text payload manually."]
        }

    return jsonify({
        "success": True,
        "decoded": decode_res['decoded_data'],
        "extraction": extraction_res,
        "reputation": reputation_res,
        "domain_analysis": domain_analysis_res,
        "ml_detection": ml_res,
        "risk_assessment": risk_assessment_res
    }), 200

if __name__ == '__main__':
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1", port=5000)
