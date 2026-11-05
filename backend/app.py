import os
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from modules.upload_module import validate_and_save_image
from modules.decoder_module import decode_qr_image
from modules.url_extraction_module import extract_and_normalize_payload
from modules.reputation_module import check_url_reputation
from modules.domain_analysis_module import analyze_domain_and_patterns
from modules.ml_module import classify_url_with_ml
from modules.risk_assessment_module import assess_risk  # Imported Module 8

app = Flask(__name__)
CORS(app)

# MySQL Database Configuration
app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql+pymysql://root:1234@localhost:3306/qr_defender_db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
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
    db.create_all()

UPLOAD_FOLDER = './temp_uploads'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

@app.route('/api/scan', methods=['POST'])
def scan_qr_endpoint():
    if 'file' not in request.files:
        return jsonify({"success": False, "error": "No file part in the request."}), 400

    file = request.files['file']

    # Module 2: Validation & Upload
    upload_res = validate_and_save_image(file, app.config['UPLOAD_FOLDER'])
    if not upload_res['success']:
        return jsonify(upload_res), 400

    file_path = upload_res['file_path']

    # Module 3: Decoding
    decode_res = decode_qr_image(file_path)

    if os.path.exists(file_path):
        os.remove(file_path)

    if not decode_res['success']:
        return jsonify(decode_res), 400

    # Module 4: Extract and Normalize URL
    raw_payload_data = decode_res['decoded_data'][0]['data']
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
        except Exception as e:
            db.session.rollback()
            print(f"Database write error: {e}")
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
    app.run(debug=True, port=5000)