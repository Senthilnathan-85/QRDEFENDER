import os
import ipaddress
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import Flask, request, jsonify
from flask_cors import CORS
from pymongo import MongoClient, UpdateOne
from pymongo.errors import PyMongoError
from modules.upload_module import validate_and_save_image
from modules.decoder_module import decode_qr_image
from modules.url_extraction_module import extract_and_normalize_payload
from modules.reputation_module import check_url_reputation
from modules.domain_analysis_module import analyze_domain_and_patterns
from modules.ml_module import classify_url_with_ml
from modules.risk_assessment_module import assess_risk

app = Flask(__name__)
CORS(app)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
SQLITE_HISTORY_PATH = Path(__file__).resolve().parent / "scan_history.db"
load_dotenv(PROJECT_ROOT / ".env")

app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024
MONGODB_URI = os.getenv("MONGODB_URI", "").strip()
MONGODB_DATABASE = os.getenv("MONGODB_DATABASE", "qrdefender").strip()
if not MONGODB_DATABASE:
    raise ValueError("MONGODB_DATABASE cannot be empty.")

mongo_client = None
scan_collection = None
database_status = "not_configured"
if MONGODB_URI:
    try:
        mongo_client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=5000)
        mongo_client.admin.command("ping")
        scan_collection = mongo_client[MONGODB_DATABASE]["scan_history"]
        scan_collection.create_index("legacy_sqlite_id", unique=True, sparse=True)
        database_status = "connected"
    except (PyMongoError, ValueError):
        app.logger.exception("MongoDB initialization failed.")
        if mongo_client is not None:
            mongo_client.close()
        mongo_client = None
        scan_collection = None
        database_status = "unavailable"
else:
    app.logger.warning("MONGODB_URI is not set; MongoDB scan-history persistence is disabled.")

UPLOAD_FOLDER = str(Path(__file__).resolve().parent / "temp_uploads")
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER


def parse_sqlite_timestamp(value):
    if value is None:
        return None
    timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def migrate_sqlite_history():
    if scan_collection is None or not SQLITE_HISTORY_PATH.is_file():
        return 0

    with sqlite3.connect(
        f"file:{SQLITE_HISTORY_PATH.as_posix()}?mode=ro",
        uri=True
    ) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, url, risk_score, classification, reasons, timestamp "
            "FROM scan_history ORDER BY id"
        ).fetchall()

    operations = []
    for row in rows:
        record = {
            "legacy_sqlite_id": row["id"],
            "url": row["url"],
            "risk_score": float(row["risk_score"]),
            "classification": row["classification"],
            "reasons": row["reasons"] or "",
            "timestamp": parse_sqlite_timestamp(row["timestamp"]),
        }
        operations.append(UpdateOne(
            {"legacy_sqlite_id": row["id"]},
            {"$setOnInsert": record},
            upsert=True
        ))

    if operations:
        result = scan_collection.bulk_write(operations, ordered=False)
        return result.upserted_count
    return 0


def persist_scan_history(url, risk_assessment, context):
    global database_status

    if scan_collection is None:
        app.logger.error(
            "MongoDB did not save %s scan history; configure MONGODB_URI in the root .env file.",
            context
        )
        return False

    try:
        scan_collection.insert_one({
            "url": url,
            "risk_score": float(risk_assessment.get("risk_score", 0)),
            "classification": risk_assessment.get("classification", "Safe"),
            "reasons": " | ".join(risk_assessment.get("reasons", [])),
            "timestamp": datetime.now(timezone.utc),
        })
    except PyMongoError:
        database_status = "unavailable"
        app.logger.exception("MongoDB write failed for %s scan history.", context)
        return False

    database_status = "connected"
    return True


if scan_collection is not None:
    try:
        migrated_count = migrate_sqlite_history()
        app.logger.info("Imported %s legacy SQLite scan records into MongoDB.", migrated_count)
    except (PyMongoError, sqlite3.Error, ValueError):
        app.logger.exception("SQLite history migration failed; it will retry on the next startup.")


def assess_decoded_payload(raw_payload_data):
    extraction_res = extract_and_normalize_payload(raw_payload_data)
    target_url = extraction_res.get('target_url')
    reputation_res = {}
    domain_analysis_res = {}
    ml_res = {}

    if target_url:
        reputation_res = check_url_reputation(target_url)
        domain_analysis_res = analyze_domain_and_patterns(target_url)
        ml_res = classify_url_with_ml(target_url)
        risk_assessment_res = assess_risk(reputation_res, domain_analysis_res, ml_res)

        persist_scan_history(target_url, risk_assessment_res, "QR")
    else:
        risk_assessment_res = {
            "success": True,
            "risk_score": 0.0,
            "classification": "Safe",
            "reasons": ["Payload is plain text, Wi-Fi configuration, or non-URL data."],
            "recommendations": ["Review the decoded text payload manually."]
        }

    return {
        "data": raw_payload_data,
        "type": "QRCODE",
        "extraction": extraction_res,
        "reputation": reputation_res,
        "domain_analysis": domain_analysis_res,
        "ml_detection": ml_res,
        "risk_assessment": risk_assessment_res
    }


@app.route('/api/health', methods=['GET'])
def health_endpoint():
    return jsonify({
        "success": True,
        "status": "ok",
        "database": database_status
    }), 200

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

    scan_results = [
        assess_decoded_payload(entry['data'])
        for entry in decoded_entries
    ]
    first_result = scan_results[0]

    return jsonify({
        "success": True,
        "decoded": decode_res['decoded_data'],
        "results": scan_results,
        "extraction": first_result['extraction'],
        "reputation": first_result['reputation'],
        "domain_analysis": first_result['domain_analysis'],
        "ml_detection": first_result['ml_detection'],
        "risk_assessment": first_result['risk_assessment']
    }), 200


@app.route('/api/assess-url', methods=['POST'])
def assess_url_endpoint():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"success": False, "error": "A JSON request containing a URL is required."}), 400

    submitted_url = payload.get('url')
    if not isinstance(submitted_url, str) or not submitted_url.strip():
        return jsonify({"success": False, "error": "Enter a URL to assess."}), 400

    url = submitted_url.strip()
    if len(url) > 500 or any(character.isspace() or ord(character) < 32 for character in url):
        return jsonify({"success": False, "error": "Enter a valid URL no longer than 500 characters."}), 400

    try:
        parsed_url = urlparse(url)
        if not parsed_url.scheme:
            url = f"https://{url}"
            parsed_url = urlparse(url)
        hostname = parsed_url.hostname
        parsed_url.port
    except ValueError:
        return jsonify({"success": False, "error": "Enter a valid URL with a valid port."}), 400

    if parsed_url.scheme.lower() not in {"http", "https"} or not hostname:
        return jsonify({"success": False, "error": "Enter a valid HTTP or HTTPS website URL."}), 400
    if parsed_url.username is not None or parsed_url.password is not None:
        return jsonify({"success": False, "error": "URLs containing embedded credentials cannot be assessed."}), 400

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii").rstrip(".")
        except UnicodeError:
            return jsonify({"success": False, "error": "Enter a valid website hostname."}), 400

        labels = ascii_hostname.split(".")
        if (
            not ascii_hostname
            or len(ascii_hostname) > 253
            or any(
                not label
                or len(label) > 63
                or not label[0].isalnum()
                or not label[-1].isalnum()
                or any(not (character.isalnum() or character == "-") for character in label)
                for label in labels
            )
        ):
            return jsonify({"success": False, "error": "Enter a valid website hostname."}), 400

    reputation_res = check_url_reputation(url)
    domain_analysis_res = analyze_domain_and_patterns(url)
    ml_res = classify_url_with_ml(url)
    risk_assessment_res = assess_risk(reputation_res, domain_analysis_res, ml_res)

    persist_scan_history(url, risk_assessment_res, "manual URL")

    return jsonify({
        "success": True,
        "url": url,
        "reputation": reputation_res,
        "domain_analysis": domain_analysis_res,
        "ml_detection": ml_res,
        "risk_assessment": risk_assessment_res
    }), 200

if __name__ == '__main__':
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1", port=5000)
