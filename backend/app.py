from concurrent.futures import ThreadPoolExecutor
import ipaddress
import logging
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import Flask, jsonify, request
from flask_cors import CORS
from pymongo import MongoClient, UpdateOne
from pymongo.errors import PyMongoError

from modules.decoder_module import decode_qr_image
from modules.domain_analysis_module import analyze_domain_and_patterns
from modules.ml_module import classify_url_with_ml
from modules.reputation_module import check_url_reputation
from modules.risk_assessment_module import assess_risk
from modules.upload_module import validate_and_save_image
from modules.url_extraction_module import extract_and_normalize_payload


app = Flask(__name__)
CORS(app)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_ROOT = Path(__file__).resolve().parent
SQLITE_HISTORY_PATH = BACKEND_ROOT / "scan_history.db"
UPLOAD_FOLDER = BACKEND_ROOT / "temp_uploads"
load_dotenv(PROJECT_ROOT / ".env")

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)

MONGODB_URI = os.getenv("MONGODB_URI", "").strip()
MONGODB_DATABASE = os.getenv("MONGODB_DATABASE", "qrdefender").strip()
if not MONGODB_DATABASE:
    raise ValueError("MONGODB_DATABASE cannot be empty.")

mongo_client = None
scan_collection = None
database_status = "not_configured"
history_storage = "sqlite"


def initialize_sqlite_history():
    SQLITE_HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(SQLITE_HISTORY_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                risk_score REAL NOT NULL,
                classification TEXT NOT NULL,
                reasons TEXT NOT NULL DEFAULT '',
                timestamp TEXT NOT NULL,
                image_name TEXT,
                decoded_content TEXT
            )
            """
        )
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(scan_history)").fetchall()
        }
        for column in ("image_name", "decoded_content"):
            if column not in columns:
                connection.execute(f"ALTER TABLE scan_history ADD COLUMN {column} TEXT")


def read_sqlite_history(limit):
    with sqlite3.connect(SQLITE_HISTORY_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, url, risk_score, classification, reasons, timestamp, "
            "image_name, decoded_content "
            "FROM scan_history ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "url": row["url"],
            "risk_score": float(row["risk_score"]),
            "classification": row["classification"],
            "reasons": [
                reason.strip()
                for reason in str(row["reasons"] or "").split(" | ")
                if reason.strip()
            ],
            "timestamp": row["timestamp"],
            "image_name": row["image_name"],
            "decoded_content": row["decoded_content"],
        }
        for row in rows
    ]


def write_sqlite_history(record):
    with sqlite3.connect(SQLITE_HISTORY_PATH, timeout=10) as connection:
        connection.execute(
            "INSERT INTO scan_history "
            "(url, risk_score, classification, reasons, timestamp, image_name, decoded_content) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                record["url"],
                record["risk_score"],
                record["classification"],
                record["reasons"],
                record["timestamp"].isoformat(),
                record.get("image_name"),
                record.get("decoded_content"),
            ),
        )


def migrate_sqlite_history():
    if scan_collection is None or not SQLITE_HISTORY_PATH.is_file():
        return 0

    with sqlite3.connect(SQLITE_HISTORY_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, url, risk_score, classification, reasons, timestamp, "
            "image_name, decoded_content "
            "FROM scan_history ORDER BY id"
        ).fetchall()

    operations = []
    for row in rows:
        timestamp = datetime.fromisoformat(str(row["timestamp"]).replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        else:
            timestamp = timestamp.astimezone(timezone.utc)
        record = {
            "legacy_sqlite_id": row["id"],
            "url": row["url"],
            "risk_score": float(row["risk_score"]),
            "classification": row["classification"],
            "reasons": row["reasons"] or "",
            "timestamp": timestamp,
            "image_name": row["image_name"],
            "decoded_content": row["decoded_content"],
        }
        operations.append(
            UpdateOne(
                {"legacy_sqlite_id": row["id"]},
                {"$setOnInsert": record},
                upsert=True,
            )
        )

    if operations:
        result = scan_collection.bulk_write(operations, ordered=False)
        return result.upserted_count
    return 0


def close_mongo_connection():
    global mongo_client, scan_collection
    if mongo_client is not None:
        mongo_client.close()
    mongo_client = None
    scan_collection = None


initialize_sqlite_history()
if MONGODB_URI:
    try:
        mongo_client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=5000)
        mongo_client.admin.command("ping")
        scan_collection = mongo_client[MONGODB_DATABASE]["scan_history"]
        scan_collection.create_index("legacy_sqlite_id", unique=True, sparse=True)
        database_status = "connected"
        history_storage = "mongodb"
    except (PyMongoError, ValueError):
        app.logger.exception("MongoDB initialization failed; using SQLite history.")
        close_mongo_connection()
        database_status = "unavailable"
else:
    app.logger.warning("MONGODB_URI is not set; scan history will use SQLite.")

if scan_collection is not None:
    try:
        migrated_count = migrate_sqlite_history()
        app.logger.info("Imported %s legacy SQLite scan records into MongoDB.", migrated_count)
    except (PyMongoError, sqlite3.Error, ValueError):
        app.logger.exception("SQLite history migration failed.")


def persist_scan_history(
    url,
    risk_assessment,
    context,
    image_name=None,
    decoded_content=None,
):
    global database_status, history_storage
    record = {
        "url": url,
        "risk_score": float(risk_assessment.get("risk_score", 0)),
        "classification": risk_assessment.get("classification", "Safe"),
        "reasons": " | ".join(risk_assessment.get("reasons", [])),
        "timestamp": datetime.now(timezone.utc),
        "image_name": image_name,
        "decoded_content": decoded_content,
    }

    if scan_collection is not None:
        try:
            scan_collection.insert_one(record)
            database_status = "connected"
            history_storage = "mongodb"
            return True
        except PyMongoError:
            app.logger.exception(
                "MongoDB write failed for %s history; using SQLite fallback.",
                context,
            )
            close_mongo_connection()
            database_status = "unavailable"
            history_storage = "sqlite"

    try:
        write_sqlite_history(record)
        return True
    except sqlite3.Error:
        app.logger.exception("SQLite history write failed for %s.", context)
        return False


def run_url_analysis(url):
    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="url-analysis") as executor:
        reputation_future = executor.submit(check_url_reputation, url)
        domain_future = executor.submit(analyze_domain_and_patterns, url)
        ml_future = executor.submit(classify_url_with_ml, url)
        return (
            reputation_future.result(),
            domain_future.result(),
            ml_future.result(),
        )


def assess_decoded_payload(raw_payload_data, image_name=None):
    extraction_res = extract_and_normalize_payload(raw_payload_data)
    target_url = extraction_res.get("target_url")

    if target_url:
        reputation_res, domain_analysis_res, ml_res = run_url_analysis(target_url)
        risk_assessment_res = assess_risk(
            reputation_res,
            domain_analysis_res,
            ml_res,
        )
    else:
        reputation_res = {}
        domain_analysis_res = {}
        ml_res = {}
        risk_assessment_res = {
            "success": True,
            "risk_score": 0.0,
            "classification": "Safe",
            "reasons": ["Payload is plain text, Wi-Fi configuration, or non-URL data."],
            "recommendations": ["Review the decoded text payload manually."],
        }
    persist_scan_history(
        target_url or "",
        risk_assessment_res,
        "QR",
        image_name=image_name,
        decoded_content=raw_payload_data,
    )

    return {
        "data": raw_payload_data,
        "type": "QRCODE",
        "extraction": extraction_res,
        "reputation": reputation_res,
        "domain_analysis": domain_analysis_res,
        "ml_detection": ml_res,
        "risk_assessment": risk_assessment_res,
    }


@app.route("/api/health", methods=["GET"])
def health_endpoint():
    return jsonify({
        "success": True,
        "status": "ok",
        "database": database_status,
        "history_storage": history_storage,
    }), 200


@app.route("/api/history", methods=["GET"])
def history_endpoint():
    global database_status, history_storage
    limit = request.args.get("limit", 100, type=int)
    limit = max(1, min(limit or 100, 100))

    if scan_collection is None:
        try:
            records = read_sqlite_history(limit)
        except sqlite3.Error:
            app.logger.exception("Unable to read SQLite scan history.")
            return jsonify({
                "success": False,
                "error": "Unable to retrieve scan history.",
            }), 500
        return jsonify({
            "success": True,
            "records": records,
            "database": database_status,
            "history_storage": "sqlite",
        }), 200

    try:
        records = list(
            scan_collection.find({}, {"_id": 0})
            .sort("timestamp", -1)
            .limit(limit)
        )
        for record in records:
            timestamp = record.get("timestamp")
            if isinstance(timestamp, datetime):
                record["timestamp"] = timestamp.isoformat()
            record["reasons"] = [
                reason.strip()
                for reason in str(record.get("reasons", "")).split(" | ")
                if reason.strip()
            ]
        return jsonify({
            "success": True,
            "records": records,
            "database": database_status,
            "history_storage": "mongodb",
        }), 200
    except PyMongoError:
        app.logger.exception("Unable to read MongoDB history; using SQLite fallback.")
        close_mongo_connection()
        database_status = "unavailable"
        history_storage = "sqlite"
        return history_endpoint()


@app.route("/api/scan", methods=["POST"])
def scan_qr_endpoint():
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file part in the request."}), 400

    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({"success": False, "error": "No file selected."}), 400

    try:
        upload_res = validate_and_save_image(file, app.config["UPLOAD_FOLDER"])
    except (OSError, IOError):
        app.logger.exception("Unable to save uploaded QR image.")
        return jsonify({"success": False, "error": "Unable to save uploaded image."}), 500

    if not upload_res["success"]:
        return jsonify(upload_res), 400

    file_path = upload_res["file_path"]
    image_name = upload_res.get("image_name")
    try:
        decode_res = decode_qr_image(file_path)
    finally:
        if os.path.exists(file_path):
            os.remove(file_path)

    if not decode_res["success"]:
        return jsonify(decode_res), 400

    decoded_entries = decode_res.get("decoded_data", [])
    if not decoded_entries:
        return jsonify({"success": False, "error": "No decoded QR payload found."}), 400

    scan_results = [
        assess_decoded_payload(entry["data"], image_name)
        for entry in decoded_entries
    ]
    first_result = scan_results[0]
    return jsonify({
        "success": True,
        "image_name": image_name,
        "decoded": decode_res["decoded_data"],
        "results": scan_results,
        "extraction": first_result["extraction"],
        "reputation": first_result["reputation"],
        "domain_analysis": first_result["domain_analysis"],
        "ml_detection": first_result["ml_detection"],
        "risk_assessment": first_result["risk_assessment"],
    }), 200


def validate_submitted_url(submitted_url):
    if not isinstance(submitted_url, str) or not submitted_url.strip():
        return None, "Enter a URL to assess."

    url = submitted_url.strip()
    if len(url) > 500 or any(character.isspace() or ord(character) < 32 for character in url):
        return None, "Enter a valid URL no longer than 500 characters."

    try:
        parsed_url = urlparse(url)
        if not parsed_url.scheme:
            url = f"https://{url}"
            parsed_url = urlparse(url)
        hostname = parsed_url.hostname
        parsed_url.port
    except ValueError:
        return None, "Enter a valid URL with a valid port."

    if parsed_url.scheme.lower() not in {"http", "https"} or not hostname:
        return None, "Enter a valid HTTP or HTTPS website URL."
    if parsed_url.username is not None or parsed_url.password is not None:
        return None, "URLs containing embedded credentials cannot be assessed."

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii").rstrip(".")
        except UnicodeError:
            return None, "Enter a valid website hostname."

        labels = ascii_hostname.split(".")
        if (
            not ascii_hostname
            or len(ascii_hostname) > 253
            or any(
                not label
                or len(label) > 63
                or not label[0].isalnum()
                or not label[-1].isalnum()
                or any(
                    not (character.isalnum() or character == "-")
                    for character in label
                )
                for label in labels
            )
        ):
            return None, "Enter a valid website hostname."

    return url, None


@app.route("/api/assess-url", methods=["POST"])
def assess_url_endpoint():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({
            "success": False,
            "error": "A JSON request containing a URL is required.",
        }), 400

    url, validation_error = validate_submitted_url(payload.get("url"))
    if validation_error:
        return jsonify({"success": False, "error": validation_error}), 400

    reputation_res, domain_analysis_res, ml_res = run_url_analysis(url)
    risk_assessment_res = assess_risk(
        reputation_res,
        domain_analysis_res,
        ml_res,
    )
    persist_scan_history(url, risk_assessment_res, "manual URL")

    return jsonify({
        "success": True,
        "url": url,
        "reputation": reputation_res,
        "domain_analysis": domain_analysis_res,
        "ml_detection": ml_res,
        "risk_assessment": risk_assessment_res,
    }), 200


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1", port=5000)
