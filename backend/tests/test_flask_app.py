import io
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ["MONGODB_URI"] = ""

import app as backend_app


class FlaskAppTests(unittest.TestCase):
    def test_sqlite_fallback_persists_assessment_and_serves_history(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            history_path = Path(temp_dir) / "history.sqlite"
            with (
                patch.object(backend_app, "SQLITE_HISTORY_PATH", history_path),
                patch.object(backend_app, "scan_collection", None),
                patch.object(backend_app, "database_status", "not_configured"),
                patch.object(
                    backend_app,
                    "check_url_reputation",
                    return_value={
                        "success": True,
                        "is_malicious": False,
                        "detections_count": 0,
                        "engines": {},
                    },
                ),
                patch.object(
                    backend_app,
                    "analyze_domain_and_patterns",
                    return_value={"success": True, "indicators": []},
                ),
                patch.object(
                    backend_app,
                    "classify_url_with_ml",
                    return_value={
                        "success": True,
                        "classification": "Legitimate",
                        "phishing_probability_score": 5,
                    },
                ),
            ):
                backend_app.initialize_sqlite_history()
                client = backend_app.app.test_client()
                health = client.get("/api/health")
                assessment = client.post(
                    "/api/assess-url",
                    json={"url": "https://example.com"},
                )
                history = client.get("/api/history?limit=5")

        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()["history_storage"], "sqlite")
        self.assertEqual(assessment.status_code, 200)
        self.assertEqual(assessment.get_json()["url"], "https://example.com")
        self.assertEqual(history.status_code, 200)
        self.assertEqual(len(history.get_json()["records"]), 1)
        self.assertEqual(history.get_json()["records"][0]["url"], "https://example.com")

    def test_invalid_manual_url_returns_error_response(self):
        client = backend_app.app.test_client()
        response = client.post("/api/assess-url", json={"url": " "})
        self.assertEqual(response.status_code, 400)
        self.assertFalse(response.get_json()["success"])
        self.assertEqual(response.get_json()["error"], "Enter a URL to assess.")

    def test_url_analysis_runs_all_checks_concurrently(self):
        barrier = threading.Barrier(3)

        def wait_for_all(return_value):
            def analyze(url):
                barrier.wait(timeout=2)
                return return_value

            return analyze

        reputation = {"success": True}
        domain = {"success": True}
        model = {"success": True}
        with (
            patch.object(
                backend_app,
                "check_url_reputation",
                side_effect=wait_for_all(reputation),
            ),
            patch.object(
                backend_app,
                "analyze_domain_and_patterns",
                side_effect=wait_for_all(domain),
            ),
            patch.object(
                backend_app,
                "classify_url_with_ml",
                side_effect=wait_for_all(model),
            ),
        ):
            results = backend_app.run_url_analysis("https://example.com")

        self.assertEqual(results, (reputation, domain, model))

    def test_qr_scan_history_persists_image_name_and_original_payload(self):
        raw_payload = "https://example.com/login?token=original-value"
        with tempfile.TemporaryDirectory() as temp_dir:
            history_path = Path(temp_dir) / "history.sqlite"
            uploaded_image = Path(temp_dir) / "upload.png"
            uploaded_image.write_bytes(b"test image")
            with (
                patch.object(backend_app, "SQLITE_HISTORY_PATH", history_path),
                patch.object(backend_app, "scan_collection", None),
                patch.object(backend_app, "database_status", "not_configured"),
                patch.object(
                    backend_app,
                    "validate_and_save_image",
                    return_value={
                        "success": True,
                        "file_path": str(uploaded_image),
                        "image_name": "promo_qr.png",
                    },
                ),
                patch.object(
                    backend_app,
                    "decode_qr_image",
                    return_value={
                        "success": True,
                        "decoded_data": [{"data": raw_payload, "type": "QRCODE"}],
                    },
                ),
                patch.object(
                    backend_app,
                    "check_url_reputation",
                    return_value={
                        "success": True,
                        "is_malicious": False,
                        "detections_count": 0,
                        "engines": {},
                    },
                ),
                patch.object(
                    backend_app,
                    "analyze_domain_and_patterns",
                    return_value={"success": True, "indicators": []},
                ),
                patch.object(
                    backend_app,
                    "classify_url_with_ml",
                    return_value={
                        "success": True,
                        "classification": "Legitimate",
                        "phishing_probability_score": 5,
                    },
                ),
            ):
                backend_app.initialize_sqlite_history()
                client = backend_app.app.test_client()
                scan = client.post(
                    "/api/scan",
                    data={"file": (io.BytesIO(b"upload"), "promo_qr.png")},
                    content_type="multipart/form-data",
                )
                history = client.get("/api/history?limit=5")

        self.assertEqual(scan.status_code, 200)
        self.assertEqual(scan.get_json()["image_name"], "promo_qr.png")
        self.assertEqual(history.status_code, 200)
        record = history.get_json()["records"][0]
        self.assertEqual(record["image_name"], "promo_qr.png")
        self.assertEqual(record["decoded_content"], raw_payload)

    def test_sqlite_history_adds_metadata_columns_to_existing_database(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            history_path = Path(temp_dir) / "legacy-history.sqlite"
            with sqlite3.connect(history_path) as connection:
                connection.execute(
                    """
                    CREATE TABLE scan_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        url TEXT NOT NULL,
                        risk_score REAL NOT NULL,
                        classification TEXT NOT NULL,
                        reasons TEXT NOT NULL DEFAULT '',
                        timestamp TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    "INSERT INTO scan_history "
                    "(url, risk_score, classification, reasons, timestamp) "
                    "VALUES (?, ?, ?, ?, ?)",
                    ("https://example.com", 5, "Safe", "", "2026-01-01T00:00:00+00:00"),
                )
            connection.close()

            with patch.object(backend_app, "SQLITE_HISTORY_PATH", history_path):
                backend_app.initialize_sqlite_history()
                records = backend_app.read_sqlite_history(5)

        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0]["image_name"])
        self.assertIsNone(records[0]["decoded_content"])


if __name__ == "__main__":
    unittest.main()
