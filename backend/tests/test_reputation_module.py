import os
import time
import unittest
from unittest.mock import Mock, patch

from modules import reputation_module


class ReputationModuleTests(unittest.TestCase):
    def setUp(self):
        reputation_module.REPUTATION_CACHE.clear()
        reputation_module.OPENPHISH_CACHE.update({
            "expires_at": time.time() + 3600,
            "urls": set(),
            "hosts": set(),
            "status": "Loaded",
            "available": True,
        })
        reputation_module.PHISHTANK_CACHE.update({
            "expires_at": time.time() + 3600,
            "urls": set(),
            "hosts": set(),
            "status": "Loaded",
            "available": True,
        })

    def test_both_feeds_merge_detections_without_losing_status(self):
        virustotal_response = Mock(
            status_code=200,
            json=lambda: {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 2, "suspicious": 1}
                    }
                }
            },
        )
        google_response = Mock(status_code=200, json=lambda: {"matches": [{}]})
        with patch.dict(os.environ, {
            "VIRUSTOTAL_API_KEY": "vt-test-key",
            "GOOGLE_SAFE_BROWSING_API_KEY": "google-test-key",
        }):
            with patch.object(reputation_module.requests, "get", return_value=virustotal_response):
                with patch.object(reputation_module.requests, "post", return_value=google_response):
                    result = reputation_module.check_url_reputation("https://example.com")

        self.assertTrue(result["is_malicious"])
        self.assertEqual(result["detections_count"], 4)
        self.assertIn("2 malicious, 1 suspicious", result["engines"]["VirusTotal"])
        self.assertEqual(result["engines"]["Google Safe Browsing"], "Malicious")

    def test_unknown_virustotal_url_is_submitted_and_analysis_is_read(self):
        lookup_response = Mock(status_code=404)
        submission_response = Mock(
            status_code=200,
            json=lambda: {"data": {"id": "analysis-id"}},
        )
        analysis_response = Mock(
            status_code=200,
            json=lambda: {
                "data": {
                    "attributes": {
                        "status": "completed",
                        "stats": {"malicious": 1, "suspicious": 0},
                    }
                }
            },
        )
        with patch.dict(os.environ, {
            "VIRUSTOTAL_API_KEY": "vt-test-key",
            "GOOGLE_SAFE_BROWSING_API_KEY": "",
        }):
            with patch.object(
                reputation_module.requests,
                "get",
                side_effect=[lookup_response, analysis_response],
            ):
                with patch.object(
                    reputation_module.requests,
                    "post",
                    return_value=submission_response,
                ) as post:
                    result = reputation_module.check_url_reputation("https://new.example")

        self.assertTrue(result["is_malicious"])
        self.assertEqual(result["detections_count"], 1)
        self.assertEqual(post.call_args.args[0], "https://www.virustotal.com/api/v3/urls")

    def test_feed_failures_are_reported_and_not_cached_as_clean(self):
        with patch.dict(os.environ, {
            "VIRUSTOTAL_API_KEY": "vt-test-key",
            "GOOGLE_SAFE_BROWSING_API_KEY": "",
        }):
            with patch.object(
                reputation_module.requests,
                "get",
                side_effect=reputation_module.requests.Timeout,
            ):
                result = reputation_module.check_url_reputation("https://example.net")

        self.assertEqual(
            result["engines"]["VirusTotal"],
            "Unavailable (request or response error)",
        )
        self.assertNotIn("https://example.net", reputation_module.REPUTATION_CACHE)

    def test_cache_results_are_copied_and_marked_cached(self):
        with patch.dict(os.environ, {
            "VIRUSTOTAL_API_KEY": "",
            "GOOGLE_SAFE_BROWSING_API_KEY": "",
        }):
            first = reputation_module.check_url_reputation("https://example.org")
            first["engines"]["VirusTotal"] = "modified by caller"
            second = reputation_module.check_url_reputation("https://example.org")

        self.assertTrue(second["cached"])
        self.assertEqual(second["engines"]["VirusTotal"], "Not configured")

    def test_openphish_flags_a_url_without_api_keys(self):
        reputation_module.OPENPHISH_CACHE.update({
            "urls": {"https://phish.example/login"},
            "hosts": {"phish.example"},
        })
        with patch.dict(os.environ, {
            "VIRUSTOTAL_API_KEY": "",
            "GOOGLE_SAFE_BROWSING_API_KEY": "",
        }):
            result = reputation_module.check_url_reputation(
                "https://phish.example/account"
            )

        self.assertTrue(result["is_malicious"])
        self.assertEqual(result["engines"]["OpenPhish"], "Flagged")
        self.assertEqual(result["engines"]["VirusTotal"], "Not configured")
        self.assertEqual(result["engines"]["Google Safe Browsing"], "Not configured")

    def test_openphish_feed_download_parses_public_urls(self):
        reputation_module.OPENPHISH_CACHE["expires_at"] = 0
        response = Mock(
            status_code=200,
            content=b"https://phish.example/login\nnot-a-url\n",
            text="https://phish.example/login\nnot-a-url\n",
        )
        with patch.object(reputation_module.requests, "get", return_value=response):
            urls, hosts, status, available = reputation_module._get_openphish_feed()

        self.assertTrue(available)
        self.assertEqual(status, "Loaded")
        self.assertIn("https://phish.example/login", urls)
        self.assertIn("phish.example", hosts)

    def test_phishtank_flags_a_url_without_api_keys(self):
        reputation_module.PHISHTANK_CACHE.update({
            "urls": {"https://reported.example/login"},
            "hosts": {"reported.example"},
        })
        with patch.dict(os.environ, {
            "VIRUSTOTAL_API_KEY": "",
            "GOOGLE_SAFE_BROWSING_API_KEY": "",
        }):
            result = reputation_module.check_url_reputation(
                "https://reported.example/account"
            )

        self.assertTrue(result["is_malicious"])
        self.assertEqual(result["engines"]["PhishTank"], "Flagged")
        self.assertEqual(result["engines"]["VirusTotal"], "Not configured")

    def test_phishtank_feed_uses_only_verified_online_records(self):
        reputation_module.PHISHTANK_CACHE["expires_at"] = 0
        csv_content = (
            "phish_id,url,verified,online\n"
            "1,https://reported.example/login,yes,yes\n"
            "2,https://unverified.example/,no,yes\n"
            "3,https://offline.example/,yes,no\n"
        ).encode()
        response = Mock(status_code=200, content=csv_content)
        with patch.object(reputation_module.requests, "get", return_value=response):
            urls, hosts, status, available = reputation_module._get_phishtank_feed()

        self.assertTrue(available)
        self.assertEqual(status, "Loaded")
        self.assertEqual(urls, {"https://reported.example/login"})
        self.assertEqual(hosts, {"reported.example"})


if __name__ == "__main__":
    unittest.main()
