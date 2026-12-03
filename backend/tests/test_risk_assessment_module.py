import unittest

from modules.risk_assessment_module import (
    _classification_for_score,
    assess_risk,
)


class RiskAssessmentTests(unittest.TestCase):
    def test_applies_documented_weights_to_normalized_inputs(self):
        result = assess_risk(
            {
                "confirmed_malicious": False,
                "detections_count": 2,
            },
            {"indicators": ["Suspicious URL pattern"]},
            {"phishing_probability_score": 50},
        )

        self.assertEqual(result["score_breakdown"]["threat_intelligence"], 40)
        self.assertEqual(result["score_breakdown"]["ml_probability"], 50)
        self.assertEqual(result["score_breakdown"]["heuristics"], 20)
        self.assertEqual(result["risk_score"], 38.5)
        self.assertEqual(result["classification"], "Suspicious")
        self.assertEqual(
            result["score_breakdown"]["weights"],
            {
                "threat_intelligence": 0.4,
                "ml_probability": 0.35,
                "heuristics": 0.25,
            },
        )

    def test_uses_inclusive_classification_boundaries(self):
        self.assertEqual(_classification_for_score(30, False), "Safe")
        self.assertEqual(_classification_for_score(31, False), "Suspicious")
        self.assertEqual(_classification_for_score(70, False), "Suspicious")
        self.assertEqual(_classification_for_score(71, False), "Malicious")

    def test_only_confirmed_feed_matches_override_the_score(self):
        local_heuristic = assess_risk(
            {
                "is_malicious": True,
                "confirmed_malicious": False,
                "heuristic_flagged": True,
            },
            {"indicators": []},
            {"phishing_probability_score": 0},
        )
        confirmed_feed_match = assess_risk(
            {
                "is_malicious": True,
                "confirmed_malicious": True,
                "detections_count": 1,
            },
            {"indicators": []},
            {"phishing_probability_score": 0},
        )

        self.assertEqual(local_heuristic["classification"], "Safe")
        self.assertEqual(local_heuristic["risk_score"], 5)
        self.assertEqual(confirmed_feed_match["classification"], "Malicious")

    def test_recommendations_reference_domain_age_and_security_findings(self):
        result = assess_risk(
            {"confirmed_malicious": False, "detections_count": 0},
            {
                "indicators": [
                    "Domain uses internationalized/punycode labels that may represent homoglyphs"
                ],
                "domain_age_days": 6,
                "is_newly_registered": True,
                "ssl_status": "Invalid or unverifiable",
                "typosquatting_matches": ["paypal"],
            },
            {"phishing_probability_score": 0},
        )

        recommendations = result["recommendations"]
        self.assertIn("only 6 days old", recommendations[0])
        self.assertTrue(any("only 6 days old" in item for item in recommendations))
        self.assertTrue(any("certificate is invalid" in item for item in recommendations))
        self.assertTrue(any("may imitate or visually resemble paypal" in item for item in recommendations))
        self.assertTrue(any("uses punycode" in item for item in recommendations))

    def test_recommendations_warn_about_suspicious_tld(self):
        result = assess_risk(
            {"confirmed_malicious": False, "detections_count": 0},
            {
                "indicators": ["Top-level domain .xyz has elevated abuse risk"],
                "is_suspicious_tld": True,
                "tld": "xyz",
            },
            {"phishing_probability_score": 0},
        )

        self.assertIn(".xyz domain suffix", result["recommendations"][0])


if __name__ == "__main__":
    unittest.main()
