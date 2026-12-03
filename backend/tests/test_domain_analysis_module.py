import unittest
from unittest.mock import patch

from modules import domain_analysis_module


class DomainAnalysisTests(unittest.TestCase):
    def analyze_without_whois(self, url):
        with patch.object(
            domain_analysis_module.whois,
            "whois",
            side_effect=RuntimeError("WHOIS is not needed for this test"),
        ):
            return domain_analysis_module.analyze_domain_and_patterns(url)

    def test_flags_suspicious_tld_without_treating_it_as_confirmed_malicious(self):
        result = self.analyze_without_whois("http://example.xyz")

        self.assertTrue(result["success"])
        self.assertEqual(result["tld"], "xyz")
        self.assertTrue(result["is_suspicious_tld"])
        self.assertTrue(any("Top-level domain .xyz" in item for item in result["indicators"]))

    def test_detects_unicode_homograph_impersonating_known_brand(self):
        homograph_domain = "\u0440\u0430\u0443\u0440\u0430l.com"
        result = self.analyze_without_whois(f"http://{homograph_domain}")

        self.assertTrue(result["success"])
        self.assertIn("paypal", result["homograph_matches"])
        self.assertTrue(any("Unicode homograph" in item for item in result["indicators"]))
        self.assertTrue(any("punycode" in item.lower() for item in result["indicators"]))

    def test_detects_confusable_and_transposition_typosquats(self):
        substitution = self.analyze_without_whois("http://paypa2.com")
        transposition = self.analyze_without_whois("http://payapl.com")
        confusable = self.analyze_without_whois("http://paypa1.com")

        self.assertIn("paypal", substitution["typosquatting_matches"])
        self.assertIn("paypal", transposition["typosquatting_matches"])
        self.assertIn("paypal", confusable["homograph_matches"])

    def test_does_not_flag_exact_known_brand_as_typosquatting(self):
        result = self.analyze_without_whois("http://paypal.com")

        self.assertNotIn("paypal", result["homograph_matches"])
        self.assertNotIn("paypal", result["typosquatting_matches"])

    def test_normalizes_plain_unicode_hostname_before_suffix_extraction(self):
        result = self.analyze_without_whois("http://\u0440\u0430\u0443\u0440\u0430l.com")

        self.assertTrue(result["success"])
        self.assertTrue(result["domain"].startswith("xn--"))
        self.assertIn("paypal", result["homograph_matches"])


if __name__ == "__main__":
    unittest.main()
