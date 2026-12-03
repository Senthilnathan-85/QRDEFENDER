import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

from modules import ml_module


class FakeModel:
    classes_ = np.asarray([0, 1])

    def __init__(self, feature_count):
        self.n_features_in_ = feature_count
        self.seen_shape = None

    def predict(self, features):
        self.seen_shape = features.shape
        return np.asarray([0])

    def predict_proba(self, features):
        self.seen_shape = features.shape
        return np.asarray([[0.8, 0.2]])


class MlModuleTests(unittest.TestCase):
    def test_extracts_thirty_named_url_features(self):
        url = "https://user:pass@sub.example.xyz:8443/path/login.exe?x=a%20b#frag"
        features = ml_module.extract_lexical_features(url)
        feature_values = ml_module._features_as_dict(features)

        self.assertEqual(features.shape, (1, 30))
        self.assertEqual(len(feature_values), 30)
        self.assertEqual(feature_values["has_https"], 1)
        self.assertEqual(feature_values["has_user_info"], 1)
        self.assertEqual(feature_values["has_nonstandard_port"], 1)
        self.assertEqual(feature_values["has_suspicious_tld"], 1)
        self.assertEqual(feature_values["sensitive_keyword_count"], 1)
        self.assertEqual(feature_values["has_executable_path_extension"], 1)

    def test_handles_empty_url_with_full_feature_shape(self):
        features = ml_module.extract_lexical_features("")

        self.assertEqual(features.shape, (1, ml_module.FEATURE_COUNT))
        self.assertTrue(np.all(features == 0))

    def test_trained_thirty_feature_model_receives_all_features(self):
        model = FakeModel(ml_module.FEATURE_COUNT)
        with (
            patch.object(ml_module, "MODEL_PATH", Path("model.pkl")),
            patch.object(ml_module.os.path, "exists", return_value=True),
            patch.object(ml_module.joblib, "load", return_value=model),
        ):
            result = ml_module.classify_url_with_ml("https://example.com")

        self.assertTrue(result["success"])
        self.assertEqual(model.seen_shape, (1, 30))
        self.assertEqual(result["model_feature_count"], 30)
        self.assertEqual(result["model_source"], "trained_30_feature_model")

    def test_legacy_model_uses_compatible_features_and_reports_warning(self):
        model = FakeModel(ml_module.LEGACY_FEATURE_COUNT)
        with (
            patch.object(ml_module, "MODEL_PATH", Path("legacy-model.pkl")),
            patch.object(ml_module.os.path, "exists", return_value=True),
            patch.object(ml_module.joblib, "load", return_value=model),
        ):
            result = ml_module.classify_url_with_ml("https://example.com")

        self.assertEqual(model.seen_shape, (1, 8))
        self.assertEqual(result["feature_count"], 30)
        self.assertEqual(result["model_feature_count"], 8)
        self.assertIn("Retrain it", result["warning"])

    def test_missing_model_uses_explicit_feature_heuristic(self):
        with (
            patch.object(ml_module, "MODEL_PATH", Path("missing-model.pkl")),
            patch.object(ml_module.os.path, "exists", return_value=False),
        ):
            result = ml_module.classify_url_with_ml("http://verify-account.example.xyz")

        self.assertEqual(result["model_source"], "heuristic_fallback")
        self.assertIsNone(result["model_feature_count"])
        self.assertIn("using the URL-feature heuristic", result["warning"])

    def test_rejects_unknown_saved_model_schema_explicitly(self):
        model = FakeModel(12)
        with (
            patch.object(ml_module, "MODEL_PATH", Path("incompatible-model.pkl")),
            patch.object(ml_module.os.path, "exists", return_value=True),
            patch.object(ml_module.joblib, "load", return_value=model),
        ):
            result = ml_module.classify_url_with_ml("https://example.com")

        self.assertFalse(result["success"])
        self.assertIn("incompatible", result["error"])


if __name__ == "__main__":
    unittest.main()
