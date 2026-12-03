import unittest
from unittest.mock import patch

import cv2
import numpy as np

from modules import decoder_module


class DecoderModuleTests(unittest.TestCase):
    def test_uses_denoised_and_adaptive_threshold_candidates(self):
        image = np.random.default_rng(42).integers(0, 256, (64, 64, 3), dtype=np.uint8)
        gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        denoised = cv2.medianBlur(gray, 3)
        thresholded = cv2.adaptiveThreshold(
            denoised,
            255,
            cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
            cv2.THRESH_BINARY,
            31,
            5
        )

        class Detector:
            def __init__(self):
                self.candidates = []

            def detectAndDecodeMulti(self, candidate):
                self.candidates.append(candidate.copy())
                if np.array_equal(candidate, thresholded):
                    return True, ("https://example.com",), None, None
                return False, (), None, None

            def detectAndDecode(self, candidate):
                return "", None, None

        detector = Detector()
        with (
            patch.object(decoder_module.cv2, "imread", return_value=image),
            patch.object(decoder_module.cv2, "QRCodeDetector", return_value=detector),
        ):
            result = decoder_module.decode_qr_image("unused.png")

        self.assertTrue(result["success"])
        self.assertEqual(result["decoded_data"][0]["data"], "https://example.com")
        self.assertTrue(any(np.array_equal(candidate, denoised) for candidate in detector.candidates))
        self.assertTrue(any(np.array_equal(candidate, thresholded) for candidate in detector.candidates))


if __name__ == "__main__":
    unittest.main()
