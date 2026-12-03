import cv2
import os
from pathlib import Path


_PYZBAR_DLL_DIRECTORY_HANDLES = []


def _load_pyzbar_decoder():
    """Load PyZBar after registering its Windows DLL search directories."""
    import pyzbar

    if os.name == "nt" and hasattr(os, "add_dll_directory"):
        package_dir = Path(pyzbar.__file__).resolve().parent
        configured_dir = os.getenv("PYZBAR_DLL_DIR", "").strip()
        dll_directories = [
            Path(configured_dir) if configured_dir else None,
            package_dir,
            package_dir / "pyzbar.libs",
        ]
        for dll_directory in dll_directories:
            if dll_directory and dll_directory.is_dir():
                try:
                    _PYZBAR_DLL_DIRECTORY_HANDLES.append(
                        os.add_dll_directory(str(dll_directory))
                    )
                except OSError:
                    pass

    from pyzbar.pyzbar import decode
    return decode

def decode_qr_image(image_path):
    # Read image using OpenCV
    image = cv2.imread(image_path)
    if image is None:
        return {"success": False, "error": "Corrupted or invalid image file."}

    detector = cv2.QRCodeDetector()
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    images_to_check = [image, gray]

    min_dimension = min(gray.shape)
    if min_dimension >= 3:
        denoised = cv2.medianBlur(gray, 3)
        images_to_check.append(denoised)

        block_size = min(31, min_dimension)
        if block_size % 2 == 0:
            block_size -= 1
        if block_size >= 3:
            thresholded = cv2.adaptiveThreshold(
                denoised,
                255,
                cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                cv2.THRESH_BINARY,
                block_size,
                5
            )
            images_to_check.append(thresholded)

    if max(image.shape[:2]) <= 500:
        scale = 6
        enlarged = cv2.resize(
            gray,
            None,
            fx=scale,
            fy=scale,
            interpolation=cv2.INTER_CUBIC
        )
        border = scale * 4
        images_to_check.append(
            cv2.copyMakeBorder(
                enlarged,
                border,
                border,
                border,
                border,
                cv2.BORDER_CONSTANT,
                value=255
            )
        )

    results = []
    seen_payloads = set()
    for candidate in images_to_check:
        try:
            _, decoded_info, _, _ = detector.detectAndDecodeMulti(candidate)
        except cv2.error:
            decoded_info = ()

        if not any(decoded_info):
            decoded_data, _, _ = detector.detectAndDecode(candidate)
            decoded_info = (decoded_data,) if decoded_data else ()

        for qr_data in decoded_info:
            if qr_data and qr_data not in seen_payloads:
                seen_payloads.add(qr_data)
                results.append({"data": qr_data, "type": "QRCODE"})

    # PyZBar is an optional fallback. On Windows, its Python package also
    # needs the native ZBar library; if that library is missing, keep the
    # OpenCV result (or the normal no-code response) without failing the scan.
    if not results:
        try:
            from PIL import Image
            pyzbar_decode = _load_pyzbar_decoder()

            with Image.open(image_path) as pil_image:
                pyzbar_results = pyzbar_decode(pil_image)
            for item in pyzbar_results:
                qr_data = item.data.decode("utf-8", errors="replace")
                if qr_data and qr_data not in seen_payloads:
                    seen_payloads.add(qr_data)
                    results.append({"data": qr_data, "type": "QRCODE"})
        except (ImportError, OSError):
            # pyzbar can be installed while its native ZBar DLL is unavailable.
            pass
        except Exception:
            # A malformed image or decoder error should not break the API.
            pass

    if not results:
        return {"success": False, "error": "No QR code detected in the image."}

    return {"success": True, "decoded_data": results}
