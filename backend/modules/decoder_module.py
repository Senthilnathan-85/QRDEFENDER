import cv2

def decode_qr_image(image_path):
    # Read image using OpenCV
    image = cv2.imread(image_path)
    if image is None:
        return {"success": False, "error": "Corrupted or invalid image file."}

    detector = cv2.QRCodeDetector()
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    images_to_check = [image, gray]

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

    if not results:
        return {"success": False, "error": "No QR code detected in the image."}

    return {"success": True, "decoded_data": results}