import cv2

def decode_qr_image(image_path):
    # Read image using OpenCV
    image = cv2.imread(image_path)
    if image is None:
        return {"success": False, "error": "Corrupted or invalid image file."}

    detector = cv2.QRCodeDetector()
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)

    _, decoded_info, _, _ = detector.detectAndDecodeMulti(image)
    if not any(decoded_info):
        _, decoded_info, _, _ = detector.detectAndDecodeMulti(gray)

    if not any(decoded_info):
        decoded_data, _, _ = detector.detectAndDecode(image)
        decoded_info = (decoded_data,) if decoded_data else ()

    if not any(decoded_info):
        decoded_data, _, _ = detector.detectAndDecode(gray)
        decoded_info = (decoded_data,) if decoded_data else ()

    if not any(decoded_info):
        return {"success": False, "error": "No QR code detected in the image."}

    results = []
    for qr_data in decoded_info:
        if not qr_data:
            continue
        results.append({
            "data": qr_data,
            "type": "QRCODE"
        })

    return {"success": True, "decoded_data": results}