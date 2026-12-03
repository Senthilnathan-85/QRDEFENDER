import os
import re
import shutil
import uuid
from pathlib import Path

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'webp'}
MAX_FILE_SIZE_MB = 5

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def validate_and_save_image(file, upload_folder):
    if not file or file.filename == '':
        return {"success": False, "error": "No file selected."}

    if not allowed_file(file.filename):
        return {"success": False, "error": "Invalid file type. Only PNG, JPG, and WEBP are allowed."}

    # Check file size (Read content length or stream)
    stream = getattr(file, "stream", None) or getattr(file, "file", file)
    stream.seek(0, os.SEEK_END)
    file_size = stream.tell() / (1024 * 1024)
    stream.seek(0)

    if file_size > MAX_FILE_SIZE_MB:
        return {"success": False, "error": f"File size exceeds limit of {MAX_FILE_SIZE_MB}MB."}

    filename = re.sub(r"[^A-Za-z0-9._-]", "_", Path(file.filename).name)
    if not filename:
        return {"success": False, "error": "Invalid file name."}
    os.makedirs(upload_folder, exist_ok=True)
    file_path = os.path.join(upload_folder, f"{uuid.uuid4().hex}_{filename}")
    with open(file_path, "wb") as destination:
        shutil.copyfileobj(stream, destination)

    return {"success": True, "file_path": file_path, "image_name": filename}