import os
from werkzeug.utils import secure_filename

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
    file.seek(0, os.SEEK_END)
    file_size = file.tell() / (1024 * 1024)  # Size in MB
    file.seek(0)  # Reset stream position

    if file_size > MAX_FILE_SIZE_MB:
        return {"success": False, "error": f"File size exceeds limit of {MAX_FILE_SIZE_MB}MB."}

    filename = secure_filename(file.filename)
    os.makedirs(upload_folder, exist_ok=True)
    file_path = os.path.join(upload_folder, filename)
    file.save(file_path)

    return {"success": True, "file_path": file_path}