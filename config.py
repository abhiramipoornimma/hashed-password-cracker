import os

class Config:
    # Flask Secret Key
    SECRET_KEY = "super_secret_key_change_this"

    # Database Configuration
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    DATABASE = os.path.join(BASE_DIR, "database.db")

    # Upload Configuration
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5MB limit

    # Allowed Hash Algorithms
    ALLOWED_HASHES = ["md5", "sha1", "sha256", "sha512"]