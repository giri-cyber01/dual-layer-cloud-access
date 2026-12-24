from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "cloud_storage"
KEYS_DIR = BASE_DIR / "keys"
DB_PATH = BASE_DIR / "access_control.db"
