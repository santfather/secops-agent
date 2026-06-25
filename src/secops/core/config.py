import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = PROJECT_ROOT / "data"
PLAYBOOKS_DIR = DATA_DIR / "playbooks"

OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "phi3:mini")
OLLAMA_TIMEOUT = float(os.environ.get("OLLAMA_TIMEOUT", "60"))

API_HOST = os.environ.get("SECOPS_HOST", "127.0.0.1")
API_PORT = int(os.environ.get("SECOPS_PORT", "8081"))
