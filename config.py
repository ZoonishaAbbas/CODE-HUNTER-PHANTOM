
from pathlib import Path
import os
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent

# Load environment variables from .env
load_dotenv(ROOT / ".env")

# Project directories
DATA_DIR = ROOT / "data"
LOG_DIR = ROOT / "logs"
REPORT_DIR = DATA_DIR / "reports"
TOKEN_DIR = ROOT / "honeytokens"
DB_PATH = DATA_DIR / "phantom.db"

# Server settings
HOST = os.getenv("PHANTOM_HOST", "127.0.0.1")
PORT = int(os.getenv("PHANTOM_PORT", "8088"))

# AI provider settings
AI_PROVIDER = os.getenv("AI_PROVIDER", "groq").lower()

# Groq settings
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")

# Ollama settings
OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://127.0.0.1:11434/api/generate"
)
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:3b")

# Create required directories
for folder in (DATA_DIR, LOG_DIR, REPORT_DIR, TOKEN_DIR):
    folder.mkdir(parents=True, exist_ok=True)
