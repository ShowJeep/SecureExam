"""Tiny JSON file storage. Everything lives in the data/ folder."""
import json
import os
from pathlib import Path

# SECUREEXAM_DATA lets tests/demo use a temporary folder instead of data/
DATA = Path(os.environ.get("SECUREEXAM_DATA") or Path(__file__).resolve().parent.parent / "data")
KEYS = DATA / "private_keys"      # stands for "keys kept by the user" (never sent to server logic of others)
PAPERS = DATA / "papers"          # encrypted papers only
for folder in (DATA, KEYS, PAPERS):
    folder.mkdir(parents=True, exist_ok=True)


def load(path, default=None):
    path = Path(path)
    return json.loads(path.read_text()) if path.exists() else default


def save(path, obj):
    Path(path).write_text(json.dumps(obj))
