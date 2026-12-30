import secrets, string, uuid, json
from pathlib import Path
from config import TOKEN_DIR
from backend.database import create_token, add_event

def _id():
    return uuid.uuid4().hex[:12]

def create_decoy_credential(label="Decoy credential"):
    token_id = _id()
    username = "decoy_" + secrets.token_hex(3)
    password = "PHANTOM-DUMMY-" + secrets.token_urlsafe(12)
    create_token(token_id, "credential", label)
    # Store only the dummy credential and token id in a local decoy file.
    path = TOKEN_DIR / f"credential_{token_id}.txt"
    path.write_text(f"PHANTOM DECOY - NOT A REAL ACCOUNT\nToken ID: {token_id}\nUsername: {username}\nPassword: {password}\n", encoding="utf-8")
    return {"token_id": token_id, "username": username, "password": password, "file": path.name}

def create_decoy_file(label="Decoy document"):
    token_id = _id()
    path = TOKEN_DIR / f"decoy_{token_id}.txt"
    content = (
        "PHANTOM DECOY DOCUMENT - synthetic lab data only\n"
        f"Reference: {token_id}\n"
        "This file contains no real credentials or personal information.\n"
        "Lab note: backup inventory is maintained in the decoy environment.\n"
    )
    path.write_text(content, encoding="utf-8")
    create_token(token_id, "file", label)
    return {"token_id": token_id, "file": path.name, "path": str(path)}

def create_canary(label="Canary URL"):
    token_id = _id()
    create_token(token_id, "canary", label)
    return {"token_id": token_id, "trigger_path": f"/canary/{token_id}"}

def trigger_token(token_id, source_ip="127.0.0.1", source="canary"):
    tokens = {t["id"]: t for t in __import__("backend.database", fromlist=["list_tokens"]).list_tokens()}
    token = tokens.get(token_id)
    if not token or not token["active"]:
        return None
    return add_event("canary_trigger" if token["token_type"] == "canary" else "honeytoken_trigger",
                     f"Decoy asset accessed: {token['label']}", source_ip, source, "high",
                     {"token_type": token["token_type"], "label": token["label"]}, token_id)

def list_decoy_files():
    return [{"name": p.name, "size": p.stat().st_size} for p in TOKEN_DIR.glob("*.txt")]
