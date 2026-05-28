from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Optional
import json
import os
import time
import uuid
import hashlib
import hmac
import base64

app = FastAPI(title="VotePulse API")

# ── CORS (allow GitHub Pages frontend) ───────────────────────────────────────
FRONTEND_URL = os.getenv("FRONTEND_URL", "*")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_URL] if FRONTEND_URL != "*" else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Simple file-based storage (persists on Render disk or swap to SQLite) ────
DATA_FILE = os.getenv("DATA_FILE", "data.json")
SECRET    = os.getenv("SECRET_KEY", "changeme-use-a-long-random-string")

def load_db() -> dict:
    if os.path.exists(DATA_FILE):
        with open(DATA_FILE, "r") as f:
            return json.load(f)
    return {"users": {}, "propositions": []}

def save_db(db: dict):
    with open(DATA_FILE, "w") as f:
        json.dump(db, f, indent=2)

# ── Token helpers (simple HMAC tokens, no extra deps) ────────────────────────
def make_token(username: str) -> str:
    payload = f"{username}:{int(time.time()) + 86400 * 30}"  # 30-day expiry
    sig = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    raw = f"{payload}:{sig}"
    return base64.b64encode(raw.encode()).decode()

def verify_token(token: str) -> Optional[str]:
    try:
        raw = base64.b64decode(token.encode()).decode()
        parts = raw.rsplit(":", 2)
        if len(parts) != 3:
            return None
        username, expires, sig = parts
        expected = hmac.new(SECRET.encode(), f"{username}:{expires}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        if int(expires) < time.time():
            return None
        return username
    except Exception:
        return None

def hash_password(pw: str) -> str:
    return hashlib.sha256((SECRET + pw).encode()).hexdigest()

# ── Auth dependency ───────────────────────────────────────────────────────────
security = HTTPBearer(auto_error=False)

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if not credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")
    username = verify_token(credentials.credentials)
    if not username:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    db = load_db()
    if username not in db["users"]:
        raise HTTPException(status_code=401, detail="User not found")
    return db["users"][username]

def get_optional_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if not credentials:
        return None
    username = verify_token(credentials.credentials)
    if not username:
        return None
    db = load_db()
    return db["users"].get(username)

# ── Pydantic models ───────────────────────────────────────────────────────────
class RegisterRequest(BaseModel):
    username: str
    display_name: str
    password: str

class LoginRequest(BaseModel):
    username: str
    password: str

class PropositionCreate(BaseModel):
    title: str
    description: str
    category: str

class VoteRequest(BaseModel):
    direction: str  # "up" or "down"

# ── Auth routes ───────────────────────────────────────────────────────────────
@app.post("/auth/register", status_code=201)
def register(body: RegisterRequest):
    if len(body.username) < 3:
        raise HTTPException(400, "Username must be at least 3 characters")
    if len(body.password) < 6:
        raise HTTPException(400, "Password must be at least 6 characters")
    if not body.display_name.strip():
        raise HTTPException(400, "Display name is required")

    db = load_db()
    key = body.username.lower().strip()
    if key in db["users"]:
        raise HTTPException(409, "Username already taken")

    db["users"][key] = {
        "username": key,
        "display_name": body.display_name.strip(),
        "password_hash": hash_password(body.password),
        "joined": int(time.time()),
        "votes": {}
    }
    save_db(db)
    token = make_token(key)
    return {"token": token, "username": key, "display_name": body.display_name.strip()}

@app.post("/auth/login")
def login(body: LoginRequest):
    db = load_db()
    key = body.username.lower().strip()
    user = db["users"].get(key)
    if not user or user["password_hash"] != hash_password(body.password):
        raise HTTPException(401, "Invalid username or password")
    token = make_token(key)
    return {"token": token, "username": key, "display_name": user["display_name"]}

@app.get("/auth/me")
def me(current_user=Depends(get_current_user)):
    return {
        "username": current_user["username"],
        "display_name": current_user["display_name"],
        "joined": current_user["joined"],
        "votes": current_user["votes"]
    }

# ── Proposition routes ────────────────────────────────────────────────────────
VALID_CATEGORIES = {"Policy", "Social", "Technology", "Environment", "Economy", "Community", "Other"}

@app.get("/propositions")
def list_propositions(sort: str = "hot", current_user=Depends(get_optional_user)):
    db = load_db()
    props = db["propositions"]

    # Attach user's vote status
    user_votes = current_user["votes"] if current_user else {}
    enriched = []
    for p in props:
        ep = dict(p)
        ep["user_vote"] = user_votes.get(p["id"])
        ep["is_promoted"] = p["score"] >= 5
        enriched.append(ep)

    if sort == "new":
        enriched.sort(key=lambda p: p["created"], reverse=True)
    elif sort == "top":
        enriched.sort(key=lambda p: p["score"], reverse=True)
    elif sort == "promoted":
        enriched = [p for p in enriched if p["is_promoted"]]
        enriched.sort(key=lambda p: p["score"], reverse=True)
    else:  # hot
        enriched.sort(key=lambda p: p["score"] + p["upvotes"] * 0.5, reverse=True)

    return enriched

@app.post("/propositions", status_code=201)
def create_proposition(body: PropositionCreate, current_user=Depends(get_current_user)):
    if not body.title.strip():
        raise HTTPException(400, "Title is required")
    if not body.description.strip():
        raise HTTPException(400, "Description is required")
    if body.category not in VALID_CATEGORIES:
        raise HTTPException(400, f"Invalid category")

    db = load_db()
    prop = {
        "id": str(uuid.uuid4()),
        "title": body.title.strip(),
        "description": body.description.strip(),
        "category": body.category,
        "author": current_user["username"],
        "author_name": current_user["display_name"],
        "created": int(time.time()),
        "upvotes": 0,
        "downvotes": 0,
        "score": 0
    }
    db["propositions"].insert(0, prop)
    save_db(db)
    return prop

@app.post("/propositions/{prop_id}/vote")
def vote(prop_id: str, body: VoteRequest, current_user=Depends(get_current_user)):
    if body.direction not in ("up", "down"):
        raise HTTPException(400, "Direction must be 'up' or 'down'")

    db = load_db()
    prop = next((p for p in db["propositions"] if p["id"] == prop_id), None)
    if not prop:
        raise HTTPException(404, "Proposition not found")

    username = current_user["username"]
    user = db["users"][username]
    prev = user["votes"].get(prop_id)

    if prev == body.direction:
        # Toggle off
        if body.direction == "up":
            prop["upvotes"] -= 1; prop["score"] -= 1
        else:
            prop["downvotes"] -= 1; prop["score"] += 1
        del user["votes"][prop_id]
        action = "removed"
    else:
        # Undo previous
        if prev == "up":   prop["upvotes"] -= 1;   prop["score"] -= 1
        if prev == "down": prop["downvotes"] -= 1;  prop["score"] += 1
        # Apply new
        if body.direction == "up":   prop["upvotes"] += 1;   prop["score"] += 1
        else:                         prop["downvotes"] += 1;  prop["score"] -= 1
        user["votes"][prop_id] = body.direction
        action = "voted"

    save_db(db)
    return {"action": action, "score": prop["score"], "upvotes": prop["upvotes"], "downvotes": prop["downvotes"]}

# ── Profile routes ────────────────────────────────────────────────────────────
@app.get("/profile/{username}")
def get_profile(username: str):
    db = load_db()
    user = db["users"].get(username.lower())
    if not user:
        raise HTTPException(404, "User not found")
    my_props = [p for p in db["propositions"] if p["author"] == username.lower()]
    return {
        "username": user["username"],
        "display_name": user["display_name"],
        "joined": user["joined"],
        "proposition_count": len(my_props),
        "votes_cast": len(user["votes"]),
        "total_score": sum(p["score"] for p in my_props),
        "promoted_count": sum(1 for p in my_props if p["score"] >= 5),
        "propositions": sorted(my_props, key=lambda p: p["score"], reverse=True)
    }

@app.get("/")
def root():
    return {"status": "VotePulse API running"}
