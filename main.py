
import asyncio
import ipaddress
from contextlib import asynccontextmanager
import os
import asyncio
from pathlib import Path

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from config import HOST, PORT

from backend.database import (
    init_db,
    add_event,
    list_events,
    counts,
    list_tokens
)

from backend.deception import (
    create_decoy_credential,
    create_decoy_file,
    create_canary,
    trigger_token,
    list_decoy_files
)

from backend.ai_analyst import analyze_events
from backend.threat_intelligence import analyze_threats
from backend.live_monitor import live_monitor
from backend.ssh_honeypot import SSHHoneypot


# ==========================================
# LOCALHOST SECURITY CONFIGURATION
# ==========================================

def validate_bind_address():
    if HOST.lower() == "localhost":
        return

    try:
        address = ipaddress.ip_address(HOST)
    except ValueError:
        raise RuntimeError(
            "PHANTOM must bind to a valid loopback address."
        )

    if not address.is_loopback:
        raise RuntimeError(
            "SECURITY ERROR: PHANTOM only allows localhost binding."
        )

    if not 1 <= PORT <= 65535:
        raise RuntimeError("Invalid PHANTOM port.")


validate_bind_address()

ALLOWED_HOSTS = {
    f"127.0.0.1:{PORT}",
    f"localhost:{PORT}",
    f"[::1]:{PORT}"
}

ALLOWED_ORIGINS = {
    f"http://127.0.0.1:{PORT}",
    f"http://localhost:{PORT}",
    f"http://[::1]:{PORT}"
}


# ==========================================
# HOST AND ORIGIN SECURITY MIDDLEWARE
# ==========================================

class LocalSecurityMiddleware:

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):

        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        headers = {
            key.decode("latin1").lower():
            value.decode("latin1")
            for key, value in scope.get("headers", [])
        }

        host = headers.get("host", "").lower()
        origin = headers.get("origin")

        # Validate Host header
        if host not in ALLOWED_HOSTS:

            if scope["type"] == "websocket":
                await send({
                    "type": "websocket.close",
                    "code": 1008
                })
                return

            response = JSONResponse(
                {"error": "Invalid host"},
                status_code=400
            )

            await response(scope, receive, send)
            return

        # Validate browser Origin
        if scope["type"] == "websocket":

            if origin not in ALLOWED_ORIGINS:
                await send({
                    "type": "websocket.close",
                    "code": 1008
                })
                return

        elif origin is not None:

            if origin not in ALLOWED_ORIGINS:
                response = JSONResponse(
                    {"error": "Cross-origin request rejected"},
                    status_code=403
                )

                await response(scope, receive, send)
                return

        await self.app(scope, receive, send)


# ==========================================
# APPLICATION LIFESPAN
# ==========================================

@asynccontextmanager
async def lifespan(app: FastAPI):

    init_db()

    live_monitor.set_loop(asyncio.get_running_loop())

    ssh_honeypot = SSHHoneypot(
        host="127.0.0.1",
        port=2222
    )

    app.state.ssh_honeypot = ssh_honeypot
    ssh_honeypot.start()

    add_event(
        "system",
        "PHANTOM v1.3 started",
        HOST,
        "system",
        "low",
        {"bind": HOST}
    )

    try:
        yield

    finally:
        ssh_honeypot.stop()


# ==========================================
# FASTAPI APPLICATION
# ==========================================

app = FastAPI(
    title="CODE HUNTER PHANTOM v1.3",
    lifespan=lifespan
)

app.add_middleware(LocalSecurityMiddleware)

app.mount(
    "/static",
    StaticFiles(directory="frontend"),
    name="static"
)


# ==========================================
# DASHBOARD
# ==========================================

@app.get("/", response_class=HTMLResponse)
def home():

    return Path("frontend/index.html").read_text(
        encoding="utf-8"
    )


# ==========================================
# WEBSOCKET LIVE MONITORING
# ==========================================

@app.websocket("/ws/events")
async def websocket_events(websocket: WebSocket):

    await live_monitor.connect(websocket)

    try:

        await websocket.send_json({
            "type": "connection",
            "status": "connected",
            "message": "PHANTOM Live Monitoring Active"
        })

        while True:

            message = await websocket.receive_text()

            if message == "ping":
                await websocket.send_text("pong")

    except WebSocketDisconnect:
        await live_monitor.disconnect(websocket)

    except Exception:
        await live_monitor.disconnect(websocket)


# ==========================================
# DASHBOARD API
# ==========================================

@app.get("/api/overview")
def overview():

    return {
        "status": "online",
        **counts(),
        "tokens": len(list_tokens())
    }


@app.get("/api/events")
def events(limit: int = 100):

    limit = max(1, min(limit, 500))

    return list_events(limit)


@app.get("/api/tokens")
def tokens():

    return list_tokens()


@app.get("/api/files")
def files():

    return list_decoy_files()


@app.get("/api/threat-intelligence")
def threat_intelligence():

    recent_events = list_events(100)

    return analyze_threats(recent_events)


# ==========================================
# DECOY CREATION
# ==========================================

@app.post("/api/decoys/credential")
def new_credential():

    result = create_decoy_credential()

    add_event(
        "decoy_created",
        "A dummy credential decoy was created",
        HOST,
        "dashboard",
        "low",
        {
            "token_id": result["token_id"],
            "file": result["file"]
        }
    )

    return result


@app.post("/api/decoys/file")
def new_file():

    result = create_decoy_file()

    add_event(
        "decoy_created",
        "A dummy decoy file was created",
        HOST,
        "dashboard",
        "low",
        {
            "token_id": result["token_id"],
            "file": result["file"]
        }
    )

    return result


@app.post("/api/decoys/canary")
def new_canary(request: Request):

    result = create_canary()

    add_event(
        "decoy_created",
        "A canary URL was created",
        HOST,
        "dashboard",
        "low",
        {"token_id": result["token_id"]}
    )

    result["url"] = (
        str(request.base_url).rstrip("/")
        + result["trigger_path"]
    )

    return result


# ==========================================
# CANARY TRIGGER
# ==========================================

@app.get("/canary/{token_id}")
def canary_trigger(token_id: str, request: Request):

    event = trigger_token(
        token_id,
        request.client.host if request.client else "unknown",
        "canary_url"
    )

    if not event:

        return JSONResponse(
            {"message": "Unknown or inactive token"},
            status_code=404
        )

    return {
        "message": "Canary trigger recorded. This is a decoy endpoint."
    }


# ==========================================
# HTTP HONEYPOT
# ==========================================

@app.get("/decoy/admin", response_class=HTMLResponse)
def decoy_admin(request: Request):

    add_event(
        "http_honeypot_access",
        "Decoy admin page accessed",
        request.client.host if request.client else "unknown",
        "http_honeypot",
        "medium",
        {
            "path": "/decoy/admin",
            "method": "GET"
        }
    )

    return """
    <h2>Internal Admin Portal</h2>
    <p>Decoy environment. No real data.</p>

    <form method='post' action='/decoy/login'>
        <input name='username' placeholder='Username'>
        <input name='password' type='password'>
        <button>Sign in</button>
    </form>
    """


@app.post("/decoy/login")
async def decoy_login(request: Request):

    form = await request.form()

    username = str(form.get("username", ""))[:80]

    add_event(
        "http_honeypot_login",
        "Decoy web login attempt (password not stored)",
        request.client.host if request.client else "unknown",
        "http_honeypot",
        "high",
        {
            "username": username,
            "result": "rejected"
        }
    )

    return JSONResponse(
        {"message": "Invalid credentials"},
        status_code=401
    )


# ==========================================
# AI SECURITY ANALYSIS
# ==========================================

@app.post("/api/analyze")
def analyze():

    return analyze_events(list_events(30))


# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/health")
def health():

    return {
        "status": "ok",
        "version": "1.3",
        "bind": HOST,
        "port": PORT,
        "security": "localhost_only"
    }


# ==========================================
# APPLICATION START
# ==========================================

if __name__ == "__main__":

    import uvicorn

    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        reload=False
    )
