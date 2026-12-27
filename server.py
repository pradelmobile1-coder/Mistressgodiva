#!/usr/bin/env python3
"""Small self-contained site + admin server for Mistressgodiva."""

import base64
import binascii
import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse
from xml.sax.saxutils import escape as xml_escape

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
ASSETS_DIR = ROOT / "site_assets"
TEMPLATE_PATH = ROOT / "site_template.html"
INDEX_PATH = ROOT / "index.html"
ADMIN_PATH = ROOT / "admin.html"
SITE_DATA_PATH = DATA_DIR / "site.json"
AUTH_PATH = DATA_DIR / "auth.json"

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_REQUEST_BYTES = 8 * 1024 * 1024
SESSION_TTL = 8 * 60 * 60
SESSIONS = {}
LOCK = threading.RLock()

SETTING_LIMITS = {
    "siteName": (1, 60),
    "handle": (1, 60),
    "tagline": (1, 180),
    "paymentLabel": (1, 40),
    "telegramHandle": (1, 40),
    "telegramUrl": (1, 500),
    "oneTimePrice": (1, 20),
    "livePrice": (1, 20),
    "liveNote": (1, 80),
    "tributePrice": (1, 20),
    "videoCallPrice": (1, 20),
    "discord1Url": (1, 500),
    "discord1Label": (1, 60),
    "discord2Url": (1, 500),
    "discord2Label": (1, 60),
    "xUrl": (1, 500),
    "facebookUrl": (1, 500),
}
URL_FIELDS = {
    "telegramUrl", "discord1Url", "discord2Url", "xUrl", "facebookUrl"
}


def atomic_write_text(path, text):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def atomic_write_json(path, value):
    atomic_write_text(path, json.dumps(value, ensure_ascii=False, indent=2))


def load_state():
    return json.loads(SITE_DATA_PATH.read_text(encoding="utf-8"))


def save_state(state):
    atomic_write_json(SITE_DATA_PATH, state)
    render_public()


def b64encode(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def b64decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def make_auth(password):
    salt = secrets.token_bytes(16)
    iterations = 200_000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return {
        "salt": b64encode(salt),
        "hash": b64encode(digest),
        "iterations": iterations,
    }


def save_auth(auth):
    atomic_write_json(AUTH_PATH, auth)


def load_auth():
    environment_password = os.environ.get("ADMIN_PASSWORD")
    if environment_password:
        auth = make_auth(environment_password)
        save_auth(auth)
        return auth
    if AUTH_PATH.exists():
        return json.loads(AUTH_PATH.read_text(encoding="utf-8"))

    password = secrets.token_urlsafe(12)
    auth = make_auth(password)
    save_auth(auth)
    print(f"Initial admin password: {password}", flush=True)
    return auth


AUTH = load_auth()


def verify_password(password):
    try:
        salt = b64decode(AUTH["salt"])
        expected = b64decode(AUTH["hash"])
        iterations = int(AUTH.get("iterations", 200_000))
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations
        )
        return hmac.compare_digest(actual, expected)
    except (KeyError, ValueError, TypeError, binascii.Error):
        return False


def create_session():
    now = time.time()
    with LOCK:
        for token, expiry in list(SESSIONS.items()):
            if expiry <= now:
                del SESSIONS[token]
        token = secrets.token_urlsafe(32)
        SESSIONS[token] = now + SESSION_TTL
        return token


def cookie_token(handler):
    jar = cookies.SimpleCookie()
    try:
        jar.load(handler.headers.get("Cookie", ""))
    except cookies.CookieError:
        return None
    morsel = jar.get("mg_session")
    return morsel.value if morsel else None


def is_authenticated(handler):
    token = cookie_token(handler)
    if not token:
        return False
    with LOCK:
        expiry = SESSIONS.get(token)
        if expiry and expiry > time.time():
            return True
        if expiry:
            del SESSIONS[token]
        return False


def placeholder_data_uri(width, height, label="MG"):
    radius = min(width, height) * 0.20
    font_size = min(width, height) * 0.16
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2b1c31"/><stop offset="1" stop-color="#100c14"/></linearGradient></defs>
<rect width="100%" height="100%" fill="url(#g)"/>
<circle cx="{width / 2}" cy="{height / 2}" r="{radius}" fill="none" stroke="#d8b56d" stroke-width="{max(2, min(width, height) * 0.008)}"/>
<text x="50%" y="50%" dominant-baseline="middle" text-anchor="middle" fill="#d8b56d" font-family="Georgia,serif" font-size="{font_size}">{xml_escape(label)}</text>
</svg>'''
    encoded = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return "data:image/svg+xml;base64," + encoded


def image_url(image, placeholder):
    if image and image.get("url"):
        return image["url"]
    return placeholder


def render_gallery(gallery):
    if not gallery:
        return '<p class="gallery-note">No gallery photos yet. Add photos from the admin dashboard.</p>'
    buttons = []
    for index, image in enumerate(gallery, start=1):
        url = html.escape(image.get("url", ""), quote=True)
        name = html.escape(image.get("name", f"Gallery photo {index}"), quote=True)
        buttons.append(
            f'<button class="gallery-item" type="button" data-full="{url}" '
            f'aria-label="Open gallery photo {index}">'
            f'<img src="{url}" alt="{name}" loading="lazy" />'
            f'<span>{index:02d}</span></button>'
        )
    return '<div class="gallery-grid">' + "".join(buttons) + "</div>"


def render_public():
    state = load_state()
    settings = state["settings"]
    images = state["images"]
    cover_placeholder = placeholder_data_uri(1100, 760)
    avatar_placeholder = placeholder_data_uri(320, 320)
    replacements = {
        "{{SITE_NAME}}": html.escape(settings["siteName"], quote=True),
        "{{HANDLE}}": html.escape(settings["handle"], quote=True),
        "{{TAGLINE}}": html.escape(settings["tagline"], quote=True),
        "{{COVER_URL}}": html.escape(image_url(images.get("cover"), cover_placeholder), quote=True),
        "{{AVATAR_URL}}": html.escape(image_url(images.get("avatar"), avatar_placeholder), quote=True),
        "{{ONE_TIME_PRICE}}": html.escape(settings["oneTimePrice"], quote=True),
        "{{LIVE_PRICE}}": html.escape(settings["livePrice"], quote=True),
        "{{LIVE_NOTE}}": html.escape(settings["liveNote"], quote=True),
        "{{TRIBUTE_PRICE}}": html.escape(settings["tributePrice"], quote=True),
        "{{VIDEO_CALL_PRICE}}": html.escape(settings["videoCallPrice"], quote=True),
        "{{PAYMENT_LABEL}}": html.escape(settings["paymentLabel"], quote=True),
        "{{TELEGRAM_HANDLE}}": html.escape(settings["telegramHandle"], quote=True),
        "{{TELEGRAM_URL}}": html.escape(settings["telegramUrl"], quote=True),
        "{{DISCORD1_URL}}": html.escape(settings["discord1Url"], quote=True),
        "{{DISCORD1_LABEL}}": html.escape(settings["discord1Label"], quote=True),
        "{{DISCORD2_URL}}": html.escape(settings["discord2Url"], quote=True),
        "{{DISCORD2_LABEL}}": html.escape(settings["discord2Label"], quote=True),
        "{{X_URL}}": html.escape(settings["xUrl"], quote=True),
        "{{FACEBOOK_URL}}": html.escape(settings["facebookUrl"], quote=True),
        "{{GALLERY_ITEMS}}": render_gallery(images.get("gallery", [])),
    }
    page = TEMPLATE_PATH.read_text(encoding="utf-8")
    for token, value in replacements.items():
        page = page.replace(token, value)
    if "{{" in page or "}}" in page:
        raise RuntimeError("Unreplaced template token")
    atomic_write_text(INDEX_PATH, page)
    return page


def clean_settings(payload):
    if not isinstance(payload, dict):
        raise ValueError("Settings must be an object")
    cleaned = {}
    for field, (minimum, maximum) in SETTING_LIMITS.items():
        value = payload.get(field)
        if not isinstance(value, str):
            raise ValueError(f"Missing setting: {field}")
        value = value.strip()
        if not minimum <= len(value) <= maximum:
            raise ValueError(f"Invalid length for {field}")
        cleaned[field] = value
    for field in URL_FIELDS:
        parsed = urlparse(cleaned[field])
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Invalid URL for {field}")
    return cleaned


def detect_image(raw):
    if raw.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return ".webp"
    raise ValueError("Only JPEG, PNG, and WebP images are allowed")


def delete_managed_image(image):
    if not image:
        return
    url = image.get("url", "")
    prefix = "/site_assets/"
    if not url.startswith(prefix):
        return
    name = url[len(prefix):]
    if not name or "/" in name or "\\" in name:
        return
    path = (ASSETS_DIR / name).resolve()
    if path.parent == ASSETS_DIR.resolve():
        path.unlink(missing_ok=True)


def upload_image(payload):
    if not isinstance(payload, dict):
        raise ValueError("Invalid upload")
    kind = payload.get("kind")
    if kind not in {"cover", "avatar", "gallery"}:
        raise ValueError("Invalid image type")
    encoded = payload.get("data")
    if not isinstance(encoded, str):
        raise ValueError("Missing image data")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Invalid image encoding")
    if not raw or len(raw) > MAX_UPLOAD_BYTES:
        raise ValueError("Image must be smaller than 5 MB")
    extension = detect_image(raw)
    original_name = str(payload.get("name", "image"))[:100]
    filename = f"{kind}_{secrets.token_hex(8)}{extension}"
    path = ASSETS_DIR / filename
    path.write_bytes(raw)

    try:
        with LOCK:
            state = load_state()
            old_images = []
            if kind in {"cover", "avatar"}:
                old = state["images"].get(kind)
                if old:
                    old_images.append(old)
                image = {
                    "id": f"img_{secrets.token_hex(8)}",
                    "url": f"/site_assets/{filename}",
                    "name": original_name,
                }
                state["images"][kind] = image
            else:
                gallery = state["images"].setdefault("gallery", [])
                if len(gallery) >= 12:
                    raise ValueError("Gallery limit is 12 images")
                image = {
                    "id": f"img_{secrets.token_hex(8)}",
                    "url": f"/site_assets/{filename}",
                    "name": original_name,
                }
                gallery.append(image)
            save_state(state)
        for old in old_images:
            delete_managed_image(old)
        return image
    except Exception:
        path.unlink(missing_ok=True)
        raise


def delete_image(image_id):
    if not isinstance(image_id, str) or not image_id:
        raise ValueError("Missing image id")
    with LOCK:
        state = load_state()
        removed = None
        for key in ("cover", "avatar"):
            current = state["images"].get(key)
            if current and current.get("id") == image_id:
                removed = current
                state["images"][key] = None
        gallery = state["images"].get("gallery", [])
        remaining = [item for item in gallery if item.get("id") != image_id]
        if len(remaining) != len(gallery):
            removed = next(item for item in gallery if item.get("id") == image_id)
            state["images"]["gallery"] = remaining
        if not removed:
            raise ValueError("Image not found")
        save_state(state)
    delete_managed_image(removed)


class Handler(BaseHTTPRequestHandler):
    server_version = "MistressSite/1.0"

    def log_message(self, format_string, *args):
        print(f"{self.address_string()} - {format_string % args}", flush=True)

    def send_bytes(self, status, body, content_type, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in extra_headers or []:
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_bytes(
            status,
            body,
            "application/json; charset=utf-8",
            [("Cache-Control", "no-store")] + (extra_headers or []),
        )

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid request length")
        if length <= 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("Invalid or too-large request")
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Invalid JSON")

    def require_auth(self):
        if is_authenticated(self):
            return True
        self.send_json(401, {"error": "Authentication required"})
        return False

    def do_GET(self):
        path = unquote(urlparse(self.path).path)
        if path in {"/", "/index.html"}:
            if not INDEX_PATH.exists():
                render_public()
            self.send_bytes(
                200,
                INDEX_PATH.read_bytes(),
                "text/html; charset=utf-8",
                [("Cache-Control", "no-cache")],
            )
            return
        if path in {"/admin", "/admin/", "/admin.html"}:
            self.send_bytes(
                200,
                ADMIN_PATH.read_bytes(),
                "text/html; charset=utf-8",
                [("Cache-Control", "no-cache")],
            )
            return
        if path.startswith("/site_assets/"):
            name = Path(path).name
            if path != f"/site_assets/{name}":
                self.send_json(404, {"error": "Not found"})
                return
            asset = ASSETS_DIR / name
            if not asset.is_file():
                self.send_json(404, {"error": "Not found"})
                return
            content_types = {
                ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
                ".png": "image/png", ".webp": "image/webp",
            }
            content_type = content_types.get(asset.suffix.lower(), "application/octet-stream")
            self.send_bytes(200, asset.read_bytes(), content_type)
            return
        if path == "/api/session":
            self.send_json(200, {"authenticated": is_authenticated(self)})
            return
        if path == "/api/state":
            if self.require_auth():
                self.send_json(200, load_state())
            return
        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        path = unquote(urlparse(self.path).path)
        try:
            if path == "/api/login":
                payload = self.read_json()
                password = payload.get("password", "") if isinstance(payload, dict) else ""
                if not isinstance(password, str) or not verify_password(password):
                    self.send_json(401, {"error": "Incorrect password"})
                    return
                token = create_session()
                cookie = f"mg_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL}"
                self.send_json(200, {"ok": True}, [("Set-Cookie", cookie)])
                return
            if path == "/api/logout":
                token = cookie_token(self)
                with LOCK:
                    SESSIONS.pop(token, None)
                cookie = "mg_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
                self.send_json(200, {"ok": True}, [("Set-Cookie", cookie)])
                return
            if path == "/api/settings":
                if not self.require_auth():
                    return
                settings = clean_settings(self.read_json())
                with LOCK:
                    state = load_state()
                    state["settings"] = settings
                    save_state(state)
                self.send_json(200, {"ok": True})
                return
            if path == "/api/upload":
                if not self.require_auth():
                    return
                image = upload_image(self.read_json())
                self.send_json(200, {"ok": True, "image": image})
                return
            if path == "/api/delete":
                if not self.require_auth():
                    return
                payload = self.read_json()
                image_id = payload.get("id") if isinstance(payload, dict) else None
                delete_image(image_id)
                self.send_json(200, {"ok": True})
                return
            if path == "/api/password":
                if not self.require_auth():
                    return
                payload = self.read_json()
                current = payload.get("currentPassword", "") if isinstance(payload, dict) else ""
                new = payload.get("newPassword", "") if isinstance(payload, dict) else ""
                if not isinstance(current, str) or not verify_password(current):
                    self.send_json(403, {"error": "Current password is incorrect"})
                    return
                if not isinstance(new, str) or len(new) < 8:
                    self.send_json(400, {"error": "New password must be at least 8 characters"})
                    return
                AUTH.clear()
                AUTH.update(make_auth(new))
                save_auth(AUTH)
                with LOCK:
                    SESSIONS.clear()
                cookie = "mg_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
                self.send_json(200, {"ok": True, "loggedOut": True}, [("Set-Cookie", cookie)])
                return
            self.send_json(404, {"error": "Not found"})
        except ValueError as error:
            self.send_json(400, {"error": str(error)})
        except Exception as error:
            print(f"Request error: {error}", flush=True)
            self.send_json(500, {"error": "Server error"})


def main():
    DATA_DIR.mkdir(exist_ok=True)
    ASSETS_DIR.mkdir(exist_ok=True)
    render_public()
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"Public site: http://0.0.0.0:{port}/", flush=True)
    print(f"Admin dashboard: http://0.0.0.0:{port}/admin", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
