"""Bang Bang Private — HTTP + login + static + start policy/socket threads."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import json
import logging
import sys
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = Path(__file__).resolve().parents[1]
WWW = ROOT / "www"
DATA = ROOT / "data"

sys.path.insert(0, str(Path(__file__).resolve().parent))


from auth_store import Store
from storage_import import initialize
from storage import connection, SCHEMA_VERSION
from server_logging import configure, get_logger, LEVELS

log = get_logger('http')

STORE = Store()


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WWW), **kwargs)

    # --- Security hardening (local audit patch) ---------------------------------
    MAX_BODY = 1 << 20  # 1 MiB; game JSON requests are tiny
    # Optional public exposure through a tunnel (off unless BB_PUBLIC_HOST is set).
    PUBLIC_HOST = os.environ.get('BB_PUBLIC_HOST', '').strip().lower()
    PUBLIC_USERS = {u.strip() for u in os.environ.get('BB_PUBLIC_USERS', '').split(',') if u.strip()}

    def _is_public(self) -> bool:
        h = self.headers
        return bool(self.PUBLIC_HOST and (
            (h.get('Host') or '').strip().lower() == self.PUBLIC_HOST
            or h.get('Cf-Connecting-Ip') or h.get('Cf-Ray') or h.get('X-Forwarded-For')))

    def parse_request(self) -> bool:
        """Reject foreign Host headers on loopback servers (DNS-rebinding defence)."""
        if not super().parse_request():
            return False
        bound = self.server.server_address[0]
        if bound in ('127.0.0.1', '::1', 'localhost'):
            port = self.server.server_address[1]
            allowed = {f'127.0.0.1:{port}', f'localhost:{port}', f'[::1]:{port}'}
            host = (self.headers.get('Host') or '').strip().lower()
            if self._is_public():
                # Tunnelled request: only the configured public host, and never the admin surface.
                if host != self.PUBLIC_HOST:
                    self.send_error(421, 'Misdirected Request')
                    return False
                from urllib.parse import unquote
                import posixpath
                clean = posixpath.normpath(unquote(urlparse(self.path).path))
                if clean.startswith('/admin') or clean.startswith('/api/admin') or clean.startswith('/bots'):
                    self.send_error(404, 'Not found')
                    return False
            elif host not in allowed:
                self.send_error(421, 'Misdirected Request')
                return False
        return True

    # ---- static-file speed: gzip for text-like files + browser caching -----------------
    # The game fetches ~180 MB of JSON catalogs and a 14 MB wasm per session. They shrink
    # 8-15x with gzip, which matters most behind a slow/high-latency tunnel. Compressed copies
    # are built once and cached on disk (data/_gzcache); png/jpg/mp3 are already compressed.
    GZIP_EXT = {".json", ".js", ".mjs", ".wasm", ".css", ".html", ".svg", ".xml", ".txt", ".map"}
    CACHE_LONG = {".png", ".jpg", ".jpeg", ".webp", ".mp3", ".ogg", ".swf", ".wasm", ".json"}
    _gz_lock = threading.Lock()

    def send_response(self, code, message=None):
        self._status = code
        super().send_response(code, message)

    def end_headers(self):
        if getattr(self, "_status", 0) == 200 and self.command in ("GET", "HEAD") \
                and not self.path.startswith(("/api/", "/capi", "/health", "/admin")):
            ext = os.path.splitext(urlparse(self.path).path)[1].lower()
            if ext in self.CACHE_LONG:
                self.send_header("Cache-Control", "public, max-age=86400")
        super().end_headers()

    def send_head(self):
        path = self.translate_path(self.path)
        ext = os.path.splitext(path)[1].lower()
        if (ext not in self.GZIP_EXT or "gzip" not in (self.headers.get("Accept-Encoding") or "").lower()
                or self.headers.get("Range") or not os.path.isfile(path)):
            return super().send_head()
        try:
            st = os.stat(path)
            if st.st_size < 2048:
                return super().send_head()
            key = hashlib.sha1(f"{path}|{st.st_mtime_ns}|{st.st_size}".encode()).hexdigest()
            cache = DATA / "_gzcache"
            gz_path = cache / (key + ".gz")
            if not gz_path.exists():
                with self._gz_lock:
                    if not gz_path.exists():
                        cache.mkdir(parents=True, exist_ok=True)
                        tmp = cache / (key + ".tmp")
                        with open(path, "rb") as src, gzip.GzipFile(str(tmp), "wb", compresslevel=6, mtime=0) as out:
                            while True:
                                chunk = src.read(1 << 20)
                                if not chunk:
                                    break
                                out.write(chunk)
                        os.replace(tmp, gz_path)
            f = open(gz_path, "rb")
            size = os.fstat(f.fileno()).st_size
        except OSError:
            return super().send_head()
        ims = self.headers.get("If-Modified-Since")
        if ims:
            from email.utils import parsedate_to_datetime
            try:
                if int(st.st_mtime) <= int(parsedate_to_datetime(ims).timestamp()):
                    f.close()
                    self.send_response(304)
                    self.end_headers()
                    return None
            except (TypeError, ValueError):
                pass
        self.send_response(200)
        self.send_header("Content-Type", self.guess_type(path))
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(size))
        self.send_header("Last-Modified", self.date_time_string(st.st_mtime))
        self.end_headers()
        return f

    def list_directory(self, path):
        self.send_error(404, 'Not found')
        return None

    def end_headers(self) -> None:
        path = urlparse(getattr(self, 'path', '')).path
        import admin_buff
        if admin_buff.page_path(path):
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")
        super().end_headers()

    def _redirect_to_html5(self, path: str) -> bool:
        """Public visitors get the HTML5 client; the root page is the Flash launcher,
        which current browsers cannot run."""
        if path not in ("/", "/index.html") or not self._is_public():
            return False
        self.send_response(302)
        self.send_header("Location", "/html5/")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()
        return True

    def do_HEAD(self) -> None:
        path = urlparse(self.path).path
        if self._redirect_to_html5(path):
            return
        import admin_buff
        if path.startswith('/api/admin/'):
            return admin_buff.handle(self)
        if admin_buff.page_path(path):
            if not admin_buff.protect_page(self):
                return
        super().do_HEAD()

    def log_message(self, fmt: str, *args) -> None:
        log.info('[http] ' + fmt, *args)

    def log_request(self, code='-', size='-') -> None:
        status = int(code) if str(code).isdigit() else 0
        level = logging.ERROR if status >= 500 else logging.WARNING if status >= 400 else logging.INFO
        if not log.isEnabledFor(level):
            return
        # Log status failures, including JSON responses that do not call send_error.
        # Avoid copying query tokens into persistent diagnostics.
        log.log(level, '[http] %s %s %s %s', self.command,
                urlparse(getattr(self, 'path', '')).path, code, size)

    def log_error(self, fmt: str, *args) -> None:
        # The status/path is recorded once by log_request().
        log.debug('[http] ' + fmt, *args)

    def _json(self, code: int, obj: dict, set_cookie: str | None = None, clear_cookie: bool = False) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if clear_cookie:
            self.send_header(
                "Set-Cookie",
                "bb_web_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
            )
        elif set_cookie:
            self.send_header(
                "Set-Cookie",
                f"bb_web_session={set_cookie}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax"
                + ("; Secure" if self.PUBLIC_HOST and (self.headers.get('Host') or '').strip().lower() == self.PUBLIC_HOST else ""),
            )
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n < 0 or n > self.MAX_BODY:
            self.close_connection = True
            return {}
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            return {}

    def _cookie(self) -> str | None:
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "bb_web_session":
                    return v
        return None

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        import admin_buff
        if path.startswith('/api/admin/'):
            return admin_buff.handle(self)
        if admin_buff.page_path(path):
            if not admin_buff.protect_page(self):
                return
        if path == "/html5/ws":
            from html5_bridge import handle_websocket
            session = STORE.session_from_cookie(self._cookie())
            return handle_websocket(self, session=session, store=STORE)
        if path == "/health":
            from cpp_backend import status as acceleration_status
            with connection() as db:
                db.execute('SELECT 1 FROM worlds LIMIT 1').fetchone()
            return self._json(200, {"ok": True, "service": "bangbang-private",
                                    "storage": "sqlite", "schema": SCHEMA_VERSION, "instance": os.environ.get("BB_LAUNCH_ID", ""),
                                    "combat_acceleration": acceleration_status()})
        from guild_protocol import HTTP_ROUTES
        from character_info import HTTP_ROUTES as CHARACTER_ROUTES
        if path.startswith("/capi") or path == "/goodsshopquery.php" or path.lstrip('/').lower() in HTTP_ROUTES | CHARACTER_ROUTES:
            from capi import handle

            hit = handle(self.path)
            if hit is None:
                self.send_error(404)
                return
            body, ctype = hit
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self._redirect_to_html5(path):
            return
        if path in ("/", "/index.html"):
            self.path = "/index.html"
            return super().do_GET()

        file_path = WWW / path.lstrip("/")
        if not file_path.exists():
            # Optional mirror download of missing assets. DISABLED by default (offline build).
            # Enable explicitly with env BB_ALLOW_MIRROR=1. TLS verification stays ON, the
            # target path must stay inside www/, only asset extensions are accepted, size capped.
            if os.environ.get("BB_ALLOW_MIRROR") == "1" and path.startswith("/rez/") and path.lower().endswith(
                    (".swf", ".png", ".jpg", ".dat", ".cub", ".xml")):
                try:
                    import urllib.request
                    from urllib.parse import unquote
                    rel = unquote(path).lstrip("/")
                    target = (WWW / rel).resolve()
                    if WWW.resolve() not in target.parents or ".." in rel.split("/"):
                        raise ValueError("path escapes www")
                    req = urllib.request.Request("https://netzone.id.vn/" + rel, headers={"User-Agent": "Mozilla/5.0 BB-private-mirror"})
                    with urllib.request.urlopen(req, timeout=5) as resp:  # default context: certificate verified
                        data = resp.read(50 * 1024 * 1024 + 1)
                    if resp.status == 200 and 0 < len(data) <= 50 * 1024 * 1024:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
                        log.info(f"[http] mirror-cached {rel} ({len(data)} bytes)")
                        self.send_response(200)
                        self.send_header("Content-Type", self.guess_type(str(target)))
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return
                except Exception:
                    pass

            if path.endswith(".xml"):
                log.warning(f"[http] Missing XML fallback for {path}")
                empty_xml = b'<?xml version="1.0" encoding="utf-8"?><config><localDatas></localDatas></config>'
                self.send_response(200)
                self.send_header("Content-Type", "application/xml; charset=utf-8")
                self.send_header("Content-Length", str(len(empty_xml)))
                self.end_headers()
                self.wfile.write(empty_xml)
                return

        return super().do_GET()

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path.startswith('/api/admin/'):
            import admin_buff
            return admin_buff.handle(self)
        if path in ('/api/bots/get','/api/bots/save'):
            session = STORE.session_from_cookie(self._cookie())
            if not session:
                return self._json(401,dict(success=False,message='Đăng nhập lại để thiết lập trận.'))
            from bot_setup import load_setup, save_setup, AI_TANKS
            try:
                import characters
                from storage import for_profile
                with for_profile(characters.for_username(session['username'])):
                    setup = save_setup(self._read_json()) if path.endswith('/save') else load_setup()
                return self._json(200,dict(success=True,setup=setup,tanks=list(AI_TANKS.values())))
            except ValueError as exc:
                return self._json(400,dict(success=False,message=str(exc)))
        if path == "/api/login":
            payload = self._read_json()
            username = str(payload.get("username") or "").strip()
            public = self._is_public()
            if public and username not in self.PUBLIC_USERS:
                # Public tunnel: no access to other local accounts.
                return self._json(200, {"success": False, "message": "Sai tài khoản hoặc mật khẩu."}, clear_cookie=True)
            # Same normalized name for the gate and the login; public requests never create accounts.
            result = STORE.login(username, str(payload.get("password") or ""), allow_register=not public)
            if result.get("success"):
                cookie = result.pop("cookie")
                return self._json(200, result, set_cookie=cookie)
            return self._json(200, result, clear_cookie=True)
        if path == "/api/session":
            result = STORE.refresh_from_cookie(self._cookie())
            if result is None:
                return self._json(200, {"success": False}, clear_cookie=True)
            return self._json(200, result)
        if path == "/api/logout":
            STORE.logout_cookie(self._cookie())
            return self._json(200, {"success": True}, clear_cookie=True)
        if path == "/capi":
            return self._json(200, {"ok": True})
        self.send_error(404)


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        log.exception('[http] Request failed from %s', client_address)


def start_side_servers(html5_local=False, native_port=49119) -> None:
    from policy import start_policy_servers
    from sixcube_server import start_sixcube

    if html5_local:
        import sixcube_server, html5_bridge
        sixcube_server.LISTEN_PORT = native_port
        html5_bridge.TCP_DESTINATION = ("127.0.0.1", native_port)
        start_sixcube(bind="127.0.0.1")
    else:
        start_policy_servers()
        start_sixcube()


def start_https(bind: str, port: int) -> None:
    import ssl

    cert = DATA / "certs" / "cert.pem"
    key = DATA / "certs" / "key.pem"
    if not cert.exists() or not key.exists():
        log.warning("[https] missing certs, skip")
        return
    httpd = Server((bind, port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    log.info(f"[https] https://{bind}:{port}/")
    threading.Thread(target=httpd.serve_forever, daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--html5-local", action="store_true", help="HTML5 loopback only; no Flash policy or HTTPS services")
    parser.add_argument("--native-port", type=int, default=49119)
    parser.add_argument("--port", type=int, default=18083)
    parser.add_argument("--https-port", type=int, default=18443)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument('--enable-admin-buff', action='store_true',
                        help='Explicitly enable loopback-only gift-mail admin; never grants on startup')
    parser.add_argument('--admin-key-file', type=Path,
                        help='Private key file outside www; contents are never printed or logged')
    parser.add_argument("--log-level", choices=LEVELS, default="WARNING", type=str.upper,
                        help="WARNING by default; DEBUG also records raw TCP packets")
    args = parser.parse_args()
    if args.admin_key_file and not args.enable_admin_buff:
        parser.error('--admin-key-file requires --enable-admin-buff')
    configure(args.log_level)
    from cpp_backend import initialize as initialize_acceleration
    initialize_acceleration()
    DATA.mkdir(parents=True, exist_ok=True)
    WWW.mkdir(parents=True, exist_ok=True)
    initialize()
    import characters
    characters.initialize()
    import guilds
    guilds.initialize()
    import offline_mail
    offline_mail.initialize()
    import world_boss_store
    world_boss_store.initialize()
    if args.enable_admin_buff:
        import admin_buff
        key_path = admin_buff.enable(args.admin_key_file)
        print('[admin] Local gift-mail admin: http://127.0.0.1:' + str(args.port) + '/admin/buff/')
        print('[admin] Operator key file (open locally, never share): ' + str(key_path))
    start_side_servers(args.html5_local, args.native_port)
    if not args.html5_local:
        start_https(args.bind, args.https_port)

    Server.allow_reuse_address = True
    for attempt in range(5):
        try:
            httpd = Server((args.bind, args.port), Handler)
            break
        except OSError as e:
            log.warning(f"[http] bind attempt {attempt+1} failed: {e}, retrying...")
            time.sleep(1)
    else:
        log.error(f"[http] ERROR: Could not bind port {args.port}!")
        return

    log.info(f"[http] http://{args.bind}:{args.port}/  www={WWW}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log.info("[http] stop")


if __name__ == "__main__":
    main()
