import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest
from osep.config import Settings
from osep.db import init_db

@pytest.fixture()
def settings(tmp_path):
    return Settings(data_dir=tmp_path / "data", allowed_hosts=("127.0.0.1", "localhost", "testserver"))

@pytest.fixture()
def session(settings):
    factory, engine = init_db(settings)
    with factory() as s:
        yield s

def _make_server(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/"

class VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/redirect-out":
            self.send_response(302); self.send_header("Location", "http://127.0.0.1:9/evil"); self.end_headers(); return
        if self.path == "/.git/HEAD":
            body = b"ref: refs/heads/main\n"
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body); return
        if self.path in ("/robots.txt", "/openapi.json"):
            body = b"User-agent: *\n" if "robots" in self.path else b'{"openapi":"3.0.0"}'
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body); return
        body = b"<html><title>Index of /</title>hello</html>"
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.49")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Set-Cookie", "session=abc123; Path=/")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

class CleanHandler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/.git/HEAD":
            self.send_response(404); self.end_headers(); return
        body = b"<html><title>Home</title>hello</html>"
        self.send_response(200)
        self.send_header("Server", "nginx")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Set-Cookie", "session=abc123; Path=/; HttpOnly; SameSite=Lax")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

@pytest.fixture()
def vuln_server():
    srv, url = _make_server(VulnHandler); yield url; srv.shutdown()

@pytest.fixture()
def clean_server():
    srv, url = _make_server(CleanHandler); yield url; srv.shutdown()
