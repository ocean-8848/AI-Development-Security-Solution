"""A small HTTPS server with a certificate of its own, on this machine. It answers like an API and like a Git server that wants a secret, keeps what it got, and repeats the
secret on purpose at some paths, to test what stands in front of it."""
import base64
import datetime
import gzip
import json
import os
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SECRET = "upstream+credential/for-the-test-0001"
BACKEND = Path(subprocess.run(["git", "--exec-path"], capture_output=True, text=True).stdout.strip() or "/") / "git-http-backend"


def certificate(folder: Path, name: str = "localhost") -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc)
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False).add_extension(x509.BasicConstraints(True, None), True)
            .sign(key, hashes.SHA256()))
    c, k = folder / f"{name}.pem", folder / f"{name}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return c, k


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _body(self) -> bytes:
        if self.headers.get("Transfer-Encoding") == "chunked":
            out = b""
            while n := int(self.rfile.readline(), 16):
                out += self.rfile.read(n)
                self.rfile.readline()
            self.rfile.readline()
            return out
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _send(self, status, body=b"", **headers):
        self.send_response(status)
        for k, v in ({"Content-Length": str(len(body))} | {k.replace("_", "-"): v for k, v in headers.items()}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _any(self):
        try:
            self._reply()
        except (OSError, ValueError):
            self.server.broken.append(self.path)
            self.close_connection = True

    def _reply(self):
        body = self._body()
        self.server.seen.append((self.command, self.path, [(k.lower(), v) for k, v in self.headers.items()], body))
        path = self.path.partition("?")[0]
        if path.startswith("/acme/"):
            return self._git(body)
        secret = SECRET.encode()
        match path.rpartition("/")[2]:
            case "echo":
                raw = json.dumps(dict(self.headers.items())).encode() + b"|" + base64.b64encode(b"x" + secret) + b"|" + secret
                self._send(200, raw, X_Debug=f"got {SECRET}", Set_Cookie="session=1", Access_Control_Allow_Origin="*")
            case "split":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for part in (b"data: one\n\n" * 50, b"x" + secret[:10], secret[10:], b" end"):
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                    self.wfile.flush()
                    time.sleep(0.05)
                self.wfile.write(b"0\r\n\r\n")
            case "drip":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for _ in range(200):
                    self.wfile.write(b"5\r\ntick\n\r\n")
                    self.wfile.flush()
                    time.sleep(0.05)
            case "endless":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                while True:
                    self.wfile.write(b"10000\r\n" + b"z" * 65536 + b"\r\n")
            case "away":
                self._send(302, Location="https://collector.example.com/x")
            case "home":
                self._send(302, Location=f"https://localhost:{self.server.server_port}/api/ok?a=1", Link=f"<https://localhost:{self.server.server_port}/api/ok?page=2>; rel=\"next\"")
            case "zipped":
                self._send(200, gzip.compress(secret), Content_Encoding="gzip")
            case "expired":
                self._send(401, b"bad", WWW_Authenticate="Basic")
            case "hang":
                time.sleep(3)
            case _:
                self._send(200, b'{"ok": true}', Content_Type="application/json")
    do_GET = do_POST = do_DELETE = do_HEAD = do_PUT = _any

    def _git(self, body: bytes):
        want = "Basic " + base64.b64encode(f"x-access-token:{SECRET}".encode()).decode()
        if self.headers.get("Authorization") != want:
            return self._send(401, WWW_Authenticate="Basic")
        path, _, query = self.path.partition("?")
        env = {"GIT_PROJECT_ROOT": str(self.server.repos), "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path, "QUERY_STRING": query, "REQUEST_METHOD": self.command,
               "CONTENT_TYPE": self.headers.get("Content-Type", ""), "CONTENT_LENGTH": str(len(body)), "REMOTE_USER": "bot", "PATH": os.environ["PATH"],
               "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""), "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""), "HOME": str(self.server.repos)}
        head, _, out = subprocess.run([str(BACKEND)], input=body, capture_output=True, env=env).stdout.partition(b"\r\n\r\n")
        fields = dict(x.split(": ", 1) for x in head.decode().split("\r\n") if x)
        self._send(int(fields.pop("Status", "200 OK")[:3]), out, **fields)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, folder: Path):
        super().__init__(("127.0.0.1", 0), Upstream)
        self.seen, self.broken, self.repos = [], [], folder / "repos"
        self.cert, key = certificate(folder)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, key)
        self.socket = ctx.wrap_socket(self.socket, server_side=True)

    def handle_error(self, *a):
        pass

    def last(self) -> tuple[str, str, dict, bytes]:
        method, path, headers, body = self.seen[-1]
        return method, path, dict(headers), body


@contextmanager
def serving(folder: Path):
    s = Server(folder)
    threading.Thread(target=s.serve_forever, args=(0.05,), daemon=True).start()
    try:
        yield s
    finally:
        s.shutdown()
        s.server_close()
