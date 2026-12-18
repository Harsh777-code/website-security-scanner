"""Test fixtures: local HTTP/HTTPS servers with fully controlled responses and a tiny test CA.

EVERYTHING in this file is a *test fixture*. The application itself never uses any of it,
and scan results shown by the dashboard always come from real network requests.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
import ssl
import tempfile
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.config import Settings


def make_settings(**overrides) -> Settings:
    """Settings that let the scanner talk to 127.0.0.1 (tests only) and run quickly."""
    base = Settings(
        db_path=":memory:", allow_private_targets=True, allowed_ports=None,
        path_delay=0.0, request_min_interval=0.0, connect_timeout=3.0, read_timeout=3.0,
        total_request_deadline=8.0, scan_timeout=60.0,
    )
    return replace(base, **overrides)


# --------------------------------------------------------------------------- certificates
class TestPKI:
    """Creates a throw-away CA and leaf certificates in a temp directory."""
    __test__ = False

    def __init__(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        self._x509, self._hashes, self._ser, self._ec, self._oid = x509, hashes, serialization, ec, NameOID
        self.dir = tempfile.mkdtemp(prefix="wss-pki-")
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WSS Test CA")])
        now = dt.datetime.now(dt.timezone.utc)
        self.ca_cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(self.ca_key.public_key())
                        .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
                        .not_valid_after(now + dt.timedelta(days=30))
                        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                                     key_encipherment=False, data_encipherment=False, key_agreement=False,
                                                     encipher_only=False, decipher_only=False), critical=True)
                        .sign(self.ca_key, hashes.SHA256()))
        self.ca_file = os.path.join(self.dir, "ca.pem")
        with open(self.ca_file, "wb") as fh:
            fh.write(self.ca_cert.public_bytes(serialization.Encoding.PEM))

    def issue(self, name: str, cn: str = "test-server", dns=(), ips=("127.0.0.1",), days_valid: int = 60,
              not_before_days_ago: int = 1, self_signed: bool = False) -> tuple[str, str]:
        """Return (cert_file, key_file). Negative ``days_valid`` is not needed: use not_before_days_ago to build expired certs."""
        x509, hashes, ser, ec, NameOID = self._x509, self._hashes, self._ser, self._ec, self._oid
        key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        san = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
        issuer_name = subject if self_signed else self.ca_cert.subject
        signer = key if self_signed else self.ca_key
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - dt.timedelta(days=not_before_days_ago))
                   .not_valid_after(now + dt.timedelta(days=days_valid)))
        if san:
            builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
        cert = builder.sign(signer, hashes.SHA256())
        cert_file = os.path.join(self.dir, f"{name}.pem")
        key_file = os.path.join(self.dir, f"{name}.key")
        with open(cert_file, "wb") as fh:
            fh.write(cert.public_bytes(ser.Encoding.PEM))
        with open(key_file, "wb") as fh:
            fh.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption()))
        return cert_file, key_file


# --------------------------------------------------------------------------- servers
def _make_handler(routes, default):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "TestServer/1.0"
        sys_version = ""

        def log_message(self, *args):
            pass

        def _serve(self):
            path = self.path.split("?")[0]
            self.server.requests.append((self.command, self.path, dict(self.headers)))
            route = routes.get(path, default)
            if callable(route):
                route = route(self)
            status, headers, body = route
            if isinstance(body, str):
                body = body.encode()
            self.send_response(status)
            names = {k.lower() for k, _ in headers}
            for k, v in headers:
                self.send_header(k, v)
            if "content-length" not in names:
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        do_GET = do_HEAD = do_OPTIONS = _serve

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):   # silence client-side aborts
        pass


class LocalServer:
    """HTTP (or HTTPS when cert/key are provided) server on 127.0.0.1 with a route table."""
    __test__ = False

    def __init__(self, routes: dict, default=None, cert_file: str | None = None, key_file: str | None = None):
        default = default or (404, [("Content-Type", "text/plain")], b"not found")
        self.httpd = _Server(("127.0.0.1", 0), _make_handler(routes, default))
        self.httpd.requests = []
        self.tls = bool(cert_file)
        if cert_file:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert_file, key_file)
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    @property
    def requests(self):
        return self.httpd.requests

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=3)


def free_closed_port() -> int:
    """A port with nothing listening (connection refused)."""
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
