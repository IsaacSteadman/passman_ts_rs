"""Check the loopback launcher against a temporary, trusted HTTPS origin."""
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import runpy
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

client = runpy.run_path("scripts/verified-client.py")


@contextmanager
def serving(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"signed" if self.path == "/.well-known/passman/manifest" else b"wrong")

    def do_PUT(self):
        self.server.received = self.path, self.headers, self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("ETag", '"version"')
        self.send_header("Content-Type", "text/javascript")
        self.send_header("Set-Cookie", "unsafe=1")
        self.send_header("Location", "https://example.invalid")
        self.end_headers()
        self.wfile.write(b"data")


class Launcher(unittest.TestCase):
    def test_proxy(self):
        with tempfile.TemporaryDirectory() as tmp:
            key, crt = Path(tmp, "key"), Path(tmp, "crt")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                            "-keyout", key, "-out", crt, "-days", "1",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"],
                           check=True, stderr=subprocess.PIPE)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(crt, key)
            upstream = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
            upstream.socket = tls.wrap_socket(upstream.socket, server_side=True)
            with serving(upstream) as addr, patch.dict(os.environ, SSL_CERT_FILE=str(crt)):
                server_name = client["server_name"]
                with self.assertRaises(ValueError):
                    server_name("https://" + addr, b"other")
                proxy = ThreadingHTTPServer(("127.0.0.1", 0), client["Handler"])
                proxy.upstream = server_name("https://" + addr, b"signed")
                proxy.assets = {"/sw.js": b"worker"}
                with serving(proxy) as proxy.authority:
                    def request(path, **extra):
                        conn = http.client.HTTPConnection(proxy.authority, timeout=5)
                        headers = {"Sec-Fetch-Dest": "empty", "Passman-Auth-Key": "test",
                                   "Cookie": "private=1", **extra}
                        conn.request("PUT", path, b"vault", headers)
                        with conn.getresponse() as response:
                            return response.status, response.headers, response.read()
                    self.assertEqual(request("/identity", Origin="https://example.invalid")[0], 403)
                    self.assertEqual(request("/boot/v1/../data")[0], 400)
                    self.assertEqual(request("/identity", **{"Sec-Fetch-Dest": "script"})[0], 404)
                    self.assertEqual(request("/unlisted")[0], 404)
                    status, headers, data = request("/pass-table?user=abc")
                    self.assertEqual((status, data), (200, b"data"))
                    self.assertEqual(headers["Content-Type"], "application/octet-stream")
                    self.assertEqual(headers["ETag"], '"version"')
                    self.assertNotIn("Set-Cookie", headers)
                    self.assertNotIn("Location", headers)
                    path, headers, data = upstream.received
                    self.assertEqual((path, data), ("/pass-table?user=abc", b"vault"))
                    self.assertEqual(headers["Passman-Auth-Key"], "test")
                    self.assertNotIn("Cookie", headers)


if __name__ == "__main__":
    unittest.main()
