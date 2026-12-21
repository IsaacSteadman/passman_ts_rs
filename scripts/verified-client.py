#!/usr/bin/env -S python3 -I
"""Run an independently verified web client, optionally using a matching HTTPS Passman server."""
import argparse
import base64
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit


def trusted_files(verifier, public, bundle):
    manifest = subprocess.check_output([verifier.resolve(), "manifest", public, bundle])
    assets = {}
    for name, digest in json.loads(manifest).items():
        if name.startswith("dist/"):
            data = (bundle / name).read_bytes()
            if hashlib.sha512(data).hexdigest() != digest:
                raise ValueError("web asset changed during verification")
            assets[name[4:]] = data
    if "/index.html" not in assets:
        raise ValueError("missing web app")
    return manifest, assets


def server_name(url, manifest):
    if not url:
        return None
    target = urlsplit(url)
    if (target.scheme != "https" or not target.hostname or target.username is not None
            or target.path not in ("", "/") or target.query or target.fragment):
        raise ValueError("expected a fixed HTTPS origin")
    conn = http.client.HTTPSConnection(target.netloc, timeout=30)
    try:
        conn.request("GET", "/.well-known/passman/manifest")
        with conn.getresponse() as r:
            if r.status != 200 or r.read(len(manifest)+1) != manifest:
                raise ValueError("server does not advertise this signed release")
    finally:
        conn.close()
    return target.netloc


def policy(html):
    hashes = " ".join("'sha256-" + base64.b64encode(hashlib.sha256(body).digest()).decode() + "'"
                      for body in re.findall(rb"<script[^>]*>(.*?)</script>", html, re.I | re.S))
    return ("default-src 'none'; script-src 'self' 'wasm-unsafe-eval' " + hashes +
            "; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; "
            "font-src 'self'; media-src 'self' blob:; manifest-src 'self'; base-uri 'none'; "
            "worker-src 'none'; frame-ancestors 'none'; form-action 'none'")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # queries may include account names

    def respond(self, code, body, mime, headers=()):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", self.server.csp if mime == "text/html"
                         else "default-src 'none'; sandbox")
        for key, value in headers:
            if key.lower() in {"etag", "retry-after", "last-modified"} and not re.search(r"[\r\n]", value):
                self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_request(self):
        origin = "http://" + self.server.authority
        if (self.headers.get("Host") != self.server.authority
                or self.headers.get("Origin", origin) != origin
                or self.headers.get("Sec-Fetch-Site") not in (None, "none", "same-origin")):
            return self.send_error(403)
        path = self.path.partition("?")[0]
        if ("#" in self.path or not path.startswith("/") or
                any(part in (".", "..") for part in path.split("/"))):
            return self.send_error(400)
        if path == "/":
            path = "/index.html"
        if self.headers.get("Service-Worker") or path in ("/sw.js", "/push/v1/vapid"):
            return self.send_error(404)
        if self.command in ("GET", "HEAD") and path in self.server.assets:
            mime = mimetypes.guess_type(path)[0] or "application/octet-stream"
            return self.respond(200, self.server.assets[path], mime)
        if (not self.server.upstream or self.headers.get("Sec-Fetch-Dest") != "empty"
                or not re.fullmatch(r"/(pass-table(-new-pass)?|identity|shared-vaults|infrastructure|boot/v1|push/v1)(/[a-zA-Z0-9_.~-]+)*", path)):
            return self.send_error(404)
        if self.headers.get("Transfer-Encoding") or not self.headers.get("Content-Length", "0").isdigit():
            return self.send_error(400)
        size = int(self.headers.get("Content-Length", "0"))
        if size > 256 * 1024 * 1024:
            return self.send_error(413)
        allowed = {"passman-kdf", "passman-new-kdf", "passman-client", "passman-auth-key", "passman-new-auth-key", "passman-server-pass",
                   "x-passman-enrollment", "content-type", "if-match", "if-none-match"}
        headers = {k: v for k, v in self.headers.items() if k.lower() in allowed}
        conn = http.client.HTTPSConnection(self.server.upstream, timeout=90)
        try:
            conn.request(self.command, self.path, self.rfile.read(size), headers)
            with conn.getresponse() as response:
                data = response.read(256 * 1024 * 1024 + 1)
                if len(data) > 256 * 1024 * 1024:
                    return self.send_error(502)
                # No upstream cookies, redirects, CSP or executable MIME types.
                return self.respond(response.status, data, "application/octet-stream", response.getheaders())
        except (OSError, http.client.HTTPException):
            self.send_error(502)
        finally:
            conn.close()

    do_HEAD = do_GET = do_POST = do_PUT = do_DELETE = handle_request


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verifier", type=Path)
    parser.add_argument("public", type=Path)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--server")
    args = parser.parse_args()
    manifest, assets = trusted_files(args.verifier, args.public, args.bundle)
    upstream = server_name(args.server, manifest)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
        httpd.authority = f"127.0.0.1:{httpd.server_port}"
        httpd.assets = assets
        httpd.csp = policy(assets["/index.html"])
        httpd.upstream = upstream
        print(f"Open http://{httpd.authority}/ in a fresh private window. Close it before stopping this process.", flush=True)
        httpd.serve_forever()
