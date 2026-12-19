"""OneDrive for Business transport. Invoked by a socket-activated DynamicUser.
Only the writer settings, encrypted archive and previously verified staging
IDs cross the socket. Never print responses, tokens or preauthorized URLs.
"""
import hashlib
import http.client
import json
import re
import secrets
import sys
from urllib.parse import quote, urlencode, urlsplit

CLOUDS = {
    "commercial": ("login.microsoftonline.com", "graph.microsoft.com"),
    "gcc-high": ("login.microsoftonline.us", "graph.microsoft.us"),
    "dod": ("login.microsoftonline.us", "dod-graph.microsoft.us"),
    "china": ("login.chinacloudapi.cn", "microsoftgraph.chinacloudapi.cn"),
}
CHUNK = 10 * 320 * 1024


def segment(s):
    if not s or s in (".", "..") or not re.fullmatch(r"[A-Za-z0-9!_.~-]+", s):
        raise ValueError("invalid resource identifier")
    return quote(s, safe="")


def request(url, method="GET", body=None, headers=None):
    u = urlsplit(url)
    if u.scheme != "https" or u.port not in (None, 443) or u.username or u.fragment or not u.hostname:
        raise ValueError("invalid service endpoint")
    conn = http.client.HTTPSConnection(u.hostname, timeout=90)
    conn.request(method, u.path + ("?" + u.query if u.query else ""), body, headers or {})
    return conn.getresponse()


def result(response, codes=(200, 201)):
    with response as r:
        if r.status not in codes:
            raise ValueError(f"HTTP {r.status}")
        return json.loads(r.read(2**20))


class Drive:
    def __init__(self, settings):
        authority, host = CLOUDS[settings["cloud"]]
        tenant = segment(settings["tenant"])
        form = urlencode(dict(client_id=settings["writerId"], client_secret=settings["writerSecret"],
                              scope=f"https://{host}/.default", grant_type="client_credentials"))
        token = result(request(f"https://{authority}/{tenant}/oauth2/v2.0/token", "POST", form,
                               {"Content-Type": "application/x-www-form-urlencoded"}))["access_token"]
        self.auth = {"Authorization": "Bearer " + token}
        self.base = f"https://{host}/v1.0/drives/{segment(settings['drive'])}/items/"
        self.folder = segment(settings["folder"])

    def download(self, item):
        with request(self.base + segment(item) + "/content", headers=self.auth) as r:
            if r.status != 302:
                raise ValueError(f"download HTTP {r.status}")
            location = r.getheader("Location")
        # The redirect is preauthorized. Never forward a Graph bearer token.
        response = request(location)
        if response.status != 200:
            response.close()
            raise ValueError("download failed")
        return response

    def upload(self, source, size, send):
        name = secrets.token_urlsafe(32) + ".pmbackup"
        body = json.dumps({"item": {"@microsoft.graph.conflictBehavior": "fail", "name": name}})
        url = self.base + self.folder + ":/" + name + ":/createUploadSession"
        session = result(request(url, "POST", body, {**self.auth, "Content-Type": "application/json"}))
        digest = hashlib.sha256()
        for start in range(0, size, CHUNK):
            end = min(start + CHUNK, size)
            chunk = source.read(end - start)
            if len(chunk) != end - start:
                raise ValueError("incomplete input")
            digest.update(chunk)
            uploaded = result(request(session["uploadUrl"], "PUT", chunk, {
                "Content-Range": f"bytes {start}-{end-1}/{size}",
                "Content-Type": "application/octet-stream",
            }), (202,) if end < size else (200, 201))
        if uploaded["name"] != name or uploaded["size"] != size:
            raise ValueError("unexpected uploaded object")
        send({"state": "uploaded"})
        with self.download(uploaded["id"]) as data:
            actual = hashlib.file_digest(data, "sha256")
        if actual.digest() != digest.digest():
            raise ValueError("readback mismatch")
        return {"id": uploaded["id"], "etag": uploaded["eTag"], "name": name}

    def remove(self, old):
        # Delete only a tracked, verified staging object with the original ETag.
        with request(self.base + segment(old["id"]), "DELETE",
                     headers={**self.auth, "If-Match": old["etag"]}) as r:
            if r.status not in (204, 404, 412):
                raise ValueError("staging pruning refused")


def run(source, send):
    job = json.loads(source.readline(1024 * 1024))
    drive = Drive(job["settings"])
    item = drive.upload(source, job["size"], send)
    keep = job["previous"] + [item] if job["env"] == "staging" else []
    send({"state": "verified", "previous": keep.copy()})
    if len(keep) > 15:
        while len(keep) > 15:
            try:
                drive.remove(keep[0])
            except Exception:
                break
            keep.pop(0)
        send({"state": "retention", "previous": keep})


if __name__ == "__main__":
    def emit(event):
        print(json.dumps(event), flush=True)
    try:
        run(sys.stdin.buffer, emit)
    except Exception as e:
        emit({"state": "failed", "reason": type(e).__name__})
        sys.exit(1)
