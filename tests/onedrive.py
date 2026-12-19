import io
import socket
import tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json
import runpy
import unittest
from unittest.mock import patch


class Response(io.BytesIO):
    def __init__(self, status, value):
        super().__init__(value if isinstance(value, bytes) else json.dumps(value).encode())
        self.status = status

    def getheader(self, name):
        assert name == "Location"
        return "https://example.invalid/download"


class Graph(unittest.TestCase):
    def setUp(self):
        self.api = runpy.run_path("deploy/onedrive.py")["run"].__globals__
        self.api["request"] = self.request
        self.upload = bytearray()
        self.deleted = []
        self.corrupt = False
        self.events = []
        self.settings = dict(cloud="commercial", tenant="tenant", drive="b!test",
                             folder="folder", writerId="writer", writerSecret="secret")

    def request(self, url, method="GET", body=None, headers=None):
        if url.startswith("https://login.microsoftonline.com/"):
            self.assertIn("client_secret=secret", body)
            return Response(200, {"access_token": "token"})
        if url.startswith("https://graph.microsoft.com/"):
            self.assertEqual(headers["Authorization"], "Bearer token")
            if method == "POST":
                self.name = json.loads(body)["item"]["name"]
                self.assertRegex(self.name, r"^[a-zA-Z0-9_-]{43}\.pmbackup$")
                return Response(200, {"uploadUrl": "https://example.invalid/upload"})
            if method == "DELETE":
                self.assertEqual(headers["If-Match"], "old")
                self.deleted.append(url.split("/")[-1])
                return Response(getattr(self, "delete_status", 204), {})
            return Response(302, {})
        self.assertNotIn("Authorization", headers or {})
        if method == "PUT":
            self.assertEqual(url, "https://example.invalid/upload")
            start = len(self.upload)
            self.upload.extend(body)
            end = len(self.upload)
            self.assertEqual(headers["Content-Range"], f"bytes {start}-{end-1}/{self.size}")
            if end < self.size:
                self.assertEqual(len(body) % (320*1024), 0)
                return Response(202, {})
            return Response(201, dict(size=end, id="item", name=self.name, eTag="new"))
        self.assertEqual(url, "https://example.invalid/download")
        return Response(200, b"wrong" if self.corrupt else bytes(self.upload))

    def transfer(self, env):
        self.size = self.api["CHUNK"] + 37
        previous = [dict(id=str(i), etag="old") for i in range(15)]
        job = dict(settings=self.settings, size=self.size, env=env, previous=previous)
        self.api["run"](io.BytesIO(json.dumps(job).encode()+b"\n"+b"x"*self.size), self.events.append)

    def test_deploy_socket(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as server:
            endpoint = str(Path(tmp, "upload.sock"))
            server.bind(endpoint)
            server.listen()
            def worker():
                conn, _ = server.accept()
                with conn, conn.makefile("rb") as source:
                    self.api["run"](source, lambda obj: conn.sendall(json.dumps(obj).encode() + b"\n"))
            self.size = 11017
            path = Path(tmp, "test.pmbackup")
            path.write_bytes(b"x" * self.size)
            api = runpy.run_path("deploy/passman-deploy")["publish"].__globals__
            states = []
            api.update(UPLOAD_SOCKET=endpoint, report=lambda _, code: states.append(code))
            with ThreadPoolExecutor() as pool:
                future = pool.submit(worker)
                api["publish"]("staging", {}, path, self.settings)
                future.result()
            self.assertEqual(states, [2, 3, 4])
            self.assertEqual(self.upload, path.read_bytes())
            self.assertNotIn("secret", next(Path(tmp).glob(".staging*")).read_text())

    def test_production(self):
        self.transfer("production")
        self.assertEqual([event["state"] for event in self.events], ["uploaded", "verified"])
        self.assertFalse(self.deleted)

    def test_staging(self):
        self.transfer("staging")
        self.assertEqual(self.deleted, ["0"])
        self.assertEqual(len(self.events[-1]["previous"]), 15)

    def test_pruning_does_not_invalidate_upload(self):
        self.delete_status = 412
        self.transfer("staging")
        self.assertEqual(self.events[1]["state"], "verified")
        self.assertEqual(len(self.events[1]["previous"]), 16)
        self.assertEqual(len(self.events[2]["previous"]), 15)

    def test_bad_readback_never_prunes(self):
        self.corrupt = True
        self.assertRaises(ValueError, self.transfer, "staging")
        self.assertFalse(self.deleted)
        self.assertEqual(self.events, [{"state": "uploaded"}])

    def test_invalid_cloud_does_not_receive_a_secret(self):
        self.settings["cloud"] = "example.invalid"
        with patch.dict(self.api, request=lambda *_: self.fail("outgoing request")):
            self.assertRaises(KeyError, self.transfer, "production")


if __name__ == "__main__":
    unittest.main()
