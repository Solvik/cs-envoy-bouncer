import hashlib
import socket
import json
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock


class Backend(BaseHTTPRequestHandler):
    leaks = 0
    internal = 0
    open_internal = 0
    lock = Lock()

    def chunks(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            while True:
                size = int(self.rfile.readline().split(b";", 1)[0], 16)
                if not size:
                    return
                yield self.rfile.read(size)
                self.rfile.read(2)
        else:
            yield self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def do_GET(self):
        body = b"".join(self.chunks())
        if self.headers.get("X-CrowdSec-AppSec-Api-Key"):
            if self.path != "/inspect" or not self.headers.get("X-CrowdSec-Appsec-Transaction-Id"):
                return self.send_error(400)
            if self.headers.get("X-CrowdSec-AppSec-Uri") == "/slow":
                time.sleep(2)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"action":"allow"}')
            return
        verifiers = {
            "/turnstile/v0/siteverify": "challenges.cloudflare.com",
            "/recaptcha/api/siteverify": "www.google.com",
            "/siteverify": "api.hcaptcha.com",
        }
        if self.path in verifiers:
            fields = parse_qs(body.decode())
            valid = (self.headers["Host"] == verifiers[self.path]
                     and fields.get("secret") == ["mock+key"]
                     and fields.get("response") == ["passed+&/="]
                     and (self.path != "/siteverify" or fields.get("sitekey") == ["test-key"]))
            expected_ip = socket.gethostbyname(socket.gethostname())
            valid = valid and fields.get("remoteip") == [expected_ip]
            reply = json.dumps({"success": valid, "hostname": "envoy"}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)
            return
        with self.lock:
            if b"crowdsec-test-deny" in body:
                Backend.leaks += 1
            if "/crowdsec-internal/" in self.path:
                if self.headers.get("Host") == "open.test":
                    Backend.open_internal += 1
                else:
                    Backend.internal += 1
            reply = json.dumps({
                "leaks": Backend.leaks,
                "internal": Backend.internal,
                "open_internal": Backend.open_internal,
                "size": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    do_POST = do_GET


ThreadingHTTPServer(("0.0.0.0", 8000), Backend).serve_forever()
