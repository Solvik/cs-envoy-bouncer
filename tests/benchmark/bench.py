"""Local paired comparison. No published ports or external workloads."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import statistics
import sys
import time


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *_):
        pass

    def do_GET(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200)
        digest = hashlib.sha256(data).digest()
        self.send_header("Content-Length", str(len(digest)))
        self.end_headers()
        self.wfile.write(digest)

    do_POST = do_GET


PROXIES = {"apache": 8080, "envoy": 10000}
HEADERS = {"Content-Type": "application/x-www-form-urlencoded"}
BODY = b"data=" + b"x" * (256 * 1024 - 5)
LARGE = b"data=" + b"x" * (4 * 1024 * 1024 - 5)
WORKERS = 4
ROUNDS = 6


def connection(host):
    return HTTPConnection(host, PROXIES[host], timeout=20)


def probe(host, path, body=None):
    con = connection(host)
    try:
        con.request("GET" if body is None else "POST", path, body, HEADERS)
        response = con.getresponse()
        response.read()
        return response.status
    finally:
        con.close()


def wait(expected):
    for host in PROXIES:
        until = time.monotonic() + 55
        while True:
            try:
                status = probe(host, "/stream")
                if status == expected:
                    assert probe(host, "/ready") == 200
                    break
            except OSError as exc:
                status = str(exc)
            if time.monotonic() > until:
                raise RuntimeError((host, expected, status))
            time.sleep(0.3)
        if expected == 200:
            assert probe(host, "/inspect", b"data=crowdsec-test-deny") == 403, host
            assert probe(host, "/inspect", LARGE + b"&q=crowdsec-test-deny") == 403, host
        print("verified", host, expected)


def measure(host, uri, data, count):
    digest = hashlib.sha256(data or b"").digest()
    method = "POST" if data else "GET"

    def run(_):
        con = connection(host)
        timings = []
        try:
            for _ in range(count):
                begin = time.perf_counter_ns()
                con.request(method, uri, data, HEADERS)
                response = con.getresponse()
                content = response.read()
                timings.append((time.perf_counter_ns() - begin) / 1e6)
                if response.status != 200 or content != digest:
                    raise RuntimeError((host, uri, response.status, content[:80]))
            return timings
        finally:
            con.close()

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        started = time.perf_counter()
        values = [t for batch in pool.map(run, range(WORKERS)) for t in batch]
        elapsed = time.perf_counter() - started
    return (len(values) / elapsed, statistics.median(values), sorted(values)[int(.95 * len(values))])


def bench():
    for label, uri, body, count in [
        ("baseline", "/ready", None, 1000),
        ("stream", "/stream", None, 1000),
        ("appsec", "/inspect", None, 1000),
        ("appsec-256KiB", "/inspect", BODY, 100),
        ("appsec-4MiB", "/inspect", LARGE, 8),
    ]:
        rows = {h: [] for h in PROXIES}
        for host in PROXIES:
            measure(host, uri, body, min(count, 100))
        for i in range(ROUNDS):
            for host in (list(PROXIES) if i % 2 == 0 else list(reversed(PROXIES))):
                row = measure(host, uri, body, count)
                print("trial", label, host, i, *(round(x, 3) for x in row))
                rows[host].append(row)
        for host, values in rows.items():
            print("median", label, host, *(round(statistics.median(col), 3) for col in zip(*values)))


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        ThreadingHTTPServer.request_queue_size = 128
        ThreadingHTTPServer(("0.0.0.0", 8000), Origin).serve_forever()
    elif sys.argv[1] == "run":
        bench()
    else:
        wait(403 if sys.argv[1] == "ban" else 200)
