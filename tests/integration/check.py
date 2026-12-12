"""End-to-end checks from a separate network peer, with no published ports."""

import hashlib
import http.client
import ipaddress
import json
import socket
import os
import re
from urllib.parse import urlencode
from pathlib import Path
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HOST = os.getenv("ENVOY_HOST", "envoy")
PORT = int(os.getenv("ENVOY_PORT", "10000"))
MIB = 1024 * 1024
MARKER = b"&q=crowdsec-test-deny&pad="
HEADERS = {
    "Content-Type": "application/x-www-form-urlencoded",
    "User-Agent": "integration-test",
    # Neither client-supplied header is a source of identity.
    "X-Forwarded-For": "203.0.113.47",
    "X-CrowdSec-AppSec-Ip": "203.0.113.48",
}


def request(path="/", body=None, chunked=False):
    conn = http.client.HTTPConnection(HOST, PORT, timeout=70)
    try:
        payload = body
        if chunked:
            payload = (body[i:i+32768] for i in range(0, len(body), 32768))
        conn.request("GET" if body is None else "POST", path, payload, HEADERS,
                     encode_chunked=chunked)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def wait_for(expected):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        try:
            status, data = request()
            if status == expected:
                if status == 403:
                    assert b"Access denied" in data
                return
            last = (status, data[:150])
        except OSError as error:
            last = str(error)
        time.sleep(0.25)
    raise AssertionError(f"expected {expected}, last response {last}")


def upload(size, marker_at, chunked):
    body = b"data=" + b"a" * size
    if marker_at is not None:
        offset = 5 + marker_at
        body = body[:offset] + MARKER + body[offset:]
    status, data = request(body=body, chunked=chunked)
    expected = 200 if marker_at is None else 403
    assert status == expected, (status, expected, size, marker_at, chunked, data[:180])
    if expected == 200:
        result = json.loads(data)
        assert result["size"] == len(body)
        assert result["sha256"] == hashlib.sha256(body).hexdigest()
    else:
        assert b"Access denied" in data
    return len(body)


def limit():
    conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
    try:
        conn.putrequest("POST", "/")
        conn.putheader("Content-Length", str(64 * MIB + 1))
        conn.endheaders()
        assert conn.getresponse().status == 413
    finally:
        conn.close()
    # No Content-Length. Exceed the cap by a byte on the final data frame.
    block = b"a" * 32768
    conn = http.client.HTTPConnection(HOST, PORT, timeout=70)
    try:
        conn.putrequest("POST", "/")
        conn.putheader("Content-Type", HEADERS["Content-Type"])
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        for _ in range(64 * MIB // len(block)):
            conn.send(b"8000\r\n" + block + b"\r\n")
        conn.send(b"1\r\na\r\n0\r\n\r\n")
        assert conn.getresponse().status == 413
    finally:
        conn.close()
    print("OK  body limit enforced with Content-Length and chunked encoding")


def mixed(i):
    size = (200, 256 * 1024, 2 * MIB, 5 * MIB, 8 * MIB)[i % 5]
    position = (0, size // 2, size)[i % 3] if i % 2 else None
    return upload(size, position, (i // 2) % 4 == 0)


def verify_backend():
    status, data = request("/health")
    assert status == 200 and json.loads(data)["leaks"] == 0, (status, data)


def captcha(banned):
    target = "/protected?keep=1&name=abc"
    cookie_file = Path("/tmp/clearance")
    def fetch(uri, form=None, cookie=None):
        headers = HEADERS.copy()
        if cookie:
            headers["Cookie"] = cookie
        conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
        try:
            conn.request("GET" if form is None else "POST", uri, form, headers)
            r = conn.getresponse()
            return r.status, r.headers, r.read()
        finally:
            conn.close()

    if banned:
        code, _, data = fetch(target, cookie=cookie_file.read_text())
        assert code == 403 and b"Access denied" in data
        print("OK  solved captcha never overrides a ban")
        return
    code, _, page = fetch(target)
    assert code == 403, (code, page[:200])
    widget = re.search(rb'class="(cf-turnstile|h-captcha|g-recaptcha)"', page).group(1)
    field = {b"cf-turnstile":"cf-turnstile-response", b"h-captcha":"h-captcha-response",
             b"g-recaptcha":"g-recaptcha-response"}[widget]
    ticket = re.search(rb'name="ticket" value="([^"]+)"', page).group(1).decode()
    def submit(token):
        return fetch("/protected?__crowdsec_captcha=1", urlencode({
            "ticket": ticket, field: token,
        }))
    code, _, data = submit("invalid")
    assert code == 403 and widget in data, (code, data[:150])
    code, headers, data = submit("passed+&/=")
    assert code == 303 and headers["location"] == target, (code, data[:180])
    full = headers["set-cookie"]
    assert all(attr in full for attr in ["Secure", "HttpOnly", "SameSite=Lax", "Max-Age=3600"])
    cookie = full.split(";")[0]
    assert fetch(target, cookie=cookie)[0] == 200
    assert fetch(target, cookie=cookie + "0")[0] == 403
    assert fetch(target, b"data=" + MARKER, cookie)[0] == 403
    cookie_file.write_text(cookie)
    verify_backend()
    print("OK ", widget.decode(), "validation, redirect, signed cookie and AppSec after clearance")


def get(path, ua="integration-test", host=None):
    headers = HEADERS | {"User-Agent": ua}
    if host:
        headers["Host"] = host
    conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
    try:
        conn.request("GET", path, headers=headers)
        r = conn.getresponse()
        return r.status, r.getheaders(), r.read()
    finally:
        conn.close()


def no_internal_at_backend():
    status, data = request("/health")
    assert status == 200 and json.loads(data)["internal"] == 0, (status, data)


def open_internal_at_backend():
    status, data = request("/health")
    assert status == 200, (status, data)
    return json.loads(data)["open_internal"]


def challenge(down):
    prefix = "/crowdsec-internal/challenge/"
    for path in (prefix + "does-not-exist", "/health/../crowdsec-internal/challenge/does-not-exist",
                 prefix + "disabled/x", prefix + "excluded", prefix + "excluded?a=1"):
        status, _, data = get(path)
        assert status == 404, (path, status, data[:150])
        assert b'"leaks"' not in data, (path, data[:150])
    if down:
        # AppSec is unreachable and failure_action is passthrough: the prefix
        # still must not fall through to the upstream.
        assert get("/")[0] == 200
        no_internal_at_backend()
        print("OK  AppSec down with passthrough: ordinary traffic passes, challenge prefix stays 404")
        return
    # failure_action is passthrough, so "allowed" succeeds before AppSec is up.
    deadline = time.monotonic() + 40
    while True:
        status, headers, page = get("/", "challenge-me")
        if b'"leaks"' not in page or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    names = [k.lower() for k, _ in headers]
    assert status == 200, (status, page[:200])
    assert names.count("content-security-policy") == 1, headers
    assert names.count("content-type") == 1, headers
    assert names.count("cache-control") == 1 and "no-store" in dict((k.lower(), v) for k, v in headers)["cache-control"], headers
    assert b"/crowdsec-internal/challenge/" in page, page[:300]
    assert len(page) > 1000
    print("OK  challenge page served verbatim:", len(page), "bytes,", [k for k, _ in headers])
    status, _, data = get("/")
    assert status == 200 and b'"leaks"' in data
    status, headers, js = get(prefix + "fpscanner.js")
    assert status == 200 and js, (status, js[:100])
    ctype = dict((k.lower(), v) for k, v in headers).get("content-type", "")
    assert "javascript" in ctype, headers
    print("OK  fpscanner.js (challenge asset) served by AppSec:", len(js), "bytes", ctype)
    status, _, data = get(prefix + "does-not-exist")
    assert status == 404
    # A challenge-flagged client under the prefix on a disabled route and an
    # excluded path is also inspected, not forwarded.
    for path in (prefix + "disabled/fpscanner.js", prefix + "excluded"):
        status, _, data = get(path, "challenge-me")
        assert status == 200 and b'"leaks"' not in data, (path, status, data[:100])
    no_internal_at_backend()
    # Reservation disabled at virtual-host level: the prefix is an ordinary path
    # there, forwarded to the backend, and the reserved routes stay unaffected.
    before = open_internal_at_backend()
    status, _, data = get(prefix + "open", host="open.test")
    assert status == 200 and b'"leaks"' in data, (status, data[:150])
    assert open_internal_at_backend() == before + 1
    # AppSec still runs there, so the engine answers its own challenge assets
    # even with the reservation off: nothing reaches the backend.
    before = open_internal_at_backend()
    status, headers, js = get(prefix + "fpscanner.js", host="open.test")
    ctype = dict((k.lower(), v) for k, v in headers).get("content-type", "")
    print("OBSERVED open.test fpscanner.js:", status, ctype, len(js), js[:60])
    assert status == 200 and js and "javascript" in ctype and b'"leaks"' not in js, (status, ctype, js[:100])
    assert open_internal_at_backend() == before
    no_internal_at_backend()
    print("OK  challenge prefix 404 locally (incl. dot-segment, disabled route, excluded path); reserved routes saw 0 internal requests; vhost with reserve_internal_path=false reaches the backend")


def main(mode, *args):
    if mode == "timeouts":
        started = time.monotonic()
        assert request("/slow")[0] == 503
        assert 0.18 < time.monotonic() - started < 1.8
        conn = http.client.HTTPConnection(HOST, PORT, timeout=3)
        try:
            conn.putrequest("POST", "/")
            conn.putheader("Content-Length", "200")
            conn.endheaders(b"data=first")
            started = time.monotonic()
            assert conn.getresponse().status == 503
            assert 0.18 < time.monotonic() - started < 1.8
        finally:
            conn.close()
        assert request()[0] == 200
        print("OK  upload and processing deadlines, subsequent request allowed")
    elif mode == "startup":
        wait_for(503)
        started = time.monotonic()
        assert request()[0] == 503
        assert 0.4 < time.monotonic() - started < 2
        print("OK  bounded wait for initial snapshot")
    elif mode == "metrics":
        stats = urllib.request.urlopen("http://envoy:9901/stats/prometheus", timeout=5).read().decode()
        for metric in ("processed", "dropped"):
            assert re.search(r'crowdsec_' + metric + r'\{[^}]*ip_type="ipv4"[^}]*\} [1-9]', stats)
        assert 'origin="cscli"' in stats and 'remediation="ban"' in stats
        print("OK  Envoy processed and dropped counters, LAPI usage metrics and active decisions")
    elif mode in ("captcha", "captcha-ban"):
        captcha(mode == "captcha-ban")
    elif mode == "challenge":
        challenge(False)
    elif mode == "challenge-unavailable":
        challenge(True)
    elif mode == "ip":
        print(socket.gethostbyname(socket.gethostname()))
    elif mode == "range":
        print(ipaddress.ip_network(args[0] + "/24", strict=False))
    elif mode == "allowed":
        wait_for(200)
        print("OK  allowed")
    elif mode == "unavailable":
        wait_for(503)
        verify_backend()
        print("OK  AppSec unavailable, request denied, health probe still works")
    elif mode == "banned":
        wait_for(403)
        assert request("/health?probe=1")[0] == 200
        assert request("/health/private")[0] == 403
        assert request("/ready")[0] == 200
        print("OK  ban, source.address, exact exclusion and per-route override")
    elif mode == "live":
        # Force misses. Check the prefix buffered while LAPI was outstanding
        # and a second frame that arrives after the decision.
        for marker in (True, False):
            time.sleep(1.1)
            first = b"data=" + (MARKER if marker else b"ok")
            last = b"b" * (2 * MIB)
            def parts():
                yield first
                time.sleep(0.25)
                yield last
            conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
            try:
                conn.request("POST", "/", parts(), HEADERS, encode_chunked=True)
                response = conn.getresponse()
                data = response.read()
                assert response.status == (403 if marker else 200), (response.status, data[:150])
                if not marker:
                    assert json.loads(data)["sha256"] == hashlib.sha256(first + last).hexdigest()
            finally:
                conn.close()
        time.sleep(1.1)
        upload(1024, 0, False)
        verify_backend()
        print("OK  live lookup with complete and partial bodies buffered before AppSec")
    elif mode == "appsec":
        limit()
        status, data = request("/", b"data=crowdsec-test-429")
        assert status == 429, (status, data[:150])
        print("OK  AppSec ban honors the verdict http_status (429)")
        for size in (2 * MIB, 50 * MIB):
            upload(size, None, False)
            upload(size, size - MIB, True)
            print(f"OK  {size // MIB} MiB intact, chunked marker at {size // MIB - 1} MiB blocked")
        count, workers = map(int, args)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            total = sum(pool.map(mixed, range(count)))
        verify_backend()
        print(f"OK  {count} mixed uploads, {workers} concurrent, {total // MIB} MiB, 0 markers at backend")
    else:
        raise ValueError(mode)


if __name__ == "__main__":
    main(*sys.argv[1:])
