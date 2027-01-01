"""Security regression tests.

Each test pins one of the hardening measures from v1.98-v2.05 (CVE fixes
and GHSA drafts). They must keep failing requests failing; the CGI tests
next door prove the same hardening leaves legitimate CGI traffic working.
Raw sockets are used where http.client would refuse to send the request.
"""

import ctypes
import socket
import sys
import time
import urllib.parse

import pytest


def _req(target, extra_headers=b""):
    return (
        b"GET " + target + b" HTTP/1.1\r\nHost: t\r\n" + extra_headers +
        b"Connection: close\r\n\r\n"
    )


MULTIBYTE_MARKER = b"tinyweb-multibyte-name\n"
E_ACUTE = chr(0xE9)


def _ansi_code_page():
    if sys.platform != "win32":
        return None
    return ctypes.windll.kernel32.GetACP()


def _multibyte_file(server, units):
    """Create a file whose path holds `units` U+00E9 characters, split over a
    directory and a file name to stay under Linux's 255-byte name limit."""
    half = units // 2
    folder = "d" + E_ACUTE * half
    name = "m" + E_ACUTE * (units - half) + ".html"
    (server.webroot / folder).mkdir(exist_ok=True)
    (server.webroot / folder / name).write_bytes(MULTIBYTE_MARKER)
    rel = folder + "/" + name
    return ("/" + urllib.parse.quote(rel.encode("utf-8"))).encode("ascii")


def _utf8_bytes(server, units):
    """Byte length of the expanded path under a UTF-8 ANSI code page."""
    root = str(server.webroot).rstrip("\\/")
    return len(root.encode("utf-8")) + 4 + 2 * units + len(".html")


def test_long_multibyte_path_refused(server):
    # About 290 UTF-8 bytes but under 260 UTF-16 units; refused by the
    # MAX_PATH-byte check under UTF-8 and by GetFullPathNameA under 1252.
    root_units = len(str(server.webroot)) + 9
    units = max(1, 290 - _utf8_bytes(server, 0)) // 2
    assert root_units + units < 250, "webroot path too long for this test"
    assert _utf8_bytes(server, units) >= 260
    target = _multibyte_file(server, units)
    data = server.raw(_req(target))
    assert data.split(b"\r\n", 1)[0].split()[1] == b"403"
    assert MULTIBYTE_MARKER not in data


def test_short_multibyte_path_served(server):
    if _ansi_code_page() != 65001:
        pytest.skip("the server's ANSI code page is not UTF-8, so a UTF-8 "
                    "request path does not name this file")
    units = 20
    assert _utf8_bytes(server, units) < 260
    target = _multibyte_file(server, units)
    data = server.raw(_req(target))
    assert data.split(b"\r\n", 1)[0].split()[1] == b"200"
    assert data.endswith(b"\r\n\r\n" + MULTIBYTE_MARKER)


# CVE pending (fixed 1.98/2.01): ISINDEX command-line injection.

@pytest.mark.usefixtures("isindex_cmdline")
def test_isindex_shell_metacharacter_rejected(server):
    status = server.raw_status(_req(b"/cgi-bin/envdump.exe?a%26calc.exe"))
    assert status == 400


@pytest.mark.usefixtures("isindex_cmdline")
def test_isindex_leading_hyphen_rejected(server):
    # v2.01: leading '-' would be read as a command-line switch (CWE-88).
    status = server.raw_status(_req(b"/cgi-bin/envdump.exe?-flag"))
    assert status == 400


@pytest.mark.usefixtures("isindex_cmdline")
def test_isindex_quote_rejected(server):
    status = server.raw_status(_req(b"/cgi-bin/envdump.exe?a%22b"))
    assert status == 400


@pytest.mark.usefixtures("isindex_cmdline")
@pytest.mark.parametrize(
    "query",
    [b"/help", b"%2Fhelp", b"//X", b"/out:C:/x.txt", b"%5Cdir",
     b"%5C%5Chost%5Cshare"],
)
def test_isindex_leading_slash_rejected(server, query):
    status = server.raw_status(_req(b"/cgi-bin/envdump.exe?" + query))
    assert status == 400


# CVE-2004-2636 and friends: path traversal.

def test_dotdot_traversal_rejected(server):
    status = server.raw_status(_req(b"/../SRC/Tiny.dpr"))
    assert status == 403


def test_encoded_dotdot_traversal_rejected(server):
    status = server.raw_status(_req(b"/%2e%2e/SRC/Tiny.dpr"))
    assert status == 403


def test_backslash_path_rejected(server):
    status = server.raw_status(_req(b"/a\\b.html"))
    assert status == 403


def test_null_byte_in_path_rejected(server):
    status = server.raw_status(_req(b"/a%00b.html"))
    assert status in (400, 403)


# GHSA-wxxh-8845-3c89 (v2.05): control bytes in the decoded URI path.

def test_control_byte_in_path_rejected(server):
    status = server.raw_status(_req(b"/a%01b.html"))
    assert status == 400


# CVE-2024-5193 (v1.99): CRLF injection into the Location header.

def test_crlf_not_reflected_into_location(server):
    data = server.raw(_req(b"/sub%0d%0aX-Evil:1"))
    head = data.split(b"\r\n\r\n", 1)[0]
    assert b"X-Evil" not in head


# CVE-2024-34199 (v1.99): request line and header size limits.

def test_oversized_header_line_rejected(server):
    status = server.raw_status(
        _req(b"/index.html", b"X-Big: " + b"A" * 9000 + b"\r\n")
    )
    assert status in (None, 400)


def test_server_survives_oversized_header(server):
    status, _, _ = server.request("GET", "/index.html")
    assert status == 200


# v2.03: Content-Length strictness on the request side (CWE-444 family).

def test_malformed_request_content_length_rejected(server):
    for bad in (b"abc", b"1 2", b"-1", b"999999999999"):
        payload = (
            b"POST /cgi-bin/postecho.exe HTTP/1.1\r\nHost: t\r\n"
            b"Content-Length: " + bad + b"\r\nConnection: close\r\n\r\n"
        )
        status = server.raw_status(payload)
        assert status in (None, 400), bad


def test_duplicate_request_content_length_rejected(server):
    payload = (
        b"POST /cgi-bin/postecho.exe HTTP/1.1\r\nHost: t\r\n"
        b"Content-Length: 5\r\nContent-Length: 5\r\n"
        b"Connection: close\r\n\r\nhello"
    )
    status = server.raw_status(payload)
    assert status == 400


def test_empty_request_content_length_rejected(server):
    # A present Content-Length with an empty value is malformed and must
    # not be read as an absent header.
    payload = (
        b"POST /cgi-bin/postecho.exe HTTP/1.1\r\nHost: t\r\n"
        b"Content-Length:\r\nConnection: close\r\n\r\n"
    )
    status = server.raw_status(payload)
    assert status == 400


def test_duplicate_empty_request_content_length_rejected(server):
    # Two empty Content-Length fields must trip the duplicate check, not
    # slide through because both look like the absent-header value.
    payload = (
        b"POST /cgi-bin/postecho.exe HTTP/1.1\r\nHost: t\r\n"
        b"Content-Length:\r\nContent-Length:\r\n"
        b"Connection: close\r\n\r\n"
    )
    status = server.raw_status(payload)
    assert status == 400


# GHSA-56x3-254q-j68q (v2.05): unimplemented Transfer-Encoding must 501.

def test_transfer_encoding_chunked_501(server):
    payload = (
        b"POST /cgi-bin/postecho.exe HTTP/1.1\r\nHost: t\r\n"
        b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        b"0\r\n\r\n"
    )
    status = server.raw_status(payload)
    assert status == 501


# v2.04: strict header-line validation (CWE-444 parser differentials).

def test_obs_fold_header_rejected(server):
    status = server.raw_status(
        _req(b"/index.html", b"X-A: 1\r\n \tfolded\r\n")
    )
    assert status == 400


def test_header_name_with_space_rejected(server):
    status = server.raw_status(_req(b"/index.html", b"X A: 1\r\n"))
    assert status == 400


def test_percent_encoded_crlf_in_header_value_rejected(server):
    status = server.raw_status(
        _req(b"/index.html", b"X-A: a%0d%0ab\r\n")
    )
    assert status == 400


# A CGI Location holding an absolute filesystem path must not send files under
# cgi-bin; mixedcase_server's root has uppercase letters.


def _assert_location_refused(env, target):
    status, _, body = env.request(
        "GET", "/cgi-bin/loclocal.exe?target=" + target
    )
    assert body[:2] != b"MZ", "script executable disclosed, status %s" % status
    assert env.cgi_marker not in body, "cgi-bin file disclosed, status %s" % status
    assert status == 403, status


def test_cgi_location_path_to_script_refused(mixedcase_server):
    _assert_location_refused(mixedcase_server, "self")


def test_cgi_location_path_to_cgi_bin_file_refused(mixedcase_server):
    _assert_location_refused(mixedcase_server, "secret")


def test_cgi_location_path_to_static_file_served(mixedcase_server):
    status, _, body = mixedcase_server.request(
        "GET", "/cgi-bin/loclocal.exe?target=page"
    )
    assert status == 200, status
    assert b"tinyweb-static-page" in body


# CVE-2026 pending (v2.02): resource-exhaustion limits. Slow by nature.

@pytest.mark.slow
def test_connection_timeout_cuts_off_trickling_client(server):
    # CConnectionTimeoutSecs (30 s) applies to a client that keeps the
    # request alive by trickling bytes, the classic Slowloris shape. The
    # silent shapes are covered by the tests that follow this one.
    start = time.monotonic()
    closed_at = None
    with socket.create_connection((server.host, server.port), timeout=5) as s:
        s.sendall(b"GET /index.html HTTP/1.1\r\nX-Drip: ")
        s.settimeout(2)
        for _ in range(60):
            try:
                s.sendall(b"a")
            except OSError:
                closed_at = time.monotonic() - start
                break
            try:
                data = s.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                closed_at = time.monotonic() - start
                break
            if data == b"" or b" 408 " in data:
                closed_at = time.monotonic() - start
                break
    assert closed_at is not None, "server never cut off the trickling client"
    # The lower bound proves the close came from CConnectionTimeoutSecs
    # (30 s) and not from an immediate parser rejection of the partial
    # request; the upper bound keeps a hung server from passing.
    assert 25 < closed_at < 50, closed_at


# GHSA-xw7w-f9v5-8xw7: the limit must also hold while the server waits in a
# read, and must be counted per request, not per connection.

# TinyWeb keeps a connection open only when the request asks for it.
KEEPALIVE_GET = (
    b"GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: Keep-Alive\r\n\r\n"
)

def _read_response(s):
    """Read one response with a Content-Length body from a kept-alive
    socket; return (status, body)."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(4096)
        assert chunk, "connection closed inside the response head: %r" % data
        data += chunk
    head, body = data.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    length = None
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    assert length is not None, head
    while len(body) < length:
        chunk = s.recv(4096)
        assert chunk, "connection closed inside the response body"
        body += chunk
    return int(lines[0].split()[1]), body


@pytest.mark.slow
@pytest.mark.parametrize(
    "sent",
    [
        b"",
        b"GET / HTTP/1.1\r\nHost: t\r\n",
        b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\nabc",
    ],
    ids=["nothing", "partial-headers", "partial-body"],
)
def test_connection_timeout_cuts_off_silent_client(server, sent):
    # A client that connects and never sends a byte, or sends part of a
    # request and stops, got no answer until the resetter thread shut the
    # socket down 5 to 6 minutes later.
    start = time.monotonic()
    with socket.create_connection((server.host, server.port), timeout=5) as s:
        if sent:
            s.sendall(sent)
        s.settimeout(60)
        try:
            data = s.recv(4096)
        except socket.timeout:
            pytest.fail("server kept a silent connection for 60 s")
        elapsed = time.monotonic() - start
        # One recv may return part of the status line; read to its end.
        s.settimeout(10)
        while data and b"\r\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    assert data.split(b"\r\n", 1)[0].split()[1:2] == [b"408"], data[:80]
    assert 25 < elapsed < 45, elapsed


@pytest.mark.slow
def test_connection_timeout_is_counted_per_request(server):
    # Four requests 20 s apart on one connection: each arrives within the
    # limit of the one before it, so none may be answered 408. With one
    # clock per connection the server checked it only when it began to wait
    # for a request, so the first wait begun past 30 s, the one for the
    # fourth request, was answered 408 at once.
    with socket.create_connection((server.host, server.port), timeout=5) as s:
        s.settimeout(15)
        for n in range(4):
            if n:
                time.sleep(20)
            s.sendall(KEEPALIVE_GET)
            status, body = _read_response(s)
            assert status == 200, (n, status)
            assert body.startswith(b"tinyweb-static-index"), (n, body)


@pytest.mark.slow
def test_idle_keepalive_connection_closed_without_response(server):
    # Between requests the client owes nothing, so an idle persistent
    # connection is closed after the limit with no 408 (RFC 9112 9.5).
    with socket.create_connection((server.host, server.port), timeout=5) as s:
        s.settimeout(15)
        s.sendall(KEEPALIVE_GET)
        status, _ = _read_response(s)
        assert status == 200, status
        start = time.monotonic()
        s.settimeout(60)
        try:
            data = s.recv(4096)
        except socket.timeout:
            pytest.fail("server kept an idle connection for 60 s")
        except ConnectionError:
            data = b""
        elapsed = time.monotonic() - start
    assert data == b"", data[:80]
    assert 25 < elapsed < 45, elapsed


def test_server_alive_after_security_tests(server):
    status, _, _ = server.request("GET", "/index.html")
    assert status == 200
