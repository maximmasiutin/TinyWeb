"""CGI behavior tests.

The first test is the regression that broke every classic CGI in
v2.03-v2.05: a CGI response without Content-Length (RFC 3875 makes the
header optional) was rejected by DoCollect's strict numeric validation and
turned into 500 Internal Server Error. All CGITEST examples respond without
Content-Length, so they are used here as fixtures unchanged.
"""

import pytest


def test_cgi_response_without_content_length(server):
    # Regression: v2.03..v2.05 answered 500 here.
    status, _, body = server.request("GET", "/cgi-bin/envdump.exe")
    assert status == 200, body
    assert b"envdump-marker" in body
    assert b"REQUEST_METHOD=GET" in body


def test_cgi_response_with_content_length(server):
    status, _, body = server.request("GET", "/cgi-bin/clenresp.exe")
    assert status == 200, body
    assert b"clenresp-marker" in body


def test_query_string_reaches_environment(server):
    status, _, body = server.request("GET", "/cgi-bin/envdump.exe?a=1&b=2")
    assert status == 200, body
    assert b"QUERY_STRING=a=1&b=2" in body
    # A query containing '=' is NOT an ISINDEX query: no command-line args.
    assert b"ARGC=0" in body


ISINDEX_QUERIES = [
    "searchword", "abc_1.2:x", "/help", "%2Fhelp", "//X", "-x",
    "%5C%5Chost%5Cshare", "a%26calc.exe", "a%22b",
]


@pytest.mark.usefixtures("isindex_environment_only")
@pytest.mark.parametrize("query", ISINDEX_QUERIES)
def test_isindex_query_is_no_argument_by_default(server, query):
    status, _, body = server.request("GET", "/cgi-bin/envdump.exe?" + query)
    assert status == 200, body
    assert ("QUERY_STRING=" + query).encode("ascii") in body.splitlines()
    assert b"ARGC=0" in body


@pytest.mark.parametrize("query", ["searchword", "/help", "-x"])
def test_post_query_is_never_an_argument(server, query):
    status, _, body = server.request(
        "POST", "/cgi-bin/envdump.exe?" + query, body=b""
    )
    assert status == 200, body
    assert ("QUERY_STRING=" + query).encode("ascii") in body.splitlines()
    assert b"ARGC=0" in body


@pytest.mark.usefixtures("isindex_cmdline")
def test_isindex_query_becomes_argument(server):
    # RFC 3875 Section 4.4: a query without '=' is passed as a command line.
    status, _, body = server.request("GET", "/cgi-bin/envdump.exe?searchword")
    assert status == 200, body
    assert b"QUERY_STRING=searchword" in body
    assert b"ARGC=1" in body
    assert b"ARGV1=searchword" in body


@pytest.mark.usefixtures("isindex_cmdline")
def test_isindex_safe_characters_accepted(server):
    # The STRICT_CGI_PARAMS whitelist must keep legitimate ISINDEX
    # queries working: security hardening, not CGI breakage.
    status, _, body = server.request("GET", "/cgi-bin/envdump.exe?abc_1.2:x")
    assert status == 200, body
    assert b"ARGV1=abc_1.2:x" in body


def test_http_headers_mapped_to_environment(server):
    status, _, body = server.request(
        "GET",
        "/cgi-bin/envdump.exe",
        headers={"User-Agent": "tinyweb-suite", "Cookie": "k=v"},
    )
    assert status == 200, body
    assert b"HTTP_USER_AGENT=tinyweb-suite" in body
    assert b"HTTP_COOKIE=k=v" in body
    assert b"GATEWAY_INTERFACE=CGI/1.1" in body
    assert b"SCRIPT_NAME=/cgi-bin/envdump.exe" in body


def test_post_body_reaches_stdin(server):
    payload = (b"x=" + b"a" * 65534)  # 64 KiB total
    status, _, body = server.request(
        "POST",
        "/cgi-bin/postecho.exe",
        body=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert status == 200, body
    assert ("postecho-bytes=%d" % len(payload)).encode() in body
    assert payload in body


def test_status_directive_sets_http_status(server):
    status, _, body = server.request("GET", "/cgi-bin/statusdir.exe")
    assert status == 404, body
    assert b"statusdir-marker" in body


def test_location_directive_url(server):
    status, headers, body = server.request("GET", "/cgi-bin/locdir.exe")
    assert status == 302, body
    assert headers.get("Location") == "http://example.invalid/moved"


def test_duplicate_content_length_response_rejected(server):
    # RFC 9110 Section 8.6 strictness on the CGI response side must stay.
    status, _, body = server.request("GET", "/cgi-bin/dupclen.exe")
    assert status == 500, body


def test_malformed_content_length_response_rejected(server):
    status, _, body = server.request("GET", "/cgi-bin/badclen.exe")
    assert status == 500, body


def test_empty_content_length_response_rejected(server):
    # A present but empty Content-Length is malformed, not absent; only a
    # truly absent header may use the body-derived length.
    status, _, body = server.request("GET", "/cgi-bin/emptyclen.exe")
    assert status == 500, body


def test_cgitest_hello_c(server):
    if not server.caps["gcc"]:
        pytest.skip("gcc not available: CGITEST C examples not built")
    status, _, body = server.request("GET", "/cgi-bin/hello.exe")
    assert status == 200, body
    assert b"Hello, world" in body


def test_cgitest_helloh_c(server):
    if not server.caps["gcc"]:
        pytest.skip("gcc not available: CGITEST C examples not built")
    status, _, body = server.request("GET", "/cgi-bin/helloh.exe")
    assert status == 200, body
    assert b"<H1>Hello, world!</H1>" in body


def test_cgitest_login_post_flow(server):
    if not server.caps["login"]:
        pytest.skip("login.dpr fixture not built")
    form = b"userid=Jimmi&password=Hendrix"
    status, _, body = server.request(
        "POST",
        "/cgi-bin/login.exe",
        body=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert status == 200, body
    assert b"successfully logged in" in body


def test_head_cgi_answer_carries_no_body(server):
    # RFC 3875 Section 4.3.3: the server discards what the script writes after
    # its header for a HEAD request.
    raw = server.raw(
        b"HEAD /cgi-bin/envdump.exe HTTP/1.1\r\nHost: t\r\n"
        b"Connection: close\r\n\r\n"
    )
    head, _, tail = raw.partition(b"\r\n\r\n")
    assert b" 200 " in head.split(b"\r\n", 1)[0], head
    assert tail == b""


STDERR_LOGGED = b"stderrout-marker <b>&#22'</b>#0D#0A"
STDERR_CAP = 8192


def _error_log(server):
    return (server.logdir / "error_log").read_bytes()


@pytest.mark.parametrize(
    "mode, expected",
    [("none", 500), ("status", 404), ("url", 302), ("missing", 403), ("ok", 200)],
)
def test_cgi_stderr_goes_to_error_log_not_to_client(server, mode, expected):
    logged = len(_error_log(server))
    raw = server.raw(
        b"GET /cgi-bin/stderrout.exe?mode=" + mode.encode("ascii")
        + b" HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
    )
    head = raw.split(b"\r\n", 1)[0]
    assert head.split()[1:2] == [str(expected).encode("ascii")], raw
    assert b"stderrout-marker" not in raw
    if mode == "ok":
        assert b"stderrout-body" in raw
    assert STDERR_LOGGED in _error_log(server)[logged:]


def test_cgi_without_output_answers_fixed_text(server):
    status, _, body = server.request("GET", "/cgi-bin/stderrout.exe?mode=none")
    assert status == 500, body
    assert body == (
        b"<HTML><TITLE>500 Internal Server Error</TITLE><BODY><H1>"
        b"CGI script /cgi-bin/stderrout.exe returned nothing</H1></BODY></HTML>"
    )


def test_error_page_escapes_markup(server):
    status, _, body = server.request("GET", "/cgi-bin/stderrout.exe?mode=markup")
    assert status == 404, body
    assert body == (
        b"<HTML><TITLE>404 &lt;b&gt;&amp;&quot;&#39;&lt;/b&gt;</TITLE>"
        b"<BODY><H1></H1></BODY></HTML>"
    )


def test_cgi_stderr_log_entry_is_bounded(server):
    logged = len(_error_log(server))
    status, _, body = server.request("GET", "/cgi-bin/stderrout.exe?mode=flood")
    assert status == 500, body
    added = _error_log(server)[logged:]
    assert b"stderrout-flood" in added
    assert len(added) < 4 * STDERR_CAP


def test_server_alive_after_cgi_tests(server):
    status, _, _ = server.request("GET", "/index.html")
    assert status == 200
