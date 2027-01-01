"""CGI scripts that held a server thread for good (GHSA-j63h-jvv9-w8v2).

A script that reads its input up to the end of the stream, one that writes
more than the Content-Length it declared, one that never exits, and one
whose child process keeps the pipes open.
"""

import time


def test_script_reading_stdin_to_the_end_is_answered(server):
    status, _, body = server.request(
        "POST", "/cgi-bin/stdineof.exe", body=b"x" * 1000, timeout=20
    )
    assert status == 200, body
    assert b"stdineof-bytes=1000" in body


def test_output_past_content_length_is_dropped(server):
    raw = server.raw(
        b"GET /cgi-bin/overrun.exe HTTP/1.1\r\nHost: t\r\n"
        b"Connection: close\r\n\r\n",
        timeout=20,
    )
    head, _, body = raw.partition(b"\r\n\r\n")
    assert head.split(b"\r\n", 1)[0].split()[1:2] == [b"200"], raw[:300]
    assert body == b"hello"


def test_script_writing_past_the_body_limit_is_terminated(server):
    start = time.monotonic()
    status, _, body = server.request("GET", "/cgi-bin/bigout.exe", timeout=30)
    elapsed = time.monotonic() - start
    assert status == 500, body[:300]
    assert b"bigout-filler" not in body
    assert elapsed < 20, elapsed


def test_script_over_the_time_limit_is_terminated(cgi_timeout_server):
    start = time.monotonic()
    status, _, body = cgi_timeout_server.request(
        "GET", "/cgi-bin/hang.exe", timeout=30
    )
    elapsed = time.monotonic() - start
    assert status == 500, body
    assert b"CGI script timed out" in body
    assert b"hang-body" not in body
    assert elapsed < 20, elapsed


def test_pipes_held_by_a_child_of_the_script_do_not_hold_the_answer(
        cgi_timeout_server):
    start = time.monotonic()
    status, _, body = cgi_timeout_server.request(
        "GET", "/cgi-bin/orphan.exe", timeout=30
    )
    elapsed = time.monotonic() - start
    assert status == 200, body
    assert b"orphan-body" in body
    assert elapsed < 15, elapsed


def test_servers_alive_after_cgi_limit_tests(server, cgi_timeout_server):
    for env in (server, cgi_timeout_server):
        status, _, body = env.request("GET", "/cgi-bin/envdump.exe")
        assert status == 200, body
