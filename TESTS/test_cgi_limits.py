"""CGI scripts that held a server thread for good (GHSA-j63h-jvv9-w8v2).

A script that reads its input up to the end of the stream, one that writes
more than the Content-Length it declared, one that never exits, and one
whose child process keeps the pipes open.
"""

import socket
import threading
import time

import pytest


def test_script_reading_stdin_to_the_end_is_answered(server):
    status, _, body = server.request(
        "POST", "/cgi-bin/stdineof.exe", body=b"x" * 1000, timeout=20
    )
    assert status == 200, body
    assert b"stdineof-bytes=1000" in body


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_script_reading_empty_stdin_to_the_end_is_answered(server, method):
    # No request body: no writer thread runs, and the server itself closes
    # its end of the input pipe.
    body = b"" if method == "POST" else None
    start = time.monotonic()
    status, _, answer = server.request(
        method, "/cgi-bin/stdineof.exe", body=body, timeout=20
    )
    elapsed = time.monotonic() - start
    assert status == 200, answer
    assert b"stdineof-bytes=0" in answer
    assert elapsed < 10, elapsed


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


def test_concurrent_scripts_do_not_inherit_each_others_pipes(
        cgi_timeout_server):
    # Scripts started at the same moment: the long-lived ones (hang.exe,
    # terminated by this server after 3 s) must not inherit a pipe end of
    # a short one. A short script whose output pipe is held open elsewhere
    # is not answered before the holder is gone, so each short request
    # has to finish well inside those 3 s.
    server = cgi_timeout_server
    rounds, hangs, quicks = 4, 2, 4
    slow = []
    errors = []
    held = []
    done = []

    def hang(barrier):
        s = socket.create_connection((server.host, server.port), timeout=10)
        held.append(s)
        barrier.wait(timeout=10)
        s.sendall(b"GET /cgi-bin/hang.exe HTTP/1.1\r\nHost: t\r\n"
                  b"Connection: close\r\n\r\n")

    def quick(barrier):
        try:
            barrier.wait(timeout=10)
            start = time.monotonic()
            status, _, body = server.request(
                "GET", "/cgi-bin/envdump.exe", timeout=30
            )
            elapsed = time.monotonic() - start
            if status != 200:
                errors.append((status, body[:200]))
            if elapsed > 2:
                slow.append(elapsed)
            done.append(elapsed)
        except (OSError, threading.BrokenBarrierError) as e:
            errors.append(repr(e))

    try:
        for _ in range(rounds):
            barrier = threading.Barrier(hangs + quicks)
            threads = [threading.Thread(target=hang, args=(barrier,))
                       for _ in range(hangs)]
            threads += [threading.Thread(target=quick, args=(barrier,))
                        for _ in range(quicks)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(60)
    finally:
        # Wait for the server to end every hang.exe, so none outlives the
        # test and keeps its file locked.
        for s in held:
            try:
                s.settimeout(20)
                while s.recv(4096):
                    pass
            except OSError:
                pass
            s.close()
    assert not errors, errors
    assert not slow, slow
    assert len(done) == rounds * quicks, len(done)


def test_servers_alive_after_cgi_limit_tests(server, cgi_timeout_server):
    for env in (server, cgi_timeout_server):
        status, _, body = env.request("GET", "/cgi-bin/envdump.exe")
        assert status == 200, body
