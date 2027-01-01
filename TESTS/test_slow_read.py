"""Slow-read tests (GHSA-9c2f-h6pm-p76p).

A client that asks for a large file and then stops reading, or reads a few
bytes a second, must not hold its connection slot: the server gives up on a
send that makes no progress for 30 s and on a response whose average rate
stays under the floor. A client that is merely slow keeps its download.
"""

import hashlib
import socket
import time

import pytest

BLOCK = bytes(range(256)) * 256  # 64 KB
BIG_NAME = "slowread-big.bin"
BIG_SIZE = 8 * 1024 * 1024
MID_NAME = "slowread-mid.bin"
MID_SIZE = 2 * 1024 * 1024


def _make(server, name, size):
    with open(server.webroot / name, "wb") as f:
        for _ in range(size // len(BLOCK)):
            f.write(BLOCK)


@pytest.fixture(scope="module", autouse=True)
def _files(server):
    _make(server, BIG_NAME, BIG_SIZE)
    _make(server, MID_NAME, MID_SIZE)


def _connect(server, rcvbuf):
    """Connect with a small receive buffer, so that the server's sends block
    soon after the client stops reading."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        s.settimeout(10)
        s.connect((server.host, server.port))
    except BaseException:
        s.close()
        raise
    return s


def _get(name):
    return (
        "GET /%s HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n" % name
    ).encode("ascii")


def _drain(s, idle_secs):
    """Read until the server ends the connection or sends nothing for
    idle_secs; return (bytes read, whether the connection ended)."""
    total = 0
    s.settimeout(idle_secs)
    try:
        while True:
            b = s.recv(65536)
            if not b:
                return total, True
            total += len(b)
    except socket.timeout:
        return total, False
    except ConnectionError:
        return total, True


def test_large_file_downloads_intact(server):
    status, headers, body = server.request("GET", "/" + BIG_NAME, timeout=60)
    assert status == 200
    assert int(headers["Content-Length"]) == BIG_SIZE
    assert len(body) == BIG_SIZE
    want = hashlib.sha256(BLOCK * (BIG_SIZE // len(BLOCK))).hexdigest()
    assert hashlib.sha256(body).hexdigest() == want


@pytest.mark.slow
def test_client_that_never_reads_is_dropped(server):
    # The response is far larger than the socket buffers, so the server
    # blocks in send. The send timeout ends that wait, so a client that
    # begins to read after 45 s must not receive the whole file.
    with _connect(server, 4096) as s:
        s.sendall(_get(BIG_NAME))
        time.sleep(45)
        total, ended = _drain(s, 10)
    assert ended, "server still holds the connection after 45 s"
    assert total < BIG_SIZE, total


@pytest.mark.slow
def test_trickle_reader_is_dropped(server):
    # 64 bytes a second keeps the connection from ever being idle, yet the
    # 8 MB response would take 36 hours. The rate is far below the floor,
    # so the socket buffers fill well inside the test's limit.
    start = time.monotonic()
    ended = False
    total = 0
    with _connect(server, 4096) as s:
        s.sendall(_get(BIG_NAME))
        s.settimeout(5)
        while time.monotonic() - start < 150:
            try:
                b = s.recv(64)
            except socket.timeout:
                continue
            except ConnectionError:
                ended = True
                break
            if not b:
                ended = True
                break
            total += len(b)
            time.sleep(1)
    assert ended, "server served a 64 B/s reader for 150 s"
    assert total < BIG_SIZE, total


@pytest.mark.slow
def test_slow_reader_above_the_floor_completes(server):
    # About 40 KB/s: the download outlasts the 30 s grace period and must
    # still arrive whole.
    rate = 40 * 1024
    start = time.monotonic()
    data = b""
    with _connect(server, 8192) as s:
        s.sendall(_get(MID_NAME))
        s.settimeout(30)
        while time.monotonic() - start < 180:
            allowed = int((time.monotonic() - start) * rate) - len(data)
            if allowed < 1024:
                time.sleep(0.05)
                continue
            b = s.recv(min(allowed, 65536))
            if not b:
                break
            data += b
    head, _, body = data.partition(b"\r\n\r\n")
    assert head.split(b"\r\n", 1)[0].split()[1:2] == [b"200"], head[:80]
    assert len(body) == MID_SIZE, len(body)
    assert time.monotonic() - start > 35


# CI runs the slow tests in a second session with its own server, so the
# check runs in both sessions, each time after the tests above.
def test_server_alive_after_fast_slow_read_tests(server):
    status, _, _ = server.request("GET", "/index.html")
    assert status == 200


@pytest.mark.slow
def test_server_alive_after_slow_read_tests(server):
    status, _, _ = server.request("GET", "/index.html")
    assert status == 200
