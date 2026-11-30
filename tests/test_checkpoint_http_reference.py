"""Loopback checkpoint HTTP reference integration tests."""
import json
from http.client import RemoteDisconnected
from urllib.parse import quote
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from agentcontain.checkpoint_http_reference import make_checkpoint_server


TOKEN = "reference-only-credential-" + "x" * 40


def request(url, *, token=TOKEN, payload=None):
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Authorization": "Bearer " + token}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = Request(url, data=body, headers=headers,
                  method="POST" if body is not None else "GET")
    try:
        with urlopen(req, timeout=5) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


@pytest.mark.parametrize("agent_id", ["team/worker", "team%2Fworker", "worker ?#%", "équipe/工作"])
def test_checkpoint_api_round_trips_encoded_agent_identity(tmp_path, agent_id):
    server = make_checkpoint_server("127.0.0.1", 0,
                                    database_path=str(tmp_path / "cp.db"), bearer_token=TOKEN)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}/v1/checkpoints"
    checkpoint = {"agent_id": agent_id, "epoch": 0,
                  "fence_sha256": "a" * 64, "incident_sha256": None}
    try:
        assert request(base + "/advance", payload=checkpoint) == (200, {"advanced": True})
        assert request(base + "/" + quote(agent_id, safe="")) == (200, checkpoint)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_checkpoint_api_preserves_explicit_digest_scope(tmp_path):
    server = make_checkpoint_server("127.0.0.1", 0,
                                    database_path=str(tmp_path / "cp.db"), bearer_token=TOKEN)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}/v1/checkpoints"
    checkpoint = {"agent_id": "agent", "epoch": 0, "fence_sha256": "a" * 64,
                  "incident_sha256": None, "digest_scope": "agent-records-v1"}
    try:
        assert request(base + "/advance", payload=checkpoint) == (200, {"advanced": True})
        assert request(base + "/agent") == (200, checkpoint)
        assert request(base + "/advance", payload=dict(checkpoint, digest_scope="unknown"))[0] == 409
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("path", ["team/worker", "bad%", "bad%GG", "%FF", "agent?x=1", "agent?"])
def test_checkpoint_api_rejects_malformed_or_ambiguous_targets(tmp_path, path):
    server = make_checkpoint_server("127.0.0.1", 0,
                                    database_path=str(tmp_path / "cp.db"), bearer_token=TOKEN)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert request(f"http://127.0.0.1:{server.server_port}/v1/checkpoints/" + path)[0] == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("partial", [
    b"GET /v1/checkpoints/agent HTTP/1.1\r\n",
    ("POST /v1/checkpoints/advance HTTP/1.1\r\nAuthorization: Bearer " + TOKEN
     + "\r\nContent-Length: 100\r\n\r\n{").encode(),
])
def test_idle_headers_or_body_cannot_hold_a_worker_slot(tmp_path, partial):
    import socket
    from threading import Event

    server = make_checkpoint_server("127.0.0.1", 0,
                                    database_path=str(tmp_path / "cp.db"), bearer_token=TOKEN,
                                    max_workers=1, request_timeout_seconds=0.4)
    started = Event()
    setup = server.RequestHandlerClass.setup

    def observed_setup(handler):
        setup(handler)
        started.set()

    server.RequestHandlerClass.setup = observed_setup
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    held = socket.create_connection(server.server_address, timeout=2)
    try:
        held.sendall(partial)
        assert started.wait(timeout=2)
        with socket.create_connection(server.server_address, timeout=2) as excess:
            excess.sendall(b"GET / HTTP/1.0\r\n\r\n")
            try:
                assert excess.recv(4096) == b""
            except ConnectionResetError:
                pass
        # Server expires the held client without requiring client cooperation.
        assert held.recv(4096) == b""
        # Wait for the expired request's cleanup, then exercise a new real client.
        from time import monotonic
        until = monotonic() + 2
        while True:
            try:
                result = request(f"http://127.0.0.1:{server.server_port}/v1/checkpoints/agent")
                break
            except (ConnectionResetError, RemoteDisconnected):
                if monotonic() >= until:
                    raise
        assert result[0] == 404
    finally:
        held.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_trickled_headers_are_limited_by_absolute_deadline(tmp_path):
    import socket
    from time import monotonic

    server = make_checkpoint_server("127.0.0.1", 0,
                                    database_path=str(tmp_path / "cp.db"), bearer_token=TOKEN,
                                    max_workers=1, request_timeout_seconds=0.4)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    start = monotonic()
    closed = False
    try:
        with socket.create_connection(server.server_address, timeout=2) as held:
            held.settimeout(0.03)
            held.sendall(b"GET /v1/checkpoints/agent HTTP/1.1\r\nX-Slow: ")
            while monotonic() - start < 1.5:
                try:
                    held.sendall(b"x")  # Frequent progress prevents an idle timeout.
                    if held.recv(1) == b"":
                        closed = True
                        break
                except TimeoutError:
                    continue
                except (BrokenPipeError, ConnectionResetError):
                    closed = True
                    break
        assert closed, "trickled headers bypassed the absolute request deadline"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_checkpoint_api_rejects_public_bind_and_weak_secret(tmp_path):
    with pytest.raises(ValueError, match="loopback"):
        make_checkpoint_server("0.0.0.0", 0,
                               database_path=str(tmp_path / "cp.db"),
                               bearer_token=TOKEN)
    with pytest.raises(ValueError, match="token"):
        make_checkpoint_server("127.0.0.1", 0,
                               database_path=str(tmp_path / "cp.db"),
                               bearer_token="short")


def test_checkpoint_api_auth_cas_and_restart(tmp_path):
    path = str(tmp_path / "cp.db")
    server = make_checkpoint_server("127.0.0.1", 0,
                                    database_path=path, bearer_token=TOKEN)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}/v1/checkpoints"
    initial = {
        "agent_id": "agent", "epoch": 0,
        "fence_sha256": "a" * 64, "incident_sha256": None,
    }
    try:
        assert request(base + "/agent", token="wrong")[0] == 401
        assert request(base + "/agent")[0] == 404
        assert request(base + "/advance", payload=initial) == (200, {"advanced": True})
        assert request(base + "/advance", payload=initial) == (200, {"advanced": False})
        assert request(base + "/agent") == (200, initial)
        conflict = dict(initial, fence_sha256="b" * 64)
        assert request(base + "/advance", payload=conflict)[0] == 409
        gap = dict(initial, epoch=2)
        assert request(base + "/advance", payload=gap)[0] == 409
        assert request(base + "/agent") == (200, initial)
        next_epoch = dict(initial, epoch=1, fence_sha256="b" * 64)
        assert request(base + "/advance", payload=next_epoch) == (200, {"advanced": True})
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    reopened = make_checkpoint_server("127.0.0.1", 0,
                                      database_path=path, bearer_token=TOKEN)
    thread = Thread(target=reopened.serve_forever, daemon=True)
    thread.start()
    try:
        assert request(f"http://127.0.0.1:{reopened.server_port}/v1/checkpoints/agent") == (
            200, next_epoch
        )
    finally:
        reopened.shutdown()
        reopened.server_close()
        thread.join(timeout=5)
