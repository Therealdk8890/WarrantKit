"""Loopback-only authenticated checkpoint API reference.

This reference intentionally refuses non-loopback binds. It is NOT a
production remote authority: TLS, independent identity, authorization,
secret rotation and rollback-resistant storage remain external obligations.
"""
from __future__ import annotations

import hmac
import json
import math
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from threading import BoundedSemaphore, Timer
from urllib.parse import unquote, urlsplit

from .agentcontainment_fence_recovery import TrustedRegistryCheckpoint
from .checkpoint_sqlite_reference import SQLiteCheckpointAuthority


class BoundedCheckpointServer(ThreadingHTTPServer):
    """Bound accepted workers before spawning, with an absolute connection deadline."""

    def __init__(self, address, handler, *, max_workers, request_timeout_seconds):
        self._worker_slots = BoundedSemaphore(max_workers)
        self._request_timeout_seconds = request_timeout_seconds
        super().__init__(address, handler)

    @staticmethod
    def _expire_request(request):
        try:
            request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        request.close()

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(self._request_timeout_seconds)
        return request, address

    def process_request(self, request, client_address):
        # No thread is created for an excess connection, even before headers
        # or authentication. Do not block the accept loop waiting for a slot.
        if not self._worker_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        deadline = Timer(self._request_timeout_seconds, self._expire_request, args=(request,))
        deadline.daemon = True
        try:
            deadline.start()
            self.finish_request(request, client_address)
        except OSError:
            # Includes deadline expiry, incomplete bodies and client disconnects.
            pass
        except Exception:
            self.handle_error(request, client_address)
        finally:
            deadline.cancel()
            self.shutdown_request(request)
            self._worker_slots.release()


def make_checkpoint_server(host: str, port: int, *, database_path: str,
                           bearer_token: str, max_workers: int = 16,
                           request_timeout_seconds: float = 5.0) -> ThreadingHTTPServer:
    """Build an authenticated local reference endpoint, never a public bind."""
    if not ip_address(host).is_loopback:
        raise ValueError("checkpoint reference API must bind to loopback")
    if not isinstance(bearer_token, str) or len(bearer_token) < 32:
        raise ValueError("checkpoint API token must have at least 32 characters")
    if type(max_workers) is not int or not 1 <= max_workers <= 128:
        raise ValueError("checkpoint worker limit must be an integer from 1 to 128")
    if (type(request_timeout_seconds) not in (int, float)
            or not math.isfinite(request_timeout_seconds)
            or not 0 < request_timeout_seconds <= 300):
        raise ValueError("checkpoint request timeout must be finite and between 0 and 300 seconds")
    authority = SQLiteCheckpointAuthority(database_path)
    expected = ("Bearer " + bearer_token).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status: int, payload: dict) -> None:
            data = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self) -> bool:
            supplied = self.headers.get("Authorization", "").encode("utf-8")
            if hmac.compare_digest(supplied, expected):
                return True
            self._reply(401, {"error": "unauthorized"})
            return False

        def do_POST(self) -> None:
            if not self._authorized():
                return
            if self.path != "/v1/checkpoints/advance":
                self._reply(404, {"error": "not found"})
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 4096:
                    self._reply(413, {"error": "invalid request size"})
                    return
                payload = json.loads(self.rfile.read(size))
                required = {
                    "agent_id", "epoch", "fence_sha256", "incident_sha256"
                }
                if (not isinstance(payload, dict) or not required <= set(payload)
                        or set(payload) - required - {"digest_scope"}):
                    raise ValueError("invalid checkpoint fields")
                proposed = TrustedRegistryCheckpoint(**payload)
                changed = authority.advance(proposed)
            except (ValueError, TypeError, KeyError) as exc:
                self._reply(400, {"error": "invalid checkpoint"})
                return
            except Exception:
                self._reply(409, {"error": "checkpoint denied or unavailable"})
                return
            self._reply(200, {"advanced": changed})

        def do_GET(self) -> None:
            if not self._authorized():
                return
            prefix = "/v1/checkpoints/"
            try:
                target = urlsplit(self.path)
            except ValueError:
                self._reply(400, {"error": "invalid request target"})
                return
            if target.scheme or target.netloc or "?" in self.path or "#" in self.path:
                self._reply(400, {"error": "invalid request target"})
                return
            if not target.path.startswith(prefix):
                self._reply(404, {"error": "not found"})
                return
            encoded_id = target.path[len(prefix):]
            if (not encoded_id or "/" in encoded_id
                    or re.search(r"%(?![0-9a-fA-F]{2})", encoded_id)):
                self._reply(400, {"error": "invalid agent"})
                return
            try:
                # Decode exactly once: team%252Fworker denotes the literal
                # identity team%2Fworker, not team/worker.
                agent_id = unquote(encoded_id, encoding="utf-8", errors="strict")
            except UnicodeError:
                self._reply(400, {"error": "invalid agent"})
                return
            try:
                record = authority.read(agent_id)
            except Exception:
                self._reply(503, {"error": "checkpoint unavailable"})
                return
            if record is None:
                self._reply(404, {"error": "checkpoint missing"})
                return
            payload = {
                "agent_id": record.agent_id, "epoch": record.epoch,
                "fence_sha256": record.fence_sha256,
                "incident_sha256": record.incident_sha256,
            }
            if record.digest_scope != "registry-bytes-v1":
                payload["digest_scope"] = record.digest_scope
            self._reply(200, payload)

        def log_message(self, format, *args):
            # Do not log bearer tokens or arbitrary request paths.
            pass

    return BoundedCheckpointServer(
        (host, port), Handler, max_workers=max_workers,
        request_timeout_seconds=request_timeout_seconds,
    )
