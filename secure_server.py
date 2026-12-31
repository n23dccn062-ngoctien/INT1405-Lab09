"""Tiến trình 2: Secure Resource Server (Server_Bob).

Thực thi:
- Giải mã Ticket_Bob từ Needham-Schroeder (kiểm tra HMAC, hạn vé, chống phát lại vé).
- Thử thách hai chiều bằng Nonce R_B và xác nhận R_B - 1.
- Kênh RPC bảo mật AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC).
- Bộ đệm Nonce và kiểm tra độ lệch thời gian để chặn tấn công Replay.

Chạy độc lập:
    python secure_server.py --host 127.0.0.1 --port 9102
"""

from __future__ import annotations

import argparse
import base64
import math
import secrets
import signal
import sys
import threading
import time
from typing import Any

from crypto_primitives import SecurityError, key_fingerprint, open_packet, seal_packet
from kdc_daemon import derive_demo_master_key
from rpc_transport import ThreadingRPCServer


class SecureResourceServer:
    """Máy chủ tài nguyên bảo mật xác thực qua KDC/Needham-Schroeder."""

    def __init__(
        self,
        server_id: str = "Server_Bob",
        host: str = "127.0.0.1",
        port: int = 0,
        server_key: bytes | None = None,
        max_clock_skew: float = 30.0,
        nonce_ttl: float = 600.0,
    ) -> None:
        self.server_id = server_id
        self.host = host
        self.port = port
        self._server_key = (
            derive_demo_master_key(server_id) if server_key is None else server_key
        )
        self.max_clock_skew = max_clock_skew
        self.nonce_ttl = nonce_ttl

        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._seen_tickets: dict[str, float] = {}
        self._store: dict[str, Any] = {}
        self._server: ThreadingRPCServer | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self.port
        return int(self._server.server_address[1])

    def start(self) -> None:
        self._server = ThreadingRPCServer((self.host, self.port), self._handle_rpc)
        self._server.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.stop()
            self._server = None

    def get_store_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._store)

    def _emit(self, line: str) -> None:
        print(line, flush=True)

    def _prune_unlocked(self, now: float) -> None:
        expired_tickets = [h for h, exp in self._seen_tickets.items() if exp < now]
        for h in expired_tickets:
            del self._seen_tickets[h]
        for sess in self._sessions.values():
            expired_nonces = [n for n, exp in sess["seen_nonces"].items() if exp < now]
            for n in expired_nonces:
                del sess["seen_nonces"][n]

    def _handle_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        action = req.get("action")
        if action == "PING":
            return {"ok": True, "server_id": self.server_id}

        if action == "NS_AUTH_INIT":
            return self._handle_auth_init(req)
        if action == "NS_AUTH_CONFIRM":
            return self._handle_auth_confirm(req)
        if action == "SECURE_RPC":
            return self._handle_secure_rpc(req)
        return {"ok": False, "error": f"UNKNOWN_ACTION:{action}"}

    def _handle_auth_init(self, req: dict[str, Any]) -> dict[str, Any]:
        """Thông điệp 3 -> 4: Giải mã Ticket_Bob, xác minh hạn & replay, phát R_B."""
        ticket_env = req.get("ticket_bob")
        enc_ra = req.get("enc_ra")
        if not isinstance(ticket_env, dict) or not isinstance(enc_ra, dict):
            return {"ok": False, "error": "INVALID_AUTH_INIT"}

        try:
            ticket = open_packet(self._server_key, ticket_env, aad=f"TICKET:{self.server_id}")
        except SecurityError as exc:
            self._emit(f"[SERVER] REJECTED Ticket_Bob: {exc}")
            return {"ok": False, "error": f"INVALID_TICKET:{exc}"}

        now = time.time()
        issued_at = float(ticket.get("issued_at", 0))
        expires_at = float(ticket.get("expires_at", 0))
        ticket_id = str(ticket.get("ticket_id", ""))
        if ticket.get("server_id") != self.server_id:
            self._emit("[SERVER] REJECTED Ticket_Bob: WRONG_SERVER_ID")
            return {"ok": False, "error": "WRONG_SERVER_ID"}
        if now > expires_at + self.max_clock_skew or issued_at > now + self.max_clock_skew:
            self._emit("[SERVER] REJECTED Ticket_Bob: TICKET_EXPIRED")
            return {"ok": False, "error": "TICKET_EXPIRED"}

        try:
            k_ab = base64.b64decode(ticket["session_key_b64"], validate=True)
            auth_ra = open_packet(k_ab, enc_ra, aad="NS_MSG3_RA")
        except Exception as exc:
            self._emit(f"[SERVER] REJECTED NS_AUTH_INIT payload: {exc}")
            return {"ok": False, "error": "INVALID_MSG3_PAYLOAD"}

        client_id = str(ticket["client_id"])
        if auth_ra.get("client_id") != client_id:
            return {"ok": False, "error": "CLIENT_ID_MISMATCH"}

        nonce_a = auth_ra.get("nonce_a")
        nonce_b = secrets.randbits(128)
        session_id = secrets.token_hex(8)

        with self._lock:
            self._prune_unlocked(now)
            if ticket_id in self._seen_tickets:
                self._emit("[SERVER] REJECTED Ticket_Bob: TICKET_REPLAY_DETECTED")
                return {"ok": False, "error": "TICKET_REPLAY_DETECTED"}
            self._seen_tickets[ticket_id] = expires_at + self.max_clock_skew
            self._sessions[session_id] = {
                "client_id": client_id,
                "k_ab": k_ab,
                "expires_at": expires_at,
                "challenge_rb": nonce_b,
                "authenticated": False,
                "seen_nonces": {},
            }

        enc_rb = seal_packet(
            k_ab,
            {"nonce_b": nonce_b, "nonce_a_echo": nonce_a, "server_id": self.server_id},
            aad=f"NS_MSG4:{session_id}",
        )
        self._emit(
            f"[SERVER] Ticket_Bob Decrypted (K_AB fp={key_fingerprint(k_ab)}) | "
            f"Issuing Challenge R_B = {nonce_b} to {client_id}."
        )
        return {"ok": True, "session_id": session_id, "enc_rb": enc_rb}

    def _handle_auth_confirm(self, req: dict[str, Any]) -> dict[str, Any]:
        """Thông điệp 5: Xác minh E_{K_AB}(R_B - 1) để hoàn tất xác thực hai chiều."""
        session_id = str(req.get("session_id", ""))
        enc_rb_minus_1 = req.get("enc_rb_minus_1")
        with self._lock:
            sess = self._sessions.get(session_id)
        if sess is None:
            return {"ok": False, "error": "UNKNOWN_SESSION"}
        if sess["authenticated"]:
            self._emit("[SERVER] REJECTED NS_AUTH_CONFIRM: HANDSHAKE_REPLAY_DETECTED")
            return {"ok": False, "error": "HANDSHAKE_REPLAY_DETECTED"}

        try:
            body = open_packet(sess["k_ab"], enc_rb_minus_1, aad=f"NS_MSG5:{session_id}")
        except SecurityError as exc:
            self._emit(f"[SERVER] REJECTED NS_AUTH_CONFIRM: {exc}")
            return {"ok": False, "error": str(exc)}

        expected = int(sess["challenge_rb"]) - 1
        if int(body.get("nonce_b_minus_1", -999999)) != expected:
            self._emit("[SERVER] REJECTED NS_AUTH_CONFIRM: CHALLENGE_MISMATCH")
            return {"ok": False, "error": "CHALLENGE_MISMATCH"}

        with self._lock:
            if time.time() > sess["expires_at"] + self.max_clock_skew:
                return {"ok": False, "error": "SESSION_EXPIRED"}
            if sess["authenticated"]:
                return {"ok": False, "error": "HANDSHAKE_REPLAY_DETECTED"}
            sess["authenticated"] = True
        self._emit(
            f"[SERVER] Nonce Challenge R_B = {sess['challenge_rb']} Verified "
            f"(R_B - 1 = {expected}) | Session {session_id[:8]} AUTHENTICATED."
        )
        confirm = seal_packet(
            sess["k_ab"],
            {"status": "AUTHENTICATED", "session_id": session_id},
            aad=f"NS_OK:{session_id}",
        )
        return {"ok": True, "enc_confirm": confirm}

    def _handle_secure_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        """Thực thi RPC đã mã hóa AES-256-CBC + HMAC-SHA256 kèm kiểm tra Nonce Replay."""
        session_id = str(req.get("session_id", ""))
        envelope = req.get("envelope")
        with self._lock:
            sess = self._sessions.get(session_id)
        if sess is None or not sess["authenticated"]:
            self._emit("[SERVER] REJECTED SECURE_RPC: UNAUTHENTICATED_SESSION")
            return {"ok": False, "error": "UNAUTHENTICATED_SESSION"}

        now = time.time()
        if now > float(sess["expires_at"]) + self.max_clock_skew:
            self._emit("[SERVER] REJECTED SECURE_RPC: SESSION_EXPIRED")
            return {"ok": False, "error": "SESSION_EXPIRED"}

        # Bước 1: Kiểm tra HMAC-SHA256 trước khi giải mã AES-CBC (Encrypt-then-MAC)
        try:
            payload = open_packet(sess["k_ab"], envelope, aad=f"RPC_REQ:{session_id}")
        except SecurityError as exc:
            self._emit(f"[SERVER] REJECTED SECURE_RPC: {exc}")
            return {"ok": False, "error": str(exc)}

        # Bước 2: Kiểm tra độ mới qua timestamp và cache nonce (chống Replay)
        rpc_nonce = payload.get("nonce")
        ts = float(payload.get("ts", 0))
        if not isinstance(rpc_nonce, str) or not rpc_nonce:
            return {"ok": False, "error": "MISSING_NONCE"}
        if not math.isfinite(ts) or abs(now - ts) > self.max_clock_skew:
            self._emit(
                f"[SERVER] REJECTED SECURE_RPC: STALE_TIMESTAMP (delta={abs(now - ts):.1f}s)"
            )
            return {"ok": False, "error": "STALE_TIMESTAMP"}

        with self._lock:
            self._prune_unlocked(now)
            if rpc_nonce in sess["seen_nonces"]:
                self._emit(
                    f"[SERVER] REJECTED SECURE_RPC: REPLAY_ATTACK_DETECTED "
                    f"(duplicate nonce={rpc_nonce[:12]}...)"
                )
                return {"ok": False, "error": "REPLAY_ATTACK_DETECTED"}
            sess["seen_nonces"][rpc_nonce] = max(now + self.nonce_ttl, ts + self.max_clock_skew)

            op = str(payload.get("op", ""))
            key = str(payload.get("key", ""))
            if op == "Write":
                val = payload.get("value")
                self._store[key] = val
                result: dict[str, Any] = {"status": "OK", "op": "Write", "key": key, "value": val}
            elif op == "Read":
                if key in self._store:
                    result = {"status": "OK", "op": "Read", "key": key, "found": True, "value": self._store[key]}
                else:
                    result = {"status": "OK", "op": "Read", "key": key, "found": False, "value": None}
            elif op == "Delete":
                existed = key in self._store
                self._store.pop(key, None)
                result = {"status": "OK", "op": "Delete", "key": key, "deleted": existed}
            else:
                result = {"status": "ERROR", "error": f"UNSUPPORTED_OP:{op}"}

        self._emit(
            f"[SERVER] HMAC Verified OK | Nonce Fresh OK ({rpc_nonce[:8]}...) | "
            f"Decrypted RPC {op}('{key}') Successful."
        )
        resp_payload = {
            "request_nonce": rpc_nonce,
            "ts": round(time.time(), 3),
            "result": result,
        }
        resp_env = seal_packet(sess["k_ab"], resp_payload, aad=f"RPC_RESP:{session_id}")
        return {"ok": True, "envelope": resp_env}


def main() -> None:
    parser = argparse.ArgumentParser(description="INT1405 Lab 09 Secure Resource Server")
    parser.add_argument("--server-id", default="Server_Bob")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9102)
    parser.add_argument("--max-skew", type=float, default=30.0)
    args = parser.parse_args()

    srv = SecureResourceServer(
        server_id=args.server_id,
        host=args.host,
        port=args.port,
        max_clock_skew=args.max_skew,
    )
    srv.start()
    print(f"[SERVER] READY {args.host}:{srv.bound_port}", flush=True)

    stop_event = threading.Event()

    def _sig_handler(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)
    try:
        while not stop_event.is_set():
            stop_event.wait(0.25)
    finally:
        srv.stop()
        sys.exit(0)


if __name__ == "__main__":
    main()
