"""Tiến trình 1: KDC Daemon (Key Distribution Center) cấp vé Needham-Schroeder.

Chạy độc lập:
    python kdc_daemon.py --host 127.0.0.1 --port 9101
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import secrets
import signal
import sys
import threading
import time
from typing import Any

from crypto_primitives import key_fingerprint, seal_packet
from rpc_transport import ThreadingRPCServer

DEFAULT_TICKET_TTL = 300.0  # 5 phút


def derive_demo_master_key(principal_id: str, seed: str = "INT1405-LAB09-KDC") -> bytes:
    """Tạo khóa dài hạn 256-bit ổn định để 3 tiến trình khởi chạy tách biệt trong demo."""
    return hashlib.sha256(f"{seed}:{principal_id}".encode("utf-8")).digest()


class KDCDaemon:
    """Trung tâm phân phối khóa (KDC) quản lý khóa bí mật dài hạn và phát hành Ticket."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        key_store: dict[str, bytes] | None = None,
        ticket_ttl: float = DEFAULT_TICKET_TTL,
    ) -> None:
        self.host = host
        self.port = port
        self.ticket_ttl = ticket_ttl
        self._lock = threading.Lock()
        self._keys: dict[str, bytes] = dict(key_store) if key_store is not None else {
            "Client_Alice": derive_demo_master_key("Client_Alice"),
            "Server_Bob": derive_demo_master_key("Server_Bob"),
        }
        self._server: ThreadingRPCServer | None = None
        self.issued_tickets = 0

    def register_key(self, principal_id: str, key: bytes) -> None:
        with self._lock:
            self._keys[principal_id] = key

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

    def _emit(self, line: str) -> None:
        print(line, flush=True)

    def _handle_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        action = req.get("action")
        if action == "PING":
            return {"ok": True, "service": "KDC"}

        if action == "KDC_AS_REQ":
            client_id = str(req.get("client_id", ""))
            server_id = str(req.get("server_id", ""))
            nonce_a = req.get("nonce_a")
            with self._lock:
                k_a = self._keys.get(client_id)
                k_b = self._keys.get(server_id)
            if k_a is None or k_b is None:
                self._emit(f"[KDC] REJECTED unknown principal: client={client_id}, server={server_id}")
                return {"ok": False, "error": "UNKNOWN_PRINCIPAL"}
            if nonce_a is None:
                return {"ok": False, "error": "MISSING_NONCE_A"}

            # Sinh khóa phiên ngẫu nhiên 256-bit K_AB
            k_ab = secrets.token_bytes(32)
            now = time.time()
            expires_at = now + self.ticket_ttl

            # Ticket_Bob được bổ sung dấu thời gian (bản sửa Denning-Sacco chống replay vé cũ)
            ticket_payload = {
                "session_key_b64": base64.b64encode(k_ab).decode("ascii"),
                "client_id": client_id,
                "server_id": server_id,
                "issued_at": round(now, 3),
                "expires_at": round(expires_at, 3),
                "ticket_id": secrets.token_hex(8),
            }
            ticket_bob = seal_packet(k_b, ticket_payload, aad=f"TICKET:{server_id}")

            # Thông điệp 2: E_{K_A}(R_A, Server_Bob, K_AB, Ticket_Bob)
            reply_payload = {
                "nonce_a": nonce_a,
                "server_id": server_id,
                "session_key_b64": base64.b64encode(k_ab).decode("ascii"),
                "expires_at": round(expires_at, 3),
                "ticket_bob": ticket_bob,
            }
            enc_reply = seal_packet(k_a, reply_payload, aad=f"KDC_RESP:{client_id}")

            with self._lock:
                self.issued_tickets += 1
            self._emit(
                f"[KDC] Ticket_Bob Generated | Session Key K_AB Created "
                f"(fp={key_fingerprint(k_ab)}) | {client_id} -> {server_id} (R_A={nonce_a})"
            )
            return {"ok": True, "enc_reply": enc_reply}

        return {"ok": False, "error": f"UNKNOWN_ACTION:{action}"}


def main() -> None:
    parser = argparse.ArgumentParser(description="INT1405 Lab 09 KDC Daemon")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9101)
    parser.add_argument("--ticket-ttl", type=float, default=DEFAULT_TICKET_TTL)
    args = parser.parse_args()

    daemon = KDCDaemon(host=args.host, port=args.port, ticket_ttl=args.ticket_ttl)
    daemon.start()
    print(f"[KDC] READY {args.host}:{daemon.bound_port}", flush=True)

    stop_event = threading.Event()

    def _sig_handler(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)
    try:
        while not stop_event.is_set():
            stop_event.wait(0.25)
    finally:
        daemon.stop()
        sys.exit(0)


if __name__ == "__main__":
    main()
