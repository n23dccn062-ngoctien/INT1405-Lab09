"""Tiến trình 3: Secure RPC Client Proxy (Client_Alice).

Thực hiện đầy đủ chuỗi bắt tay Needham-Schroeder với KDC & Server_Bob, sau đó gửi
các lời gọi RPC mã hóa AES-256-CBC + HMAC-SHA256 kèm Nonce chống tấn công Replay.

Chạy độc lập:
    python secure_client.py --kdc-port 9101 --server-port 9102
"""

from __future__ import annotations

import argparse
import base64
import secrets
import time
from typing import Any

from crypto_primitives import SecurityError, key_fingerprint, open_packet, seal_packet
from kdc_daemon import derive_demo_master_key
from rpc_transport import send_rpc


class SecureRPCClient:
    """Client Proxy giữ phiên bảo mật sau khi bắt tay Needham-Schroeder."""

    def __init__(
        self,
        kdc_addr: tuple[str, int],
        server_addr: tuple[str, int],
        client_id: str = "Client_Alice",
        server_id: str = "Server_Bob",
        client_key: bytes | None = None,
        timeout: float = 3.0,
    ) -> None:
        self.kdc_addr = kdc_addr
        self.server_addr = server_addr
        self.client_id = client_id
        self.server_id = server_id
        self._client_key = (
            derive_demo_master_key(client_id) if client_key is None else client_key
        )
        self.timeout = timeout

        self.session_id: str | None = None
        self.session_key: bytes | None = None
        self.last_ticket: dict[str, str] | None = None
        self.last_enc_ra: dict[str, str] | None = None
        self.last_wire_packet: dict[str, Any] | None = None
        self.last_nonce_a: int | None = None
        self.last_nonce_b: int | None = None

    def _emit(self, line: str) -> None:
        print(line, flush=True)

    def authenticate(self, nonce_a: int | None = None) -> dict[str, Any]:
        """Thực thi bắt tay Needham-Schroeder 5 bước với KDC và Server_Bob."""
        r_a = secrets.randbits(128) if nonce_a is None else int(nonce_a)
        self._emit(
            f"[CLIENT] Requesting Session Key for {self.server_id} from KDC (Nonce R_A = {r_a})..."
        )

        # Bước 1 -> 2: Hỏi KDC xin khóa phiên K_AB và Ticket_Bob
        kdc_resp = send_rpc(
            self.kdc_addr[0],
            self.kdc_addr[1],
            {
                "action": "KDC_AS_REQ",
                "client_id": self.client_id,
                "server_id": self.server_id,
                "nonce_a": r_a,
            },
            timeout=self.timeout,
        )
        if not kdc_resp.get("ok"):
            raise SecurityError(f"KDC_REJECTED:{kdc_resp.get('error')}")

        reply = open_packet(
            self._client_key,
            kdc_resp["enc_reply"],
            aad=f"KDC_RESP:{self.client_id}",
        )
        if int(reply["nonce_a"]) != r_a:
            raise SecurityError("KDC_NONCE_MISMATCH")
        if str(reply["server_id"]) != self.server_id:
            raise SecurityError("KDC_SERVER_MISMATCH")

        k_ab = base64.b64decode(reply["session_key_b64"], validate=True)
        ticket_bob = reply["ticket_bob"]
        self._emit(
            f"[CLIENT] Decrypted KDC Response (K_AB fp={key_fingerprint(k_ab)}) | "
            f"Ticket_Bob Forwarded to {self.server_id}."
        )

        # Bước 3 -> 4: Gửi Ticket_Bob kèm E_{K_AB}(R_A) cho Server_Bob
        enc_ra = seal_packet(
            k_ab,
            {"nonce_a": r_a, "client_id": self.client_id},
            aad="NS_MSG3_RA",
        )
        init_resp = send_rpc(
            self.server_addr[0],
            self.server_addr[1],
            {
                "action": "NS_AUTH_INIT",
                "ticket_bob": ticket_bob,
                "enc_ra": enc_ra,
            },
            timeout=self.timeout,
        )
        if not init_resp.get("ok"):
            raise SecurityError(f"SERVER_AUTH_INIT_FAILED:{init_resp.get('error')}")

        session_id = str(init_resp["session_id"])
        ch_body = open_packet(k_ab, init_resp["enc_rb"], aad=f"NS_MSG4:{session_id}")
        if int(ch_body.get("nonce_a_echo", -1)) != r_a:
            raise SecurityError("SERVER_NONCE_A_MISMATCH")
        if ch_body.get("server_id") != self.server_id:
            raise SecurityError("SERVER_ID_MISMATCH")
        r_b = int(ch_body["nonce_b"])

        # Bước 5: Trả lời thử thách E_{K_AB}(R_B - 1)
        enc_rb_minus_1 = seal_packet(
            k_ab,
            {"nonce_b_minus_1": r_b - 1},
            aad=f"NS_MSG5:{session_id}",
        )
        confirm_resp = send_rpc(
            self.server_addr[0],
            self.server_addr[1],
            {
                "action": "NS_AUTH_CONFIRM",
                "session_id": session_id,
                "enc_rb_minus_1": enc_rb_minus_1,
            },
            timeout=self.timeout,
        )
        if not confirm_resp.get("ok"):
            raise SecurityError(f"SERVER_CONFIRM_FAILED:{confirm_resp.get('error')}")

        confirm_body = open_packet(k_ab, confirm_resp["enc_confirm"], aad=f"NS_OK:{session_id}")
        if confirm_body.get("status") != "AUTHENTICATED" or confirm_body.get("session_id") != session_id:
            raise SecurityError("AUTHENTICATION_NOT_CONFIRMED")

        # Chỉ chuyển sang phiên mới sau khi Bob xác nhận bước cuối.
        self.session_id = session_id
        self.session_key = k_ab
        self.last_ticket = ticket_bob
        self.last_enc_ra = enc_ra
        self.last_nonce_a = r_a
        self.last_nonce_b = r_b
        self.last_wire_packet = None
        self._emit(
            f"[CLIENT] Secure Channel Established with {self.server_id}! "
            f"(session={session_id[:8]}, R_B={r_b})"
        )
        return {
            "session_id": session_id,
            "nonce_a": r_a,
            "nonce_b": r_b,
            "key_fp": key_fingerprint(k_ab),
        }

    def call_rpc(
        self,
        op: str,
        key: str,
        value: Any = None,
        nonce: str | None = None,
        ts: float | None = None,
    ) -> dict[str, Any]:
        """Gửi một lời gọi RPC bảo mật AES-256-CBC + HMAC-SHA256."""
        if self.session_id is None or self.session_key is None:
            raise SecurityError("NOT_AUTHENTICATED")
        rpc_nonce = secrets.token_hex(16) if nonce is None else str(nonce)
        req_ts = time.time() if ts is None else float(ts)
        payload: dict[str, Any] = {
            "op": op,
            "key": key,
            "value": value,
            "nonce": rpc_nonce,
            "ts": round(req_ts, 3),
        }
        envelope = seal_packet(
            self.session_key,
            payload,
            aad=f"RPC_REQ:{self.session_id}",
        )
        wire_pkt = {
            "action": "SECURE_RPC",
            "session_id": self.session_id,
            "envelope": envelope,
        }
        self.last_wire_packet = wire_pkt
        arg_str = f"'{key}', {value!r}" if op == "Write" else f"'{key}'"
        self._emit(
            f"[CLIENT] Executing Secure RPC: {op}({arg_str}) | "
            f"iv={envelope['iv'][:12]}.. hmac={envelope['hmac'][:12]}.."
        )

        resp = send_rpc(
            self.server_addr[0],
            self.server_addr[1],
            wire_pkt,
            timeout=self.timeout,
        )
        if not resp.get("ok"):
            raise SecurityError(f"RPC_REJECTED:{resp.get('error')}")

        resp_body = open_packet(
            self.session_key,
            resp["envelope"],
            aad=f"RPC_RESP:{self.session_id}",
        )
        if resp_body.get("request_nonce") != rpc_nonce:
            raise SecurityError("RESPONSE_NONCE_MISMATCH")
        return resp_body["result"]


def main() -> None:
    parser = argparse.ArgumentParser(description="INT1405 Lab 09 Secure RPC Client")
    parser.add_argument("--kdc-host", default="127.0.0.1")
    parser.add_argument("--kdc-port", type=int, default=9101)
    parser.add_argument("--server-host", default="127.0.0.1")
    parser.add_argument("--server-port", type=int, default=9102)
    args = parser.parse_args()

    client = SecureRPCClient(
        kdc_addr=(args.kdc_host, args.kdc_port),
        server_addr=(args.server_host, args.server_port),
    )
    client.authenticate()
    w = client.call_rpc("Write", "Balance", 500)
    r = client.call_rpc("Read", "Balance")
    print(f"[CLIENT] Result Write={w} | Read={r}", flush=True)


if __name__ == "__main__":
    main()
