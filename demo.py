"""Kịch bản trình diễn Lab 09 trên 3 tiến trình socket tách biệt (KDC, Server, Client)."""

from __future__ import annotations

import base64
import copy
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from crypto_primitives import SecurityError
from rpc_transport import send_rpc
from secure_client import SecureRPCClient


class _ProcLogPipe:
    """Đọc stdout của tiến trình con theo thời gian thực để tránh treo pipe."""

    def __init__(self, proc: subprocess.Popen[str], sink: list[str], lock: threading.Lock) -> None:
        self.proc = proc
        self.sink = sink
        self.lock = lock
        self.port = 0
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        assert self.proc.stdout is not None
        for raw in self.proc.stdout:
            line = raw.rstrip("\r\n")
            if "READY " in line:
                self.port = int(line.rsplit(":", 1)[1])
                self.ready.set()
            with self.lock:
                self.sink.append(line)
            print(line, flush=True)


def _wait_ready(pipe: _ProcLogPipe, name: str, timeout: float = 5.0) -> None:
    if not pipe.ready.wait(timeout):
        raise TimeoutError(f"Tiến trình {name} không sẵn sàng sau {timeout}s")


def main() -> None:
    results_dir = Path("results")
    results_dir.mkdir(exist_ok=True)
    transcript: list[str] = []
    lock = threading.Lock()

    def log(msg: str) -> None:
        with lock:
            transcript.append(msg)
        print(msg, flush=True)

    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"

    script_dir = Path(__file__).resolve().parent
    kdc_proc = subprocess.Popen(
        [sys.executable, "-u", str(script_dir / "kdc_daemon.py"), "--port", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        env=env,
    )
    srv_proc = subprocess.Popen(
        [sys.executable, "-u", str(script_dir / "secure_server.py"), "--port", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        env=env,
    )

    try:
        kdc_pipe = _ProcLogPipe(kdc_proc, transcript, lock)
        srv_pipe = _ProcLogPipe(srv_proc, transcript, lock)
        _wait_ready(kdc_pipe, "KDC")
        _wait_ready(srv_pipe, "Server_Bob")
        kdc_port, srv_port = kdc_pipe.port, srv_pipe.port

        log("=" * 74)
        log("LAB 09: SECURE RPC & KDC AUTHENTICATION PROXY SIMULATOR (3 PROCESSES)")
        log(f"KDC PID={kdc_proc.pid} (:{kdc_port}) | Server_Bob PID={srv_proc.pid} (:{srv_port}) | Client PID={os.getpid()}")
        log("=" * 74)

        client = SecureRPCClient(
            kdc_addr=("127.0.0.1", kdc_port),
            server_addr=("127.0.0.1", srv_port),
        )
        client._emit = log  # type: ignore[method-assign]

        # ---- Kịch bản 1: Bắt tay Needham-Schroeder ----
        log("\n--- SCENARIO 1: Needham-Schroeder KDC Handshake ---")
        auth_info = client.authenticate()
        time.sleep(0.1)

        # ---- Kịch bản 2: Kênh RPC bảo mật AES-256-CBC + HMAC-SHA256 ----
        log("\n--- SCENARIO 2: Encrypted RPC (AES-256-CBC + HMAC-SHA256) ---")
        res_write = client.call_rpc("Write", "Balance", 500)
        captured_write = copy.deepcopy(client.last_wire_packet)
        log(f"[CLIENT] Write Response (decrypted & MAC ok): {res_write}")

        res_read1 = client.call_rpc("Read", "Balance")
        iv1 = client.last_wire_packet["envelope"]["iv"]  # type: ignore[index]
        ct1 = client.last_wire_packet["envelope"]["ciphertext"]  # type: ignore[index]
        res_read2 = client.call_rpc("Read", "Balance")
        iv2 = client.last_wire_packet["envelope"]["iv"]  # type: ignore[index]
        ct2 = client.last_wire_packet["envelope"]["ciphertext"]  # type: ignore[index]
        log(f"[CLIENT] Read1={res_read1['value']} | Read2={res_read2['value']}")
        log(f"[CHECK] CBC Random IV Check: IV1!=IV2 ({iv1 != iv2}) | CT1!=CT2 ({ct1 != ct2})")
        time.sleep(0.1)

        # ---- Kịch bản 3: Tấn công sửa đổi gói tin (Tampering / MITM) ----
        log("\n--- SCENARIO 3: Active Modification Attack (Encrypt-then-MAC Check) ---")
        tampered = copy.deepcopy(captured_write)
        raw_ct = bytearray(base64.b64decode(tampered["envelope"]["ciphertext"]))
        raw_ct[0] ^= 0x01  # lật đúng 1 bit trong ciphertext
        tampered["envelope"]["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
        tamper_resp = send_rpc("127.0.0.1", srv_port, tampered)
        log(f"[ATTACKER] Flipped 1 bit in AES ciphertext -> Server returned: {tamper_resp}")

        tampered_mac = copy.deepcopy(captured_write)
        h = tampered_mac["envelope"]["hmac"]
        tampered_mac["envelope"]["hmac"] = ("0" if h[0] != "0" else "1") + h[1:]
        mac_resp = send_rpc("127.0.0.1", srv_port, tampered_mac)
        log(f"[ATTACKER] Modified HMAC tag -> Server returned: {mac_resp}")
        time.sleep(0.1)

        # ---- Kịch bản 4: Tấn công phát lại (RPC Nonce Replay & Ticket Replay) ----
        log("\n--- SCENARIO 4: Replay Attack Mitigation (Nonce & Denning-Sacco Ticket) ---")
        res_upd = client.call_rpc("Write", "Balance", 900)
        log(f"[CLIENT] Updated Balance -> {res_upd['value']}")

        replay_resp = send_rpc("127.0.0.1", srv_port, captured_write)
        log(f"[ATTACKER] Replayed captured Write('Balance', 500) -> Server returned: {replay_resp}")

        res_after = client.call_rpc("Read", "Balance")
        log(f"[CLIENT] Balance unchanged after replay attempt: {res_after['value']}")

        # Tấn công phát lại vé cũ Ticket_Bob (Message 3)
        ticket_replay = send_rpc(
            "127.0.0.1",
            srv_port,
            {
                "action": "NS_AUTH_INIT",
                "ticket_bob": client.last_ticket,
                "enc_ra": client.last_enc_ra,
            },
        )
        log(f"[ATTACKER] Replayed old Ticket_Bob (Msg 3) -> Server returned: {ticket_replay}")
        time.sleep(0.1)

        # ---- Kịch bản 5: Giả mạo danh tính & giảm số khóa KDC ----
        log("\n--- SCENARIO 5: Unknown Principal & KDC Key Scaling Math ---")
        rogue_resp = send_rpc(
            "127.0.0.1",
            kdc_port,
            {
                "action": "KDC_AS_REQ",
                "client_id": "Intruder_Eve",
                "server_id": "Server_Bob",
                "nonce_a": 12345,
            },
        )
        log(f"[ATTACKER] Unregistered client request -> KDC returned: {rogue_resp}")

        scaling_rows = []
        log(f"{'N hosts':>8} | {'Pairwise N(N-1)/2':>18} | {'KDC (N keys)':>13} | {'Reduction':>10}")
        log("-" * 58)
        for n in (10, 50, 100, 500, 1000):
            pairwise = n * (n - 1) // 2
            reduction = (pairwise - n) / pairwise * 100.0
            scaling_rows.append(
                {
                    "N": n,
                    "pairwise_keys": pairwise,
                    "kdc_keys": n,
                    "reduction_pct": round(reduction, 2),
                }
            )
            log(f"{n:>8} | {pairwise:>18,} | {n:>13,} | {reduction:>9.2f}%")

        (results_dir / "key_scaling.json").write_text(
            json.dumps(scaling_rows, indent=2),
            encoding="utf-8",
        )
        assert res_write["value"] == res_read1["value"] == res_read2["value"] == 500
        assert iv1 != iv2 and ct1 != ct2
        assert tamper_resp["error"] == mac_resp["error"] == "HMAC_VERIFICATION_FAILED"
        assert replay_resp["error"] == "REPLAY_ATTACK_DETECTED" and res_after["value"] == 900
        assert ticket_replay["error"] == "TICKET_REPLAY_DETECTED"
        assert rogue_resp["error"] == "UNKNOWN_PRINCIPAL"

        log("\n--- SCENARIO 6: Renew session and read existing data ---")
        old_key = client.session_key
        renewed = client.authenticate()
        new_id = renewed["session_id"] != auth_info["session_id"]
        new_key = client.session_key != old_key
        balance = client.call_rpc("Read", "Balance")["value"]
        assert new_id and new_key and balance == 900
        log(f"[CHECK] New session ID={new_id} | New session key={new_key} | Balance={balance}")

        log("\n--- SCENARIO 7: Unicode key and JSON null over secure RPC ---")
        key = "sổ-tiết-kiệm"
        client.call_rpc("Write", key, None)
        read = client.call_rpc("Read", key)
        deleted = client.call_rpc("Delete", key)["deleted"]
        missing = client.call_rpc("Read", key)
        assert read["found"] and read["value"] is None and deleted and not missing["found"]
        log(f"[CHECK] Stored null: found={read['found']} | Deleted={deleted} | After delete: found={missing['found']}")
        log("\n[SUMMARY] 7 scenarios verified across KDC, client and server.")
        time.sleep(0.15)
    finally:
        for proc in (kdc_proc, srv_proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()

    trace_path = results_dir / "demo_trace.txt"
    with lock:
        text = "\n".join(transcript) + "\n"
    trace_path.write_text(text, encoding="utf-8")
    print(f"[SAVED] Console trace written to {trace_path}", flush=True)


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")
    main()
