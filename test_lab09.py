"""Bộ kiểm thử bảo mật và tích hợp 3 tiến trình cho Lab 09."""

from __future__ import annotations

import base64
import contextlib
import copy
import io
import os
import secrets
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from crypto_primitives import (
    AESCipher,
    SecurityError,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    pkcs7_pad,
    pkcs7_unpad,
    seal_packet,
)
from kdc_daemon import KDCDaemon, derive_demo_master_key
from rpc_transport import send_rpc
from secure_client import SecureRPCClient
from secure_server import SecureResourceServer


class TestLab09SecureRPC(unittest.TestCase):
    def test_tc01_nist_fips197_test_vectors(self) -> None:
        # FIPS-197 Appendix C.1 (AES-128)
        key128 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct128_exp = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        aes128 = AESCipher(key128)
        self.assertEqual(aes128.encrypt_block(pt), ct128_exp)
        self.assertEqual(aes128.decrypt_block(ct128_exp), pt)

        # FIPS-197 Appendix C.3 (AES-256)
        key256 = bytes.fromhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        )
        ct256_exp = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        aes256 = AESCipher(key256)
        self.assertEqual(aes256.encrypt_block(pt), ct256_exp)
        self.assertEqual(aes256.decrypt_block(ct256_exp), pt)

    def test_tc02_cbc_random_iv_and_pkcs7(self) -> None:
        key = secrets.token_bytes(32)
        msg = b"Write('Balance', 500) -- repeated block test!!"
        iv1, ct1 = aes_cbc_encrypt(key, msg)
        iv2, ct2 = aes_cbc_encrypt(key, msg)
        self.assertNotEqual(iv1, iv2)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(aes_cbc_decrypt(key, iv1, ct1), msg)
        self.assertEqual(aes_cbc_decrypt(key, iv2, ct2), msg)

        padded = pkcs7_pad(b"abc")
        self.assertEqual(len(padded), 16)
        self.assertEqual(pkcs7_unpad(padded), b"abc")
        with self.assertRaises(SecurityError):
            pkcs7_unpad(b"a" * 15 + b"\x04")

    def test_tc03_three_os_subprocesses_end_to_end(self) -> None:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        base = Path(__file__).resolve().parent

        kdc_p = subprocess.Popen(
            [sys.executable, "-u", str(base / "kdc_daemon.py"), "--port", "0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        srv_p = subprocess.Popen(
            [sys.executable, "-u", str(base / "secure_server.py"), "--port", "0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        try:
            assert kdc_p.stdout is not None and srv_p.stdout is not None
            kdc_ready = kdc_p.stdout.readline()
            srv_ready = srv_p.stdout.readline()
            self.assertIn("READY", kdc_ready)
            self.assertIn("READY", srv_ready)
            kdc_port = int(kdc_ready.rsplit(":", 1)[1])
            srv_port = int(srv_ready.rsplit(":", 1)[1])

            with contextlib.redirect_stdout(io.StringIO()):
                client = SecureRPCClient(("127.0.0.1", kdc_port), ("127.0.0.1", srv_port))
                auth = client.authenticate(nonce_a=84920)
                w = client.call_rpc("Write", "Balance", 500)
                r = client.call_rpc("Read", "Balance")
            self.assertTrue(auth["session_id"])
            self.assertEqual(w["status"], "OK")
            self.assertEqual(r["value"], 500)
        finally:
            for p in (kdc_p, srv_p):
                if p.stdout is not None:
                    p.stdout.close()
                p.terminate()
                p.wait(timeout=3.0)

    def run(self, result=None):
        with contextlib.redirect_stdout(io.StringIO()):
            return super().run(result)

    def _start_cluster(self, ticket_ttl: float = 300.0, max_skew: float = 30.0):
        kdc = KDCDaemon(port=0, ticket_ttl=ticket_ttl)
        srv = SecureResourceServer(port=0, max_clock_skew=max_skew)
        kdc.start()
        srv.start()
        client = SecureRPCClient(("127.0.0.1", kdc.bound_port), ("127.0.0.1", srv.bound_port))
        return kdc, srv, client

    def test_tc04_kdc_nonce_mismatch_rejected(self) -> None:
        kdc, srv, client = self._start_cluster()
        try:
            kdc_resp = send_rpc(
                "127.0.0.1", kdc.bound_port,
                {"action": "KDC_AS_REQ", "client_id": "Client_Alice", "server_id": "Server_Bob", "nonce_a": 11111},
            )
            self.assertTrue(kdc_resp["ok"])
            with patch("secure_client.send_rpc", return_value=kdc_resp) as rpc:
                with self.assertRaisesRegex(SecurityError, "KDC_NONCE_MISMATCH"):
                    client.authenticate(nonce_a=22222)
            self.assertEqual(rpc.call_count, 1)
            self.assertIsNone(client.session_id)
        finally:
            kdc.stop()
            srv.stop()

    def test_tc05_challenge_rb_and_unauthenticated_rpc(self) -> None:
        kdc, srv, client = self._start_cluster()
        try:
            # Gửi SECURE_RPC khi chưa xác thực
            unauth = send_rpc(
                "127.0.0.1", srv.bound_port,
                {"action": "SECURE_RPC", "session_id": "fake", "envelope": {}},
            )
            self.assertEqual(unauth["error"], "UNAUTHENTICATED_SESSION")

            # Bắt đầu bắt tay nhưng trả lời sai R_B - 1
            kdc_resp = send_rpc(
                "127.0.0.1", kdc.bound_port,
                {"action": "KDC_AS_REQ", "client_id": "Client_Alice", "server_id": "Server_Bob", "nonce_a": 33333},
            )
            from crypto_primitives import open_packet
            dec = open_packet(derive_demo_master_key("Client_Alice"), kdc_resp["enc_reply"], aad="KDC_RESP:Client_Alice")
            k_ab = base64.b64decode(dec["session_key_b64"])
            enc_ra = seal_packet(k_ab, {"nonce_a": 33333, "client_id": "Client_Alice"}, aad="NS_MSG3_RA")
            init = send_rpc(
                "127.0.0.1", srv.bound_port,
                {"action": "NS_AUTH_INIT", "ticket_bob": dec["ticket_bob"], "enc_ra": enc_ra},
            )
            sid = init["session_id"]
            ch = open_packet(k_ab, init["enc_rb"], aad=f"NS_MSG4:{sid}")
            bad_confirm = seal_packet(k_ab, {"nonce_b_minus_1": ch["nonce_b"]}, aad=f"NS_MSG5:{sid}")
            res = send_rpc(
                "127.0.0.1", srv.bound_port,
                {"action": "NS_AUTH_CONFIRM", "session_id": sid, "enc_rb_minus_1": bad_confirm},
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "CHALLENGE_MISMATCH")
        finally:
            kdc.stop()
            srv.stop()

    def test_tc06_hmac_tampering_and_aad_swap(self) -> None:
        kdc, srv, client = self._start_cluster()
        try:
            client.authenticate()
            client.call_rpc("Write", "Balance", 500)
            orig = copy.deepcopy(client.last_wire_packet)

            # Lật 1 bit ciphertext
            bad_ct = copy.deepcopy(orig)
            raw = bytearray(base64.b64decode(bad_ct["envelope"]["ciphertext"]))
            raw[-1] ^= 0x80
            bad_ct["envelope"]["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
            self.assertEqual(send_rpc("127.0.0.1", srv.bound_port, bad_ct)["error"], "HMAC_VERIFICATION_FAILED")

            # Lật 1 bit IV
            bad_iv = copy.deepcopy(orig)
            iv_raw = bytearray(base64.b64decode(bad_iv["envelope"]["iv"]))
            iv_raw[0] ^= 0x01
            bad_iv["envelope"]["iv"] = base64.b64encode(bytes(iv_raw)).decode("ascii")
            self.assertEqual(send_rpc("127.0.0.1", srv.bound_port, bad_iv)["error"], "HMAC_VERIFICATION_FAILED")

            # Sửa HMAC
            bad_mac = copy.deepcopy(orig)
            h = bad_mac["envelope"]["hmac"]
            bad_mac["envelope"]["hmac"] = ("f" if h[0] != "f" else "0") + h[1:]
            self.assertEqual(send_rpc("127.0.0.1", srv.bound_port, bad_mac)["error"], "HMAC_VERIFICATION_FAILED")
        finally:
            kdc.stop()
            srv.stop()

    def test_tc07_rpc_nonce_replay_rejected(self) -> None:
        kdc, srv, client = self._start_cluster()
        try:
            client.authenticate()
            client.call_rpc("Write", "Balance", 500)
            captured = copy.deepcopy(client.last_wire_packet)
            client.call_rpc("Write", "Balance", 900)

            replay = send_rpc("127.0.0.1", srv.bound_port, captured)
            self.assertFalse(replay["ok"])
            self.assertEqual(replay["error"], "REPLAY_ATTACK_DETECTED")
            self.assertEqual(srv.get_store_snapshot()["Balance"], 900)
        finally:
            kdc.stop()
            srv.stop()

    def test_tc08_ticket_replay_and_expiration(self) -> None:
        kdc, srv, client = self._start_cluster(ticket_ttl=0.2, max_skew=0.05)
        try:
            client.authenticate()
            # Replay ngay lập tức -> TICKET_REPLAY_DETECTED
            r1 = send_rpc(
                "127.0.0.1", srv.bound_port,
                {"action": "NS_AUTH_INIT", "ticket_bob": client.last_ticket, "enc_ra": client.last_enc_ra},
            )
            self.assertEqual(r1["error"], "TICKET_REPLAY_DETECTED")

            # Tạo vé mới rồi chờ hết hạn -> TICKET_EXPIRED
            kdc_resp = send_rpc(
                "127.0.0.1", kdc.bound_port,
                {"action": "KDC_AS_REQ", "client_id": "Client_Alice", "server_id": "Server_Bob", "nonce_a": 44444},
            )
            from crypto_primitives import open_packet
            dec = open_packet(derive_demo_master_key("Client_Alice"), kdc_resp["enc_reply"], aad="KDC_RESP:Client_Alice")
            k_ab = base64.b64decode(dec["session_key_b64"])
            enc_ra = seal_packet(k_ab, {"nonce_a": 44444, "client_id": "Client_Alice"}, aad="NS_MSG3_RA")
            time.sleep(0.4)
            r2 = send_rpc(
                "127.0.0.1", srv.bound_port,
                {"action": "NS_AUTH_INIT", "ticket_bob": dec["ticket_bob"], "enc_ra": enc_ra},
            )
            self.assertEqual(r2["error"], "TICKET_EXPIRED")
        finally:
            kdc.stop()
            srv.stop()

    def test_tc09_stale_timestamp_rejected(self) -> None:
        kdc, srv, client = self._start_cluster(max_skew=10.0)
        try:
            client.authenticate()
            with self.assertRaises(SecurityError) as ctx:
                client.call_rpc("Write", "Balance", 123, ts=time.time() - 120.0)
            self.assertIn("STALE_TIMESTAMP", str(ctx.exception))
        finally:
            kdc.stop()
            srv.stop()

    def test_tc10_forged_ticket_wrong_key_rejected(self) -> None:
        kdc, srv, _client = self._start_cluster()
        try:
            fake_k_b = secrets.token_bytes(32)
            fake_k_ab = secrets.token_bytes(32)
            forged_ticket = seal_packet(
                fake_k_b,
                {
                    "session_key_b64": base64.b64encode(fake_k_ab).decode("ascii"),
                    "client_id": "Client_Alice",
                    "server_id": "Server_Bob",
                    "issued_at": time.time(),
                    "expires_at": time.time() + 300,
                    "ticket_id": "deadbeef",
                },
                aad="TICKET:Server_Bob",
            )
            enc_ra = seal_packet(fake_k_ab, {"nonce_a": 999, "client_id": "Client_Alice"}, aad="NS_MSG3_RA")
            res = send_rpc(
                "127.0.0.1", srv.bound_port,
                {"action": "NS_AUTH_INIT", "ticket_bob": forged_ticket, "enc_ra": enc_ra},
            )
            self.assertFalse(res["ok"])
            self.assertIn("INVALID_TICKET", res["error"])
        finally:
            kdc.stop()
            srv.stop()

    def test_tc11_session_renewal(self) -> None:
        kdc, srv, client = self._start_cluster()
        self.addCleanup(kdc.stop)
        self.addCleanup(srv.stop)
        first = client.authenticate()
        old_key = client.session_key
        client.call_rpc("Write", "Balance", 900)
        second = client.authenticate()
        self.assertNotEqual(first["session_id"], second["session_id"])
        self.assertNotEqual(old_key, client.session_key)
        self.assertEqual(client.call_rpc("Read", "Balance")["value"], 900)

    def test_tc12_interrupted_renewal_preserves_session(self) -> None:
        kdc, srv, client = self._start_cluster()
        self.addCleanup(kdc.stop)
        self.addCleanup(srv.stop)
        first = client.authenticate()
        client.call_rpc("Write", "Balance", 720)

        def interrupt_confirm(host, port, request, timeout):
            if request["action"] == "NS_AUTH_CONFIRM":
                raise TimeoutError("confirmation timed out")
            return send_rpc(host, port, request, timeout=timeout)

        with patch("secure_client.send_rpc", side_effect=interrupt_confirm):
            with self.assertRaises(TimeoutError):
                client.authenticate()
        self.assertEqual(client.session_id, first["session_id"])
        self.assertEqual(client.call_rpc("Read", "Balance")["value"], 720)

    def test_tc13_unicode_key_and_null_value(self) -> None:
        kdc, srv, client = self._start_cluster()
        self.addCleanup(kdc.stop)
        self.addCleanup(srv.stop)
        client.authenticate()
        key = "sổ-tiết-kiệm"
        client.call_rpc("Write", key, None)
        before = client.call_rpc("Read", key)
        self.assertTrue(before["found"])
        self.assertIsNone(before["value"])
        self.assertTrue(client.call_rpc("Delete", key)["deleted"])
        self.assertFalse(client.call_rpc("Read", key)["found"])
        self.assertFalse(client.call_rpc("Delete", key)["deleted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
