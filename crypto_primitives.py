"""Các nguyên thủy mật mã chuẩn cho Lab 09 (không cần thư viện ngoài).

Bao gồm:
- AES-128 / AES-256 theo tiêu chuẩn NIST FIPS-197 (thuần Python để chạy đa nền tảng).
- Chế độ AES-CBC kèm đệm PKCS#7 và IV ngẫu nhiên 16 byte cho mỗi gói tin.
- Tách khóa K_enc và K_mac từ khóa phiên K_AB theo hướng HKDF/HMAC-SHA256.
- Đóng gói Encrypt-then-MAC với HMAC-SHA256 (kiểm tra hmac.compare_digest trước khi giải mã).

Lưu ý: Triển khai thuần Python phục vụ mô phỏng học thuật dễ kiểm chứng và tái lập.
Trong hệ thống thực tế cần dùng thư viện đã tăng tốc phần cứng và chống kênh kề
như OpenSSL / cryptography (AES-GCM hoặc AES-CBC + HMAC).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any

BLOCK_SIZE = 16

# Bảng S-Box chuẩn FIPS-197 (Mục 5.1.1)
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

# Bảng Inverse S-Box chuẩn FIPS-197 (Mục 5.3.2)
_INV_SBOX = tuple(_SBOX.index(i) for i in range(256))

_RCON = (
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


class SecurityError(RuntimeError):
    """Ném ra khi xác minh mật mã, HMAC, chữ ký vé hoặc nonce thất bại."""


class AESCipher:
    """Bộ mã khối AES-128 (16 byte) và AES-256 (32 byte) theo FIPS-197."""

    def __init__(self, key: bytes) -> None:
        if len(key) == 16:
            self.nk, self.nr = 4, 10
        elif len(key) == 32:
            self.nk, self.nr = 8, 14
        else:
            raise ValueError("AES key phải dài 16 byte (AES-128) hoặc 32 byte (AES-256)")
        self._round_keys = self._expand_key(key)

    def _expand_key(self, key: bytes) -> list[list[int]]:
        w = [list(key[i : i + 4]) for i in range(0, len(key), 4)]
        total_words = 4 * (self.nr + 1)
        for i in range(self.nk, total_words):
            temp = list(w[i - 1])
            if i % self.nk == 0:
                temp = temp[1:] + temp[:1]  # RotWord
                temp = [_SBOX[b] for b in temp]  # SubWord
                temp[0] ^= _RCON[i // self.nk]
            elif self.nk > 6 and i % self.nk == 4:
                temp = [_SBOX[b] for b in temp]
            w.append([w[i - self.nk][j] ^ temp[j] for j in range(4)])

        round_keys: list[list[int]] = []
        for r in range(self.nr + 1):
            rk: list[int] = []
            for c in range(4):
                rk.extend(w[r * 4 + c])
            round_keys.append(rk)
        return round_keys

    @staticmethod
    def _add_round_key(state: list[int], rk: list[int]) -> None:
        for i in range(16):
            state[i] ^= rk[i]

    @staticmethod
    def _sub_bytes(state: list[int]) -> None:
        for i in range(16):
            state[i] = _SBOX[state[i]]

    @staticmethod
    def _inv_sub_bytes(state: list[int]) -> None:
        for i in range(16):
            state[i] = _INV_SBOX[state[i]]

    @staticmethod
    def _shift_rows(s: list[int]) -> None:
        # Lưu theo cột: vị trí (row, col) = row + 4 * col
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]

    @staticmethod
    def _inv_shift_rows(s: list[int]) -> None:
        s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]

    @staticmethod
    def _mix_columns(s: list[int]) -> None:
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            s[i] ^= t ^ _xtime(a0 ^ a1)
            s[i + 1] ^= t ^ _xtime(a1 ^ a2)
            s[i + 2] ^= t ^ _xtime(a2 ^ a3)
            s[i + 3] ^= t ^ _xtime(a3 ^ a0)

    @staticmethod
    def _inv_mix_columns(s: list[int]) -> None:
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
            s[i] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
            s[i + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
            s[i + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
            s[i + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("Kích thước khối AES phải đúng 16 byte")
        s = list(block)
        self._add_round_key(s, self._round_keys[0])
        for r in range(1, self.nr):
            self._sub_bytes(s)
            self._shift_rows(s)
            self._mix_columns(s)
            self._add_round_key(s, self._round_keys[r])
        self._sub_bytes(s)
        self._shift_rows(s)
        self._add_round_key(s, self._round_keys[self.nr])
        return bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("Kích thước khối AES phải đúng 16 byte")
        s = list(block)
        self._add_round_key(s, self._round_keys[self.nr])
        for r in range(self.nr - 1, 0, -1):
            self._inv_shift_rows(s)
            self._inv_sub_bytes(s)
            self._add_round_key(s, self._round_keys[r])
            self._inv_mix_columns(s)
        self._inv_shift_rows(s)
        self._inv_sub_bytes(s)
        self._add_round_key(s, self._round_keys[0])
        return bytes(s)


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    if not data or len(data) % block_size != 0:
        raise SecurityError("Dữ liệu đệm PKCS#7 không hợp lệ")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise SecurityError("Giá trị đệm PKCS#7 nằm ngoài phạm vi")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise SecurityError("Kiểm tra đệm PKCS#7 thất bại")
    return data[:-pad_len]


def aes_cbc_encrypt(key: bytes, plaintext: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
    """Mã hóa AES-CBC kèm đệm PKCS#7; sinh IV ngẫu nhiên 16 byte nếu không truyền."""
    if iv is None:
        iv = secrets.token_bytes(BLOCK_SIZE)
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV của AES-CBC phải dài đúng 16 byte")
    cipher = AESCipher(key)
    padded = pkcs7_pad(plaintext, BLOCK_SIZE)
    prev = iv
    out = bytearray()
    for i in range(0, len(padded), BLOCK_SIZE):
        blk = bytes(padded[i + j] ^ prev[j] for j in range(BLOCK_SIZE))
        enc = cipher.encrypt_block(blk)
        out.extend(enc)
        prev = enc
    return iv, bytes(out)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Giải mã AES-CBC và gỡ đệm PKCS#7."""
    if len(iv) != BLOCK_SIZE or not ciphertext or len(ciphertext) % BLOCK_SIZE != 0:
        raise SecurityError("IV hoặc ciphertext AES-CBC không hợp lệ")
    cipher = AESCipher(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        blk = ciphertext[i : i + BLOCK_SIZE]
        dec = cipher.decrypt_block(blk)
        out.extend(bytes(dec[j] ^ prev[j] for j in range(BLOCK_SIZE)))
        prev = blk
    return pkcs7_unpad(bytes(out), BLOCK_SIZE)


def derive_channel_keys(master_key: bytes) -> tuple[bytes, bytes]:
    """Tách khóa phiên K_AB thành hai khóa độc lập (K_enc, K_mac) bằng HMAC-SHA256."""
    k_enc = hmac.new(master_key, b"INT1405-LAB09-AES256-ENC", hashlib.sha256).digest()
    k_mac = hmac.new(master_key, b"INT1405-LAB09-HMAC-SHA256", hashlib.sha256).digest()
    return k_enc, k_mac


def compute_hmac_tag(k_mac: bytes, iv: bytes, ciphertext: bytes, aad: bytes = b"") -> str:
    """Tính thẻ HMAC-SHA256 theo mô hình Encrypt-then-MAC kèm AAD."""
    mac = hmac.new(k_mac, digestmod=hashlib.sha256)
    mac.update(b"INT1405-v1|")
    mac.update(len(aad).to_bytes(4, "big"))
    mac.update(aad)
    mac.update(iv)
    mac.update(ciphertext)
    return mac.hexdigest()


def seal_packet(master_key: bytes, payload: dict[str, Any], aad: str = "") -> dict[str, str]:
    """Mã hóa dict JSON bằng AES-256-CBC và gắn thẻ xác thực HMAC-SHA256."""
    k_enc, k_mac = derive_channel_keys(master_key)
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    iv, ct = aes_cbc_encrypt(k_enc, raw)
    tag = compute_hmac_tag(k_mac, iv, ct, aad.encode("utf-8"))
    return {
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "hmac": tag,
    }


def open_packet(master_key: bytes, envelope: dict[str, Any], aad: str = "") -> dict[str, Any]:
    """Kiểm tra HMAC-SHA256 thời gian hằng trước khi giải mã AES-256-CBC."""
    if not isinstance(envelope, dict) or not {"iv", "ciphertext", "hmac"}.issubset(envelope.keys()):
        raise SecurityError("INVALID_ENVELOPE")
    try:
        iv = base64.b64decode(envelope["iv"], validate=True)
        ct = base64.b64decode(envelope["ciphertext"], validate=True)
        recv_tag = str(envelope["hmac"])
    except Exception as exc:
        raise SecurityError("MALFORMED_ENVELOPE") from exc

    k_enc, k_mac = derive_channel_keys(master_key)
    expected_tag = compute_hmac_tag(k_mac, iv, ct, aad.encode("utf-8"))
    # Luôn xác minh MAC trước khi giải mã để chống tấn công Padding Oracle
    if not hmac.compare_digest(expected_tag, recv_tag):
        raise SecurityError("HMAC_VERIFICATION_FAILED")

    raw = aes_cbc_decrypt(k_enc, iv, ct)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SecurityError("INVALID_DECRYPTED_JSON") from exc
    if not isinstance(obj, dict):
        raise SecurityError("INVALID_PAYLOAD_TYPE")
    return obj


def key_fingerprint(key: bytes) -> str:
    """Trả về dấu vân tay ngắn (12 ký tự hex) của khóa để in log an toàn."""
    return hashlib.sha256(key).hexdigest()[:12]
