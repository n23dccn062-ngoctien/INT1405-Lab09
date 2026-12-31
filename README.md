# BÀI TẬP 09 (GIỮA KỲ) – SECURE RPC & KDC AUTHENTICATION PROXY SIMULATOR

## 1. Thông tin chung

| Mục | Thông tin |
|---|---|
| Trường | Học viện Công nghệ Bưu chính Viễn thông – Phân viện Thành phố Hồ Chí Minh |
| Khoa | Công nghệ Thông tin 2 |
| Học phần | INT1405 – Hệ thống Phân tán (Nhóm 2) |
| Giảng viên hướng dẫn | Lê Hà Thanh |
| Họ và tên | Trần Ngọc Tiến |
| Mã sinh viên | N23DCCN062 |
| Lớp | D23CQCNPM01-N |
| Email trường | n23dccn062@student.ptithcm.edu.vn |

- **[Báo cáo Thiết kế Bảo mật 2 trang (PDF)](Design_Report_Lab09.pdf)**
- **[Bài làm câu hỏi cuối Lecture 09 (PDF)](Cau_hoi_lecture09.pdf)**

## 2. Mô tả bài tập

### Đề bài gốc

> Lecture 09, slide 39–40, *Practical Programming Lab: Secure RPC Proxy Simulator* (*Group 2 – Midterm Exam Labs*)
>
> Architecture & Core Technical Task:
> 3 socket processes (KDC Daemon, Client, Secure Server) using Needham-Schroeder tickets, AES-CBC, HMAC-SHA256, and Nonces.
>
> Required Implementation Features:
> 1. **KDC Authentication:** Implement Needham-Schroeder ticket granting sequence.
> 2. **Secure RPC Channel:** Encrypt RPC payloads using AES-CBC with session key `K_AB`.
> 3. **Integrity Verification:** Attach HMAC-SHA256 checksums to all RPC messages.
> 4. **Anti-Replay Protection:** Enforce nonce verification to detect and reject replayed RPC packets.

### Diễn giải và mục tiêu

Bài tập giữa kỳ này xây dựng hệ thống gọi thủ tục từ xa bảo mật trên **3 tiến trình TCP socket độc lập**: `kdc_daemon.py` (**KDC Daemon**), `secure_server.py` (**`Server_Bob`**) và `secure_client.py` (**`Client_Alice`**). Hệ thống kết hợp giao thức cấp vé **Needham-Schroeder** (bổ sung dấu thời gian kiểu *Denning-Sacco* và lọc phát lại vé) với kênh truyền **Encrypt-then-MAC** dùng **AES-256-CBC** đúng chuẩn NIST FIPS-197 (thuần Python, không cần cài thư viện ngoài), thẻ toàn vẹn **HMAC-SHA256** và **Nonce** chống tấn công *Replay*.

## 3. Cơ sở lý thuyết

| Khái niệm | Vai trò trong bài |
|---|---|
| KDC & Key Scaling | Quản lý `N` khóa bí mật dài hạn thay vì `N(N-1)/2` khóa theo cặp (ví dụ `100` máy giảm từ `4.950` xuống `100` khóa, ~`97.98%`). |
| Needham-Schroeder + Denning-Sacco | Chuỗi 5 thông điệp cấp khóa phiên `K_AB` và vé `Ticket_Bob` (bọc bằng `K_B`), có hạn dùng TTL và thử thách hai chiều `R_A`, `R_B`. |
| AES-256-CBC (FIPS-197) + PKCS#7 | Mã hóa khối 128-bit với IV ngẫu nhiên 16 byte mỗi gói tin để hai bản rõ giống nhau vẫn cho bản mã khác nhau. |
| Encrypt-then-MAC (HMAC-SHA256) | Tách riêng `K_enc` và `K_mac` từ `K_AB`; kiểm tra `hmac.compare_digest` phủ cả `AAD \| IV \| Ciphertext` **trước** khi giải mã để chống *Padding Oracle*. |
| Nonce & Timestamp Anti-Replay | Phát hiện và chặn gói RPC phát lại nhờ bộ đệm `seen_nonces` (nonce 128-bit) kèm kiểm tra độ lệch thời gian `\|now - ts\| <= 30s`. |

## 4. Thiết kế kiến trúc hệ thống

### Sơ đồ bắt tay Needham-Schroeder và kênh RPC bảo mật

```mermaid
sequenceDiagram
    participant C as Client_Alice
    participant K as KDC Daemon
    participant S as Server_Bob
    C->>K: (1) Alice, Bob, R_A
    K-->>C: (2) E_KA(R_A, K_AB, Ticket_Bob)
    C->>S: (3) Ticket_Bob, E_KAB(R_A)
    S-->>C: (4) E_KAB(R_B, R_A echo)
    C->>S: (5) E_KAB(R_B - 1)
    S-->>C: Authenticated Session
    C->>S: SECURE_RPC (IV, AES-256-CBC, HMAC-SHA256, Nonce)
    S-->>C: Verify HMAC -> Check Nonce -> Encrypted Reply
```

### Luồng kiểm tra bảo mật ở `Server_Bob`

```mermaid
flowchart TD
    IN["Gói SECURE_RPC"] --> SESS{"Phiên đã xác thực<br/>và còn hạn?"}
    SESS -->|"Không"| R1["UNAUTHENTICATED / EXPIRED"]
    SESS -->|"Có"| MAC{"HMAC-SHA256 hợp lệ<br/>(compare_digest)?"}
    MAC -->|"Không"| R2["HMAC_VERIFICATION_FAILED"]
    MAC -->|"Có"| DEC["Giải mã AES-256-CBC<br/>+ gỡ đệm PKCS#7"]
    DEC --> FRESH{"Timestamp <= 30s và<br/>Nonce chưa dùng?"}
    FRESH -->|"Không"| R3["STALE_TIMESTAMP / REPLAY_ATTACK_DETECTED"]
    FRESH -->|"Có"| EXEC["Thực thi Write/Read/Delete<br/>+ Trả phản hồi mã hóa kèm HMAC"]
```

| Thành phần | Mã nguồn | Trách nhiệm |
|---|---|---|
| Nguyên thủy mật mã | `crypto_primitives.py` (`AESCipher`, `seal_packet`, `open_packet`) | Cài AES-128/256 chuẩn NIST FIPS-197, AES-CBC + PKCS#7, tách khóa `K_enc/K_mac` và Encrypt-then-MAC. |
| TCP RPC Framing | `rpc_transport.py` (`ThreadingRPCServer`, `send_rpc`) | Đóng gói khung 4 byte độ dài + JSON UTF-8 qua TCP socket. |
| Tiến trình 1: KDC | `kdc_daemon.py` (`KDCDaemon`) | Giữ `K_A`, `K_B`, phát hành `K_AB` 256-bit và `Ticket_Bob` có `issued_at`/`expires_at`/`ticket_id`. |
| Tiến trình 2: Server | `secure_server.py` (`SecureResourceServer`) | Xác thực vé, chống replay vé và nonce, thử thách `R_B`, kiểm tra HMAC trước khi giải mã RPC. |
| Tiến trình 3: Client | `secure_client.py` (`SecureRPCClient`) | Bắt tay 5 bước Needham-Schroeder, gửi RPC kèm nonce 128-bit và kiểm tra echo phản hồi. |

## 5. Thiết kế mật mã, chống phát lại và lưu ý an toàn

- **Tách khóa (`derive_channel_keys`):** Từ khóa phiên `K_AB` (32 byte), dùng HMAC-SHA256 với nhãn ngữ cảnh khác nhau để sinh `K_enc` và `K_mac` độc lập.
- **Phong bì Encrypt-then-MAC:** `{"iv": b64(16B), "ciphertext": b64, "hmac": hex}` trong đó HMAC phủ `b"INT1405-v1|" + len(aad) + aad + iv + ciphertext` (`aad = "RPC_REQ:{session_id}"`), ngăn kẻ tấn công tráo gói tin sang phiên khác.
- **Chống Replay 2 tầng:** Tầng bắt tay kiểm tra TTL vé, `ticket_id` trong `seen_tickets` và thử thách `R_B - 1` dùng một lần; tầng RPC kiểm tra `|now - ts| <= 30s` và cache `seen_nonces`.
- **Phạm vi mô phỏng:** KDC và hai đầu cuối dùng khóa dài hạn mẫu cố định để có thể chạy riêng từng tiến trình trên localhost. Mỗi lần bắt tay, KDC sinh khóa phiên mới. Dữ liệu, phiên và bộ nhớ nonce nằm trong RAM của Bob. Khi Bob khởi động lại, các trạng thái này mất.
- **Ghi chú thực tế:** Bộ mã khối AES thuần Python được dùng nhằm bảo đảm tái lập dễ dàng không cần cài thư viện ngoài. Trong hệ thống sản xuất, cần dùng thư viện đã tăng tốc phần cứng và chống tấn công kênh kề (như OpenSSL / `cryptography` AES-GCM).

Phân tích đầy đủ mối đe dọa (*Threat Matrix*) và đối chiếu với **Kerberos v5 / TLS 1.3** nằm trong **[Design_Report_Lab09.pdf](Design_Report_Lab09.pdf)**.

## 6. Công nghệ sử dụng

- **Python 3.10+ (thư viện chuẩn):** `socket`, `socketserver`, `threading`, `subprocess`, `secrets`, `hmac`, `hashlib`, `base64`, `json`, `struct`, `unittest`.
- **Mật mã học:** AES-128/256 (NIST FIPS-197 thuần Python, đã kiểm chứng vector chuẩn), AES-CBC + PKCS#7, HMAC-SHA256.
- **GitHub Actions:** Kiểm thử tự động bằng Python 3.11 trên Ubuntu qua `.github/workflows/macos.yml`.

## 7. Cấu trúc thư mục

```text
INT1405-Lab09/
├── crypto_primitives.py          # AES-128/256 FIPS-197, AES-CBC, PKCS#7, HMAC-SHA256
├── rpc_transport.py              # Khung TCP 4 byte + JSON và ThreadingRPCServer
├── kdc_daemon.py                 # Tiến trình 1: KDC Daemon cấp vé Needham-Schroeder
├── secure_server.py              # Tiến trình 2: Server_Bob (AES-CBC + HMAC + Anti-Replay)
├── secure_client.py              # Tiến trình 3: Client_Alice proxy
├── demo.py                       # Khởi chạy 3 tiến trình OS thật & 7 kịch bản kiểm chứng
├── test_lab09.py                 # 13 kiểm thử bảo mật (gồm NIST FIPS-197 C.1 & C.3)
├── results/
│   ├── demo_trace.txt            # Log thực thi đầy đủ trên 3 tiến trình
│   ├── unit_tests.txt            # Log chạy 13 kiểm thử tự động
│   └── key_scaling.json          # Bảng số liệu giảm khóa của KDC (N = 10..1000)
├── screenshots/                  # 6 ảnh chụp màn hình terminal nền đen chữ trắng
├── Design_Report_Lab09.pdf       # Báo cáo thiết kế bảo mật 2 trang (A4, trắng đen)
├── Cau_hoi_lecture09.pdf         # Bài làm câu hỏi cuối Lecture 09
├── .github/workflows/macos.yml
└── README.md
```

## 8. Hướng dẫn cài đặt

Cài đặt [Python 3.10 trở lên](https://www.python.org/downloads/). Chương trình chạy hoàn toàn bằng thư viện chuẩn Python, không cần `pip install` bất kỳ gói ngoài nào.

```sh
git clone https://github.com/n23dccn062-ngoctien/INT1405-Lab09.git
cd INT1405-Lab09
```

## 9. Hướng dẫn chạy chương trình

### Cách 1: Chạy tự động 3 tiến trình và 7 kịch bản kiểm chứng

| Mục đích | Windows | macOS và Linux |
|---|---|---|
| Chạy demo 3 tiến trình (`demo.py`) | `py demo.py` | `python3 demo.py` |
| Chạy 13 kiểm thử bảo mật | `py -m unittest -v` | `python3 -m unittest -v` |

### Cách 2: Chạy thủ công từng tiến trình trên 3 cửa sổ terminal

```sh
# Terminal 1 – KDC Daemon
python3 kdc_daemon.py --port 9101

# Terminal 2 – Secure Resource Server (Server_Bob)
python3 secure_server.py --port 9102

# Terminal 3 – Client App (Client_Alice)
python3 secure_client.py --kdc-port 9101 --server-port 9102
```

(Trên Windows thay `python3` bằng `py`.)

## 10. Kết quả thực nghiệm

### Kịch bản 1 & 2. Bắt tay Needham-Schroeder (3 PID riêng biệt) và RPC mã hóa AES-256-CBC + HMAC-SHA256

Đầu [nhật ký demo](results/demo_trace.txt) ghi PID của ba tiến trình và hai cổng TCP do hệ điều hành cấp. Alice và Bob hoàn tất thử thách, sau đó Alice ghi `Balance = 500` và đọc lại hai lần. Cả hai lần đều trả về `500`, với IV và bản mã khác nhau. PID, nonce, IV và khóa phiên được tạo lại khi chạy.

![Bắt tay Needham-Schroeder và RPC mã hóa](screenshots/01_kdc_and_secure_rpc.png)

### Kịch bản 3 & 4. Chặn tấn công sửa đổi gói tin (Tampering) và phát lại (Replay)

- Lật đúng 1 bit trong ciphertext AES hoặc sửa thẻ HMAC đều bị `Server_Bob` chặn ngay ở bước `HMAC_VERIFICATION_FAILED` trước khi giải mã.
- Sau khi cập nhật `Balance = 900`, gói `Write('Balance', 500)` bị bắt lại rồi phát lại bị chặn với `REPLAY_ATTACK_DETECTED`; số dư giữ nguyên `900`.
- Gửi lại `Ticket_Bob` cũ (Message 3) bị chặn với `TICKET_REPLAY_DETECTED`.

![Chặn tấn công sửa đổi và phát lại](screenshots/02_tamper_and_replay.png)

### Kịch bản 5. Từ chối principal lạ và hiệu quả giảm số khóa KDC

Yêu cầu từ `Intruder_Eve` bị KDC từ chối (`UNKNOWN_PRINCIPAL`). Bảng thống kê khớp với bài tập Lecture 09 (`N = 100` giảm từ `4.950` xuống `100` khóa, đạt `97.98%`).

![Từ chối principal lạ và thống kê khóa KDC](screenshots/03_key_scaling.png)

### Kịch bản 6. Xin khóa phiên mới và đọc lại số dư

Alice bắt tay lần thứ hai khi Bob vẫn đang chạy. Demo so sánh mã phiên và khóa trong bộ nhớ rồi đọc lại `Balance` qua phiên mới. Cả mã phiên và khóa đều đổi, số dư vẫn là `900`. Alice chỉ thay cặp mã phiên và khóa sau khi nhận xác nhận cuối của Bob. TC12 kiểm tra riêng trường hợp lần xác nhận này bị gián đoạn.

![Đổi phiên và đọc lại số dư](screenshots/05_session_renewal.png)

### Kịch bản 7. Phân biệt giá trị null với khóa chưa tồn tại

Alice ghi giá trị JSON `null` dưới khóa `sổ-tiết-kiệm`. Lần đọc đầu trả về `found=True`, dù giá trị là `null`. Lệnh xóa trả về `deleted=True`, sau đó đọc lại cho `found=False`. Cả bốn thao tác đều đi qua kênh RPC đã xác thực.

![Ghi, đọc và xóa giá trị null qua RPC](screenshots/06_unicode_null.png)

### Kết quả unittest

![Kết quả 13 kiểm thử bảo mật](screenshots/04_unit_tests.png)

## 11. Kiểm thử và xử lý ngoại lệ

Cả [13 kiểm thử](test_lab09.py) đều đạt. Có thể đối chiếu từng dòng trong [nhật ký unittest](results/unit_tests.txt) và chạy lại bằng lệnh ở mục 9. [Cấu hình GitHub Actions](.github/workflows/macos.yml) chạy cả unittest và demo.

| Mã | Nội dung kiểm thử | Mong đợi | Trạng thái |
|---|---|---|---|
| TC01 | Vector chuẩn NIST FIPS-197 | Khớp byte-by-byte AES-128 (C.1) và AES-256 (C.3) | Đạt |
| TC02 | IV ngẫu nhiên CBC & PKCS#7 | `IV1 != IV2`, `CT1 != CT2`, từ chối đệm sai | Đạt |
| TC03 | Chạy thật 3 tiến trình OS | `kdc_daemon.py` + `secure_server.py` + client hoàn tất `Write/Read('Balance', 500)` | Đạt |
| TC04 | Sai lệch nonce `R_A` từ KDC | Phát hiện `nonce_a` không khớp | Đạt |
| TC05 | Thử thách `R_B - 1` & chưa auth | Chặn `UNAUTHENTICATED_SESSION` và `CHALLENGE_MISMATCH` | Đạt |
| TC06 | Sửa ciphertext / IV / HMAC | Chặn trước giải mã với `HMAC_VERIFICATION_FAILED` | Đạt |
| TC07 | Phát lại gói RPC hợp lệ | Chặn `REPLAY_ATTACK_DETECTED`, `Balance` giữ nguyên `900` | Đạt |
| TC08 | Phát lại & hết hạn vé | Chặn `TICKET_REPLAY_DETECTED` và `TICKET_EXPIRED` | Đạt |
| TC09 | Dấu thời gian quá cũ | RPC trễ `120s` bị chặn với `STALE_TIMESTAMP` | Đạt |
| TC10 | Giả mạo `Ticket_Bob` khóa sai | Chặn `INVALID_TICKET:HMAC_VERIFICATION_FAILED` | Đạt |
| TC11 | Xin lại khóa phiên qua KDC | Mã phiên và khóa đều đổi, vẫn đọc được số dư | Đạt |
| TC12 | Gián đoạn xác nhận khi xin lại khóa | Client tiếp tục gọi RPC qua phiên cũ còn hạn | Đạt |
| TC13 | Khóa Unicode, giá trị JSON null | Đọc thấy khóa, xóa thành công một lần, sau đó đọc thấy khóa đã mất | Đạt |

## 12. Kết luận

KDC chỉ tham gia khi cấp vé. Sau khi bắt tay, Alice gọi trực tiếp Bob. Trong lần chạy đã lưu, Bob từ chối gói sai HMAC và gói có nonce đã dùng, số dư vẫn là `900`. Mã mẫu chạy trên localhost với đồng hồ chung của máy. Các kết quả mô tả hành vi của bộ mô phỏng trong những trường hợp đã thử.

[Nhật ký 7 kịch bản](results/demo_trace.txt) · [Số khóa theo số máy](results/key_scaling.json) · [Báo cáo thiết kế](Design_Report_Lab09.pdf)
