# Báo cáo Thiết kế — INT1405 Lab 10: Secure Group Multicast (LKH + AES-256-GCM + ABAC)

## 1. Tổng quan Kiến trúc Hệ thống

Hệ thống mô phỏng nhóm truyền tin đa hướng an toàn (*Secure Group Multicast*) kết hợp ba thành phần cốt lõi trên nền giao tiếp **TCP Socket thật** (`127.0.0.1`):

1. **Logical Key Hierarchy (LKH) Binary Tree ($N = 8, h = 3, d = 2$):** Quản lý khóa nhóm phân cấp bởi `KeyControllerServer`, giảm độ phức tạp cập nhật khóa (*rekeying*) khi thành viên vào/rời nhóm từ $O(N)$ xuống $O(\log N)$.
2. **AES-256-GCM Authenticated Encryption:** Mã hóa toàn bộ payload multicast bằng khóa gốc $K_0$ (256-bit) với nonce 96-bit ngẫu nhiên mỗi gói tin và Associated Authenticated Data (AAD), đảm bảo đồng thời tính bí mật (*Confidentiality*) và toàn vẹn (*Integrity*).
3. **ABAC Policy Engine:** Kiểm soát quyền phát tin multicast dựa trên thuộc tính chủ thể (`Client.Role`) và môi trường (`Time`) trước khi mã hóa và phát tán bản tin.

```mermaid
flowchart TD
    K0["Node 1: K0 (Root / TEK)"]
    K2["Node 2: KEK_2"]
    K3["Node 3: KEK_3"]
    K4["Node 4: KEK_4"]
    K5["Node 5: KEK_5"]
    K6["Node 6: KEK_6"]
    K7["Node 7: KEK_7"]

    K0 --> K2
    K0 --> K3
    K2 --> K4
    K2 --> K5
    K3 --> K6
    K3 --> K7

    K4 --> L8["Leaf 8: Client_0"]
    K4 --> L9["Leaf 9: Client_1"]
    K5 --> L10["Leaf 10: Client_2"]
    K5 --> L11["Leaf 11: Client_3"]
    K6 --> L12["Leaf 12: Client_4"]
    K6 --> L13["Leaf 13: Client_5"]
    K7 --> L14["Leaf 14: Client_6"]
    K7 --> L15["Leaf 15: Client_7"]
```

Mỗi thành viên ở lá $u$ chỉ lưu đúng $h + 1 = 4$ khóa nằm trên đường đi từ lá lên gốc (ví dụ `Client_3` ở nút lá 11 giữ $\{K_{\text{leaf},3}, \text{KEK}_5, \text{KEK}_2, K_0\}$).

---

## 2. Cơ chế Rekeying LKH & Phân tích Độ phức tạp

### 2.1. Thành viên mới gia nhập (JOIN — Forward Secrecy)
Khi `Client_3` gia nhập vào vị trí lá 11:
- Key Controller sinh khóa lá mới $K_{\text{leaf},3}$ và thay mới toàn bộ $h = 3$ khóa tổ tiên dọc đường đi lên gốc: $\text{KEK}_5 \to \text{KEK}_5'$, $\text{KEK}_2 \to \text{KEK}_2'$, $K_0 \to K_0'$.
- **Gửi Multicast cho thành viên cũ:** Phát đúng **$h = 3$ khối khóa mã hóa**, trong đó mỗi khóa mới được mã hóa bằng chính khóa cũ tương ứng: $E_{K_{\text{old}}}(K_{\text{new}})$. Mọi thành viên cũ đang giữ khóa tổ tiên tương ứng giải mã và cập nhật ngay lập tức.
- **Gửi Unicast cho `Client_3`:** Cấp bộ khóa đường đi mới $\{K_{\text{leaf},3}, \text{KEK}_5', \text{KEK}_2', K_0'\}$. `Client_3` không bao giờ biết $K_{0,\text{old}}$, do đó **không thể giải mã bất kỳ bản tin cũ nào** đã phát trước khi gia nhập (**Forward Secrecy**).

### 2.2. Thành viên rời nhóm (LEAVE — Backward Secrecy)
Khi `Client_7` rời khỏi vị trí lá 15:
- Key Controller thu hồi khóa lá 15 (thay bằng khóa ngẫu nhiên mới mà `Client_7` không biết) và thay mới toàn bộ $h = 3$ khóa tổ tiên: $\text{KEK}_7, \text{KEK}_3, K_0$.
- Duyệt từ dưới lên trên (bottom-up), với mỗi nút tổ tiên $v$ có bậc $d = 2$ (con trái $L$, con phải $R$), Key Controller mã hóa $K_{v,\text{new}}$ bằng khóa hiện hành của từng nút con: $E_{K_L}(K_{v,\text{new}})$ và $E_{K_R}(K_{v,\text{new}})$.
- Tổng số khối khóa phát multicast là **$d \times h = 2 \times 3 = 6$ khối**.
- Các thành viên còn lại (như `Client_6` ở lá 14) giải mã tuần tự từ dưới lên để nhận $\text{KEK}_7' \to \text{KEK}_3' \to K_0'$. Riêng `Client_7` không thể giải mã bất kỳ khối nào nên vẫn kẹt ở $K_{0,\text{old}}$ và **không thể giải mã mọi bản tin tương lai** (**Backward Secrecy**).

### 2.3. So sánh Độ phức tạp: LKH $O(\log N)$ vs. Flat Key $O(N)$

| Tiêu chí | Flat Key (Danh sách phẳng) | LKH Binary Tree ($d = 2$) | Giá trị tại $N = 8, h = 3$ |
| :--- | :---: | :---: | :---: |
| Số khóa mỗi Client lưu trữ | $2$ ($K_{\text{client}}, K_0$) | $h + 1 = \log_2 N + 1$ | $4$ khóa |
| Số khóa Key Server lưu trữ | $N + 1$ | $2N - 1$ | $15$ khóa |
| Chi phí Rekey khi **JOIN** | $O(1)$ multicast + $O(1)$ unicast | $h = \log_2 N$ khối | **$3$ khối** |
| Chi phí Rekey khi **LEAVE** | $N - 1$ khối ($O(N)$) | $d \cdot h = 2 \log_2 N$ khối ($O(\log N)$) | **$6$ khối** (vs. $7$ của Flat) |
| Khả năng mở rộng ($N = 1024$) | $1023$ khối / lần Leave | $20$ khối / lần Leave | Giảm **~98%** băng thông |

---

## 3. Mã hóa AES-256-GCM & Bộ máy Chính sách ABAC

- **AES-256-GCM (`src/crypto_utils.py`):** Sử dụng `cryptography.hazmat.primitives.ciphers.aead.AESGCM` với khóa 256-bit (32 bytes), nonce 96-bit (12 bytes) sinh từ `os.urandom`, và AAD gắn metadata `sender|ver|time`. Mọi hành vi dùng sai khóa $K_0$ hoặc chỉnh sửa bản mã đều kích hoạt ngoại lệ `InvalidTag`.
- **ABAC Policy Engine (`src/abac_policy.py`):** Áp dụng quy tắc bắt buộc trước khi phát multicast:
  ```text
  ALLOW IF Client.Role == 'Publisher' AND Time >= 08:00 AND Time <= 18:00
  ```
  Nếu thuộc tính `Role` không phải `'Publisher'` hoặc thời điểm `Time` nằm ngoài đoạn `[08:00, 18:00]`, Key Controller trả `PUBLISH_RESULT(status="DENIED")` kèm lý do chi tiết và không phát gói tin ra mạng.

---

## 4. Verification Checklist

| STT | Hạng mục kiểm chứng | Kết quả kỳ vọng | Trạng thái |
| :-: | :--- | :--- | :-: |
| 1 | Cấu trúc cây LKH nhị phân ($N=8, h=3$) | 15 nút (1 gốc, 6 KEK, 8 lá), mỗi client giữ 4 khóa | PASS |
| 2 | LKH **JOIN** (`Client_3` vào slot 3) | Sinh đúng **3 khối khóa** ($h=3$), 8/8 client đồng bộ $K_{0,\text{v2}}$ | PASS |
| 3 | LKH **LEAVE** (`Client_7` rời slot 7) | Sinh đúng **6 khối khóa** ($d \times h = 6$), 7/7 client còn lại đồng bộ $K_{0,\text{v3}}$ | PASS |
| 4 | **Forward Secrecy** (`Client_3`) | `Client_3` giải mã gói tin v1 (trước khi join) thất bại (`InvalidTag`) | PASS |
| 5 | **Backward Secrecy** (`Client_7`) | `Client_7` giải mã gói tin v3 (sau khi rời nhóm) thất bại (`InvalidTag`) | PASS |
| 6 | **AES-256-GCM** toàn vẹn & xác thực | Giải mã thành công với đúng $K_0$, từ chối ngay khi sửa ciphertext/AAD | PASS |
| 7 | **ABAC Policy** (`PASSED` & `DENIED`) | Cho phép `Publisher` trong `08:00–18:00`; chặn `Subscriber` và ngoài khung giờ | PASS |
| 8 | Giao tiếp **TCP Socket thật** | Key Controller & 8 Multicast Clients chạy qua TCP `127.0.0.1` | PASS |
