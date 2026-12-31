# INT1405 — Bài tập Giữa kỳ — Chương 10: Secure Group Multicast & ABAC Policy Simulator (LKH + AES-256-GCM)

## Thông tin chung (Nhóm A)
- **Trường:** Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh
- **Môn học phần:** INT1405 — Hệ thống Phân tán (Distributed Systems)
- **Họ và tên sinh viên:** Phạm Tuấn Kiệt
- **Mã sinh viên:** N23DCCN034
- **Email trường cung cấp:** n23dccn034@student.ptithcm.edu.vn
- **Lưu ý tài khoản Git:** Repo được tạo bằng email cá nhân; mọi liên lạc học vụ sử dụng email trường nêu trên theo đúng quy định.

---

## Mô tả bài tập (Nhóm B)
- **Phân loại:** Bài 5 Giữa kỳ — Chương 10 (*Lecture 10 — Group 2: Midterm Exam Labs*, thang điểm 10).
- **Đề bài chính thức:** *Secure Group Multicast & ABAC Policy Simulator* — Xây dựng hệ thống quản lý khóa nhóm phân cấp **Logical Key Hierarchy (LKH)** trên cây nhị phân gồm **8 multicast clients** ($N = 8$, chiều cao $h = 3$, cập nhật khóa $O(\log N)$ khi Join/Leave), mã hóa bản tin multicast bằng **AES-256-GCM** qua **TCP Socket thật**, và kiểm soát quyền phát tin bằng bộ máy chính sách **ABAC**.
- **Đối chiếu tiêu chí chấm điểm (Rubric):**
  1. **LKH Binary Tree & Rekeying Logic (35%):** Cài đặt cây nhị phân LKH ($N=8, h=3$) tại `src/lkh_tree.py` và điều phối qua TCP Socket tại `src/key_controller.py`. Hỗ trợ **JOIN** (sinh $h = 3$ khối khóa, đảm bảo **Forward Secrecy**) và **LEAVE** (sinh $d \times h = 2 \times 3 = 6$ khối khóa, đảm bảo **Backward Secrecy**).
  2. **AES Multicast Encryption & Decryption (30%):** Mã hóa/giải mã payload multicast bằng **AES-256-GCM** (nonce 96-bit, auth tag 128-bit, AAD) dùng thư viện `cryptography` tại `src/crypto_utils.py`. Chứng minh thực tế `Client_3` (mới vào) không giải mã được tin cũ và `Client_7` (đã rời nhóm) không giải mã được tin mới (`InvalidTag`).
  3. **ABAC Policy Engine Evaluation (25%):** Cài đặt tại `src/abac_policy.py` với quy tắc bắt buộc:
     `ALLOW IF Client.Role == 'Publisher' AND Time >= 08:00 AND Time <= 18:00`
     Kiểm thử đầy đủ cả trường hợp `PASSED` và `DENIED` (sai Role hoặc ngoài khung giờ).
  4. **Code Structure & Design Report (10%):** Mã nguồn tách module rõ ràng + báo cáo thiết kế [DESIGN_REPORT.md](DESIGN_REPORT.md) kèm **Verification Checklist** và phân tích độ phức tạp $O(\log N)$ so với Flat Key $O(N)$.

---

## Cấu trúc thư mục & Kiến trúc hệ thống

```text
INT1405-Lab10-LKH-ABAC-Multicast/
├── src/
│   ├── __init__.py
│   ├── crypto_utils.py          # AES-256-GCM encrypt/decrypt & key wrapping (cryptography)
│   ├── lkh_tree.py              # Cây nhị phân LKH (N=8, h=3), JOIN (3 blocks) & LEAVE (6 blocks)
│   ├── abac_policy.py           # Bộ máy đánh giá chính sách ABAC (Role & Time window)
│   ├── protocol.py              # Đóng gói bản tin JSON có tiền tố độ dài qua TCP Socket
│   ├── key_controller.py        # Key Controller TCP Server (127.0.0.1)
│   └── multicast_client.py      # Multicast Client TCP giữ keyring đường đi lá -> gốc
├── tests/
│   └── test_lkh_abac_multicast.py  # Bộ unit test & integration test trên TCP Socket thật
├── screenshots/
│   ├── 01_lkh_rekey_and_multicast.png
│   └── 02_secrecy_and_abac_tests.png
├── demo_rekey_multicast.py      # Kịch bản Demo 1: LKH Join/Leave Rekeying & AES-256-GCM
├── demo_secrecy_abac.py         # Kịch bản Demo 2: Forward/Backward Secrecy & ABAC PASS/DENY
├── requirements.txt             # Thư viện phụ thuộc (cryptography)
├── DESIGN_REPORT.md             # Báo cáo thiết kế chi tiết & Verification Checklist
├── .gitignore
└── README.md
```

Chi tiết thiết kế, sơ đồ cây LKH, phân tích độ phức tạp $O(\log N)$ và bảng kiểm chứng xem tại [DESIGN_REPORT.md](DESIGN_REPORT.md).

---

## Hướng dẫn cài đặt & Kịch bản demo thủ công từng bước

### 1. Yêu cầu môi trường & Cài đặt
- Python 3.9+ (đã kiểm thử trên Python 3.13).
- Cài đặt thư viện `cryptography`:
  ```powershell
  pip install -r requirements.txt
  ```

### 2. Chạy bộ kiểm thử tự động (Unit & Integration Tests)
```powershell
python -m unittest discover -s tests -v
```
Kết quả kỳ vọng: `Ran 4 tests ... OK` (kiểm tra AES-256-GCM & tamper detection, số khối rekey LKH Join=3 / Leave=6, biên thời gian ABAC, và tích hợp đầy đủ trên TCP Socket).

### 3. Kịch bản demo thủ công từng bước

- **Bước 1 — Demo LKH Rekeying (Join/Leave) & AES-256-GCM Multicast:**
  ```powershell
  python demo_rekey_multicast.py
  ```
  Quan sát:
  1. `KeyControllerServer` khởi động trên TCP `127.0.0.1`, kết nối 7 client ban đầu (để trống slot 3).
  2. `Client_3` thực hiện **JOIN** vào slot 3 → Server sinh đúng **3 khối khóa** ($h=3$), 8/8 client đồng bộ khóa gốc $K_0$ phiên bản `ver=2`.
  3. `Client_0` (`Publisher`, lúc `10:30`) phát bản tin multicast AES-256-GCM → 8/8 client giải mã thành công.
  4. `Client_7` thực hiện **LEAVE** khỏi slot 7 → Server sinh đúng **6 khối khóa** ($d \times h = 2 \times 3 = 6$), 7/7 client còn lại đồng bộ $K_0$ phiên bản `ver=3`.
  5. `Client_0` phát bản tin sau khi rời nhóm (`14:00`) → 7/7 client còn lại giải mã thành công, `Client_7` bị loại với khóa cũ.

- **Bước 2 — Demo kiểm chứng Forward/Backward Secrecy & ABAC Policy:**
  ```powershell
  python demo_secrecy_abac.py
  ```
  Quan sát:
  1. **Forward Secrecy:** `Client_3` (mới gia nhập ở `ver=2`) thử giải mã gói tin `ver=1` → thất bại (`InvalidTag`).
  2. **Backward Secrecy:** `Client_7` (đã rời nhóm ở `ver=3`) thử giải mã gói tin `ver=3` → thất bại (`InvalidTag`), trong khi `Client_6` giải mã thành công.
  3. **ABAC Policy:** `Client_0` (`Publisher`, `10:30`) → `PASSED`; `Client_1` (`Subscriber`, `10:30`) → `DENIED`; `Client_0` (`Publisher`, `21:15` và `06:45`) → `DENIED`.

---

## Ảnh chụp màn hình minh chứng

### 1. Khởi tạo cây LKH ($N=8, h=3$), Join/Leave Rekeying & Multicast AES-256-GCM
![LKH Rekeying and AES-256-GCM Multicast](screenshots/01_lkh_rekey_and_multicast.png)

### 2. Kiểm chứng Forward/Backward Secrecy, ABAC PASS/DENY & Unit Tests
![Forward/Backward Secrecy, ABAC and Unit Tests](screenshots/02_secrecy_and_abac_tests.png)
