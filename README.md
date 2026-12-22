# MT Security

Bộ plugin bảo mật toàn diện, **nhẹ và nhanh** cho WordPress. Tự triển khai, không phụ thuộc dịch vụ ngoài, tối ưu để **không làm chậm website**.

## Tính năng

| # | Tính năng | Mô tả |
|---|-----------|-------|
| 1 | 🔥 **Tường lửa (WAF)** | Chặn SQL Injection, XSS, Path Traversal/LFI, truy cập file nhạy cảm (`.env`, `.git`, `wp-config.php`), bot quét lỗ hổng (sqlmap, wpscan, nikto…). |
| 2 | 🔒 **Chống brute-force** | Đăng nhập sai N lần (mặc định 3) → khóa IP (khi khóa không kiểm tra mật khẩu nữa); tái phạm khóa lâu hơn; **khóa theo tài khoản** chống botnet nhiều IP; **thiết bị tin cậy** để chủ site vẫn vào được khi bị dò. |
| 3 | 🔐 **Đăng nhập 2 lớp (2FA)** | App xác thực **TOTP** (Google Authenticator/Authy, chuẩn RFC 6238) hoặc **OTP email**, kèm **mã dự phòng** dùng một lần. |
| 4 | 🚪 **Đổi đường dẫn đăng nhập** | Ẩn `wp-login.php` & `/wp-admin` với khách, chỉ vào qua slug tùy chỉnh. |
| 5 | 🛡️ **Gia cố hệ thống** | Ẩn version WP, tắt XML-RPC & Pingback, chặn dò username (`?author=N`, sitemap tác giả, oEmbed, lỗi đăng nhập/quên mật khẩu chung chung), ẩn user REST API, cấm sửa file, tắt Application Passwords. |
| 6 | 💬 **Chống spam bình luận** | Honeypot, kiểm tra thời gian gửi, giới hạn số link, lọc từ khóa. |
| 7 | 👤 **Bảo vệ tài khoản** | Chặn đăng ký mới, **phát hiện tài khoản admin ẩn** (dò thẳng trong DB), cảnh báo email khi có admin mới, **tự hạ quyền admin do kẻ lạ tạo** (chống leo thang đặc quyền). |
| 8 | 🧬 **Chống mã độc & cài cắm** | Chỉ admin đã duyệt được cài plugin/theme; khóa siteurl/home/admin_email/default_role trước kẻ lạ; chặn PHP trong uploads; chặn upload webshell; **quét hằng ngày** file lõi & plugin (checksum WordPress.org), webshell, backdoor mu-plugins, plugin tự ẩn; nhật ký & email cảnh báo. |

## Tối ưu tốc độ

- Trang quản trị chỉ nạp trong `wp-admin`, không đụng front-end.
- Tường lửa dừng sớm với request sạch; quét sâu hoãn tới `init` và bỏ qua user có quyền biên tập.
- Dùng transient (tận dụng Redis/Memcached nếu có), không ghi log file mỗi request.
- Không thêm CSS/JS ở front-end.

## Cài đặt

1. Tải file `mt-security.zip` (hoặc tải repo dạng ZIP).
2. Vào **Plugins → Add New → Upload Plugin**, chọn file zip.
3. Kích hoạt, rồi vào menu **MT Security** để cấu hình.

Hoặc dùng git:

```bash
git clone https://github.com/mitaweb/mt-sercurity.git
# copy thư mục mt-security/ vào wp-content/plugins/
```

## Cập nhật

Từ bản **1.2.0**, MT Security tự kiểm tra bản mới trên GitHub và hiện nút **"Cập nhật ngay"** (trang Plugins, Bảng tin → Cập nhật, và đầu trang MT Security). Gói tải về phải khớp mã SHA-256 trong `update.json`, nếu không sẽ bị từ chối.

> Từ 1.1.x lên 1.2.0: tải `mt-security.zip` thủ công một lần (Plugins → Add New → Upload → *Replace current with uploaded*).

### Phát hành bản mới (cho người bảo trì)

1. Tăng `Version` và `MT_SEC_VERSION` trong `mt-security/mt-security.php`, `Stable tag` và changelog trong `mt-security/readme.txt`.
2. Chạy `php build-release.php` — tạo lại `mt-security.zip` và `update.json` (phiên bản, SHA-256, md5 từng file).
3. Commit cả hai file rồi đẩy lên `main`. Các site sẽ thấy bản mới trong vòng ~6–12 giờ, hoặc ngay khi bấm "Kiểm tra cập nhật".

## ⚠️ Lưu ý quan trọng

- **Đổi đường dẫn đăng nhập**: ghi nhớ slug mới **trước khi đăng xuất**.
- **Chặn đăng ký**: nếu web dùng WooCommerce/thành viên cho khách tự đăng ký → hãy tắt mục này.
- **Admin đã duyệt**: khi bật "Chống mã độc", chỉ admin trong danh sách **Đã duyệt** (MT Security → Danh sách tài khoản quản trị) mới cài/kích hoạt được plugin, theme. Admin mới do bạn tạo cần bấm **Duyệt** trước.
- **Nginx**: tự thêm `location ~* /wp-content/uploads/.*\.php$ { deny all; }` để chặn chạy PHP trong uploads.
- **2FA TOTP**: mỗi admin tự thiết lập trong **Users → Hồ sơ**; nhớ lưu mã dự phòng.
- **Công tắc khẩn cấp**: nếu lỡ tự khóa, thêm vào `wp-config.php`:
  ```php
  define('MT_SEC_DISABLE', true);
  ```

## License

GPL-2.0+
