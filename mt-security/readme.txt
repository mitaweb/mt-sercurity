=== MT Security ===
Contributors: MT DIGITAL
Tags: security, firewall, 2fa, anti-spam, brute force, hide login, xmlrpc
Requires at least: 5.3
Tested up to: 6.7
Requires PHP: 7.2
Stable tag: 1.5.0
License: GPLv2 or later

Bộ bảo mật toàn diện, nhẹ và nhanh cho WordPress.

== Tính năng ==

1. **Tường lửa (WAF)** – Chặn SQL Injection, XSS, Path Traversal/LFI, truy cập file nhạy cảm (.env, .git, wp-config.php), và bot quét lỗ hổng (sqlmap, nikto, wpscan...). Chạy cực sớm, kiểm tra rẻ trước, chỉ soi sâu khi request có dấu hiệu nghi ngờ.
2. **Chống brute-force** – Sai mật khẩu N lần (mặc định 3) sẽ khóa IP theo thời gian; tái phạm bị khóa dài hơn.
3. **Đăng nhập 2 lớp (2FA)** – Hai phương thức: **app xác thực (TOTP)** như Google Authenticator/Authy (chuẩn RFC 6238, tự triển khai, không phụ thuộc thư viện ngoài) hoặc **mã OTP qua email**. Kèm **mã dự phòng (backup codes)** dùng một lần khi mất thiết bị. Áp dụng theo vai trò.
4. **Đổi đường dẫn đăng nhập** – Ẩn wp-login.php và /wp-admin với khách, chỉ vào được qua slug tùy chỉnh.
5. **Gia cố hệ thống** – Ẩn version WP, tắt XML-RPC & Pingback, gỡ X-Pingback, chặn dò username (author, sitemap, oEmbed, lỗi đăng nhập chung chung), ẩn user REST API, cấm sửa file, tắt Application Passwords.
6. **Chống spam bình luận** – Honeypot, kiểm tra thời gian gửi, giới hạn số link, lọc từ khóa. Không gọi dịch vụ ngoài.
7. **Bảo vệ tài khoản (User Guard)** – Chặn tạo tài khoản mới (tắt đăng ký công khai), phát hiện **tài khoản quản trị ẩn** do malware tạo (dò thẳng trong DB), cảnh báo email khi có admin mới, và tùy chọn tự hạ quyền admin lạ.
8. **Chống mã độc & cài cắm** – Dựa trên các chiến dịch hack WordPress 2025–2026: chỉ admin đã duyệt mới cài/kích hoạt plugin, theme, nâng quyền user; khóa siteurl/home/admin_email/default_role/plugin đang bật trước kẻ lạ; chặn chạy PHP trong uploads; quét hằng ngày (file lõi & plugin so checksum WordPress.org, webshell trong uploads, backdoor trong mu-plugins, plugin tự ẩn) và email cảnh báo; nhật ký cài đặt/cập nhật.

== Tối ưu tốc độ ==

* Module quản trị chỉ nạp trong wp-admin.
* Tường lửa dừng sớm với request sạch (không query string, không POST).
* Dùng transient (tận dụng object cache như Redis/Memcached nếu có).
* Không ghi log ra file ở mỗi request; chỉ tăng bộ đếm dạng option.
* Không thêm CSS/JS ở front-end.

== Cài đặt ==

1. Chép thư mục `mt-security` vào `wp-content/plugins/`.
2. Kích hoạt plugin trong **Plugins**.
3. Vào menu **MT Security** để cấu hình.

== Lưu ý quan trọng ==

* **Đổi đường dẫn đăng nhập**: Ghi nhớ slug mới TRƯỚC khi đăng xuất. Nếu quên, tắt plugin bằng cách đổi tên thư mục plugin qua FTP/File Manager.
* **2FA qua email**: Chỉ bật khi chắc chắn website gửi được email (nên cài SMTP). Nếu email không tới, dùng FTP đặt biến `define('MT_SEC_DISABLE','1')` hoặc tắt plugin để vào lại.
* Nếu dùng Cloudflare/Proxy, bật tùy chọn "Đang dùng Cloudflare/Proxy tin cậy" để lấy đúng IP và whitelist IP của bạn.

== Changelog ==

= 1.5.0 =
Rà soát bảo mật toàn bộ plugin, nên cập nhật sớm.
* Vá các đường làm lộ đường dẫn đăng nhập đã đổi.
* Khóa cấu hình quan trọng: chặn cả tên viết biến thể, chặn xóa cấu hình, chặn thêm quyền quản trị cho vai trò khác.
* Chống nâng quyền: bắt cả tài khoản được gắn thẳng quyền quản trị mà không mang vai trò Administrator; khi hạ quyền thì gỡ sạch mọi quyền.
* Mới: chặn người lạ đổi email/mật khẩu của quản trị viên đã duyệt; gửi email báo khi mật khẩu quản trị viên được đặt lại.
* Tường lửa: soi thêm dữ liệu JSON (REST API), chống các kiểu viết lách mẫu, giới hạn thời gian dò.
* Quét hằng ngày: thêm tài khoản quản trị chưa duyệt/bị ẩn, file cấu hình lạ trong uploads, và cả plugin đã tắt. Tự khôi phục .htaccess trong uploads nếu bị sửa.
* Khóa IP: địa chỉ IPv6 tính theo dải /64; không tin header IP do khách tự khai khi website chạy sau proxy nội bộ.
* Sửa: trang có chữ "wp-login.php" trong địa chỉ (vd kết quả tìm kiếm) không còn bị báo 404.

= 1.4.1 =
* **Vá lỗ hổng 2FA (nên cập nhật ngay)**: người đã biết mật khẩu có thể bỏ qua bước nhập mã. Có ở mọi bản trước, gồm cả 1.4.0.
* Mới: **2FA cho từng tài khoản** (menu MT Security → 2FA từng tài khoản): admin đã duyệt xem ai đã bật, tạo khóa mới, nhập khóa có sẵn, tạo mã dự phòng hoặc tắt 2FA khi người dùng mất điện thoại.
* Tài khoản đã bật app xác thực luôn bị hỏi mã khi đăng nhập, không phụ thuộc vai trò; ai cũng tự bật được trong Hồ sơ.
* Sai mã 10 lần: ngoài tạm khóa bước 2FA 15 phút, nay ghi nhật ký và gửi email cảnh báo.
* Sửa xung đột với trang quản lý shopweb: bật/tắt/xóa plugin và đổi tên miền từ shopweb không còn bị chặn nhầm. Chỉ nhận khi có mã tạm do máy chủ cấp.
* Sửa: số mã dự phòng hiện 1 khi thực tế chưa có mã nào; link "Mở trong app xác thực" trong Hồ sơ bấm không được.

= 1.4.0 =
Làm gọn plugin, không bỏ lớp bảo vệ nào.
* Trang ngoài nạp ít code hơn: bộ quét mã độc tách thành file riêng, chỉ nạp khi quét hoặc trong wp-admin.
* Sửa: khi bật "Đổi đường dẫn đăng nhập", link "Quên mật khẩu" dẫn về form đăng nhập thay vì trang đặt lại mật khẩu.
* Sửa: nếu database từng bị ghi thẳng default_role = administrator, bộ quét nay báo và tự sửa về subscriber (trước đây chủ site không sửa được trong Cài đặt).
* Dọn code thừa: flush rewrite (plugin không dùng rewrite rule), nạp thư mục bản dịch không tồn tại, hàm không dùng, các đoạn dò mẫu lặp trong tường lửa.
* Link "Ghé thăm trang web" và tác giả trỏ về trang giới thiệu plugin trên mtdigital.vn.
* Rút gọn changelog các bản cũ.

= 1.3.1 =
* Sửa link "Ghé thăm trang web" ở trang Plugins (trước đây trỏ tới địa chỉ mẫu example.com); tác giả hiển thị "MT DIGITAL"; cập nhật mô tả plugin.

= 1.3.0 =
Rà soát bảo mật toàn bộ plugin, vá lỗ hổng và dọn code thừa.
* **Vá nghiêm trọng – khóa IP bị vượt qua:** trước đây IP đã bị khóa vẫn đăng nhập được nếu đoán đúng mật khẩu, nên kẻ dò mật khẩu chỉ cần thử tiếp. Nay khi bị khóa WordPress không kiểm tra mật khẩu nữa (không lộ mật khẩu đúng, không lọt sang bước 2FA). Chủ site vẫn vào được nhờ **thiết bị tin cậy**: trình duyệt đã đăng nhập thành công được nhớ 180 ngày bằng cookie ký HMAC, tự hết hiệu lực khi đổi mật khẩu.
* **Vá – giả mạo IP qua header:** khi bật "Đang dùng Cloudflare/Proxy", header CF-Connecting-IP / X-Forwarded-For chỉ được tin khi kết nối thật sự đến từ Cloudflare hoặc proxy nội bộ. Trước đây ai cũng gửi header giả được để mạo danh IP whitelist (vượt tường lửa & khóa đăng nhập) hoặc đổi IP liên tục né khóa.
* Mới: **khóa theo tài khoản** chống dò mật khẩu phân tán (botnet nhiều IP cùng dò một tài khoản), có ghi nhật ký.
* Đăng nhập tài khoản thường không còn xóa được bộ đếm sai của IP (trước đây kẻ tấn công có 1 tài khoản thành viên đăng nhập xen kẽ để dò vô hạn).
* 2FA: giới hạn 10 lần sai mã / 15 phút theo tài khoản (không reset khi đăng nhập lại để lấy phiên mới); mỗi mã TOTP chỉ dùng được một lần (chống dùng lại mã bị lộ).
* Mới: **tắt Application Passwords** (mặc định bật) — mật khẩu ứng dụng vượt 2FA & khóa IP, hacker hay tạo để làm cửa hậu.
* Chặn dò username mở rộng: gỡ sitemap tác giả (/wp-sitemap-users-1.xml), gỡ tên tác giả trong oEmbed, thông báo lỗi đăng nhập chung chung, quên mật khẩu không báo "không có tài khoản này", chặn biến thể ?author[]=1.
* Đổi đường dẫn đăng nhập: /login, /admin, /dashboard không còn tự chuyển tới slug ẩn (trước đây làm lộ slug).
* Danh sách IP tin cậy hỗ trợ dải CIDR (vd 203.0.113.0/24, IPv6).
* Gỡ tính năng "Chặn readme.html & license.txt": các file này không còn chứa số phiên bản từ lâu nên không có tác dụng bảo mật.
* Dọn code: gộp các hàm trùng lặp (kiểm tra IP tin cậy, gửi email cảnh báo, ghi nhật ký) về một chỗ.

= 1.2.0 =
* Mới: **nút "Cập nhật ngay"** cho chính MT Security, giống plugin trên WordPress.org — tự kiểm tra bản mới trên GitHub, hiện ở trang Plugins, Bảng tin → Cập nhật và đầu trang MT Security (kèm nút "Kiểm tra cập nhật", popup "Xem thay đổi"); hỗ trợ bật tự động cập nhật.
* An toàn kênh cập nhật: chỉ tải từ đúng repo GitHub qua HTTPS; gói zip phải khớp SHA-256 trong update.json, sai là hủy cập nhật, ghi nhật ký và email cảnh báo.
* Bộ quét so từng file của chính MT Security với md5 trong update.json — phát hiện khi plugin bảo mật bị sửa / cài thêm file lạ.
* Vẫn cập nhật được khi đang bật chế độ khẩn cấp MT_SEC_DISABLE.
* Lưu ý: từ 1.1.x lên 1.2.0 cần tải zip thủ công một lần; từ 1.2.0 trở đi dùng nút cập nhật.

= 1.1.1 =
* Admin chưa duyệt vẫn cập nhật được plugin/theme đã cài; chỉ bị chặn cài mới, bật/tắt/xóa plugin.

= 1.1.0 =
* Mới: module **Chống mã độc & cài cắm** (khóa cài plugin/theme, khóa cấu hình quan trọng, chặn PHP trong uploads, quét toàn vẹn hằng ngày, nhật ký & email cảnh báo).
* Tường lửa chặn upload webshell, RCE & PHP Object Injection; tự hạ quyền admin do kẻ lạ tạo.
* Yêu cầu WordPress 5.3+.

= 1.0.x =
* Phát hành lần đầu và các bản sửa lỗi, tối ưu ban đầu.
