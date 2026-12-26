=== MT Security ===
Contributors: MT DIGITAL
Tags: security, firewall, 2fa, anti-spam, brute force, hide login, xmlrpc
Requires at least: 5.3
Tested up to: 6.7
Requires PHP: 7.2
Stable tag: 1.3.1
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

= 1.3.1 =
* Sửa link "Ghé thăm trang web" ở trang Plugins (trước đây trỏ tới địa chỉ mẫu example.com) -> trang GitHub của plugin; tác giả hiển thị "MT DIGITAL"; cập nhật mô tả plugin.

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
Bảo đảm plugin/theme đã cài luôn cập nhật được khi bật "Chống mã độc & cài cắm".
* Sửa: admin chưa duyệt bị mất cả trang Plugins (do bị gỡ quyền activate_plugins) nên không cập nhật được plugin. Nay vẫn vào trang Plugins và cập nhật bình thường; chỉ bị chặn cài mới, bật/tắt/xóa plugin (chặn trước khi WordPress nạp code plugin, cả qua REST API), các link/thao tác hàng loạt tương ứng được ẩn.
* Cập nhật kiểu "tắt tạm → thay file → bật lại" của WordPress chạy trọn vẹn với mọi quản trị viên: chỉ đúng plugin đang được cập nhật được phép tắt tạm và bật lại (vé dùng 1 lần, theo từng user).
* Bật lại plugin sau cập nhật không còn gửi email "Plugin được kích hoạt".
* "Thay thế bằng bản tải lên" (cập nhật plugin trả phí bằng file zip) được ghi là cập nhật, không phải cài mới.
* Sau khi cập nhật, drop-in chuẩn (advanced-cache.php, object-cache.php, db.php...) do plugin cache ghi lại được tự chấp nhận trong 1 giờ — không báo động nhầm. File trong mu-plugins vẫn bị báo như thường.

= 1.1.0 =
Chống các kiểu hack WordPress phổ biến 2025–2026 (lỗ hổng upload file tùy ý, cài plugin tùy ý, leo thang đặc quyền, backdoor trong mu-plugins, plugin giả tự ẩn, bản cập nhật bị chèn mã).
* Mới – module **Chống mã độc & cài cắm**:
  * Chỉ admin ĐÃ DUYỆT mới được cài/upload/kích hoạt/xóa plugin & theme, tạo/sửa/nâng quyền user. Admin do hacker tạo không cài được backdoor, không sửa được tài khoản chủ site. Cập nhật plugin/theme vẫn bình thường.
  * Khóa cấu hình quan trọng: khách/admin chưa duyệt không sửa được siteurl, home, admin_email, default_role, users_can_register, danh sách plugin bật, theme, và chính cấu hình MT Security. default_role không bao giờ là administrator.
  * Tự ghi khối chặn chạy PHP vào wp-content/uploads/.htaccess (Apache/LiteSpeed); hướng dẫn cấu hình Nginx.
  * Quét toàn vẹn hằng ngày + nút "Quét ngay": file lõi WordPress & plugin so với checksum WordPress.org, file PHP lạ trong wp-admin/wp-includes/plugin, file PHP trong uploads, file mới/bị sửa trong mu-plugins & drop-in, plugin đang chạy nhưng bị giấu khỏi trang Plugins, cấu hình nguy hiểm. Email khi phát hiện vấn đề mới. Tự quét lại 10 phút sau mỗi lần cài/cập nhật.
  * Nhật ký cài đặt / cập nhật / kích hoạt / đổi theme / thay đổi bị chặn; email khi cài plugin mới, kích hoạt plugin, đổi theme hoặc MT Security bị tắt.
* Tường lửa: chặn upload webshell (.php/.phtml/.phar, đuôi kép shell.php.jpg, .htaccess, .user.ini, ảnh giả chứa mã PHP); chặn RCE & PHP Object Injection; quét trên dữ liệu đã bỏ dấu \ của WordPress (trước đây payload POST có dấu nháy có thể lọt).
* Bảo vệ tài khoản: admin được tạo/nâng quyền bởi khách, user thường hoặc admin chưa duyệt bị hạ về Subscriber ngay (bật mặc định); bắt cả trường hợp ghi thẳng usermeta wp_capabilities.
* Sửa lỗ hổng: admin chưa duyệt không còn tự "Duyệt" mình hay xóa admin thật được nữa.
* Yêu cầu WordPress 5.3+.

= 1.0.4 =
* Thêm cảnh báo đỏ trên toàn trang admin khi chế độ khẩn cấp (MT_SEC_DISABLE trong wp-config.php) đang bật — tránh nhầm tưởng plugin đang bảo vệ trong khi mọi tính năng đã tắt.

= 1.0.3 =
* Sửa quan trọng: khi đang bị khóa IP, nếu nhập ĐÚNG mật khẩu thì vẫn cho đăng nhập (khóa chỉ chặn dò mật khẩu sai). Khắc phục tình huống bị khóa oan khi đứng sau Cloudflare/proxy (nhiều người dùng chung 1 IP).
* Chống brute-force nay bỏ qua hoàn toàn IP trong danh sách tin cậy (whitelist), dùng chung với tường lửa.
* Đăng nhập thành công xóa luôn bộ đếm "strike" (tránh cộng dồn gây khóa dài oan).

= 1.0.2 =
* Tối ưu hiệu năng: bỏ 1 truy vấn DB thừa trên MỖI request (baseline admin của User Guard nay khởi tạo lúc kích hoạt + lazy khi cần).
* Tối ưu admin: cache cờ cảnh báo "admin ẩn/chưa duyệt" (transient 12h) thay vì quét usermeta trên mọi trang admin; tự làm mới khi có thay đổi.
* Tường lửa: tiết chế ghi DB bộ đếm (cộng dồn object cache, ghi tối đa ~1 lần/60s) để tránh khuếch đại ghi khi bị tấn công dồn dập.
* Ẩn version: chỉ gỡ ?ver của asset WP core, giữ cache-busting cho theme/plugin.
* Vi chỉnh: chỉ đăng ký hook hồ sơ/thông báo của 2FA trong khu vực admin.

= 1.0.1 =
* Sửa lỗi: khi bật "Đổi đường dẫn đăng nhập", đường dẫn mới báo 404. Nguyên nhân do hook can thiệp login đăng ký sai thời điểm (plugins_loaded đã chạy qua) và require wp-login.php trước khi pluggable.php nạp. Nay chuyển sang hook wp_loaded và nạp module sớm trong constructor.
* Chặn khách vào /wp-admin trả về 404 (thay vì bị đá về trang đăng nhập), xử lý ở hook init.
* Trang 404 fallback gọn gàng hơn.

= 1.0.0 =
* Phát hành lần đầu.
