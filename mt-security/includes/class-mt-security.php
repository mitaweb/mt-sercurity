<?php
/**
 * Lớp điều phối chính của MT Security.
 *
 * @package MT_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class MT_Security {

	/**
	 * Instance singleton.
	 *
	 * @var MT_Security|null
	 */
	private static $instance = null;

	/**
	 * Cấu hình đã nạp.
	 *
	 * @var array
	 */
	private $settings = array();

	/**
	 * Lấy instance.
	 *
	 * @return MT_Security
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Constructor.
	 */
	private function __construct() {
		$this->settings = $this->get_settings();

		// Công tắc khẩn cấp: thêm define('MT_SEC_DISABLE', true); vào wp-config.php
		// để tạm tắt mọi tính năng bảo mật (dùng khi lỡ tự khóa mình).
		if ( defined( 'MT_SEC_DISABLE' ) && MT_SEC_DISABLE ) {
			if ( is_admin() ) {
				add_action( 'plugins_loaded', array( $this, 'load_admin_only' ) );
				// Cảnh báo to rõ: mọi tính năng bảo mật đang TẮT, kẻo tưởng plugin vẫn chạy.
				add_action( 'admin_notices', array( $this, 'emergency_notice' ) );
			}
			return;
		}

		// Tường lửa chạy CỰC SỚM (trước khi WP nạp theme/plugin nặng) để chặn request xấu rẻ nhất.
		if ( $this->enabled( 'firewall' ) ) {
			require_once MT_SEC_DIR . 'includes/class-mt-firewall.php';
			( new MT_Sec_Firewall( $this->settings ) )->run();
		}

		// Đổi đường dẫn đăng nhập PHẢI nạp sớm (trước khi 'plugins_loaded' kích hoạt)
		// để hook can thiệp login chạy đúng, nếu không slug mới sẽ bị 404.
		if ( $this->enabled( 'custom_login' ) ) {
			require_once MT_SEC_DIR . 'includes/class-mt-login-url.php';
			( new MT_Sec_Login_Url( $this->settings ) )->run();
		}

		// Phần còn lại nạp khi WP đã sẵn sàng.
		add_action( 'plugins_loaded', array( $this, 'load_modules' ) );
	}

	/**
	 * Nạp các module theo cấu hình.
	 */
	public function load_modules() {
		// Tự phục hồi quyền quản trị tài khoản cho Administrator (chạy bất kể module
		// Bảo vệ tài khoản bật hay tắt) — sửa hậu quả bản cũ từng gỡ quyền khỏi DB.
		if ( is_admin() ) {
			require_once MT_SEC_DIR . 'includes/class-mt-user-guard.php';
			add_action( 'admin_init', array( 'MT_Sec_User_Guard', 'restore_admin_user_caps' ) );
		}

		// Gia cố hệ thống: ẩn version, tắt xmlrpc, chặn dò user...
		if ( $this->enabled( 'hardening' ) ) {
			require_once MT_SEC_DIR . 'includes/class-mt-hardening.php';
			( new MT_Sec_Hardening( $this->settings ) )->run();
		}

		// Chống spam bình luận (chỉ cần ở front-end + khi gửi comment).
		if ( $this->enabled( 'antispam' ) ) {
			require_once MT_SEC_DIR . 'includes/class-mt-antispam.php';
			( new MT_Sec_Antispam( $this->settings ) )->run();
		}

		// Giới hạn đăng nhập sai / khóa IP.
		if ( $this->enabled( 'brute_force' ) ) {
			require_once MT_SEC_DIR . 'includes/class-mt-bruteforce.php';
			( new MT_Sec_Bruteforce( $this->settings ) )->run();
		}

		// Lưu ý: module "Đổi đường dẫn đăng nhập" đã được nạp sớm trong constructor.

		// Đăng nhập 2 lớp (2FA).
		if ( $this->enabled( 'two_factor' ) ) {
			require_once MT_SEC_DIR . 'includes/class-mt-2fa.php';
			( new MT_Sec_Two_Factor( $this->settings ) )->run();
		}

		// Bảo vệ tài khoản: chặn đăng ký mới & phát hiện admin ẩn.
		if ( $this->enabled( 'user_guard' ) ) {
			require_once MT_SEC_DIR . 'includes/class-mt-user-guard.php';
			( new MT_Sec_User_Guard( $this->settings ) )->run();
		}

		// Chống mã độc & cài cắm: khóa cài plugin/theme, khóa option quan trọng, quét toàn vẹn.
		if ( $this->enabled( 'integrity' ) ) {
			require_once MT_SEC_DIR . 'includes/class-mt-integrity.php';
			( new MT_Sec_Integrity( $this->settings ) )->run();
		}

		// Tự cập nhật từ GitHub (nút "Cập nhật ngay"). Chỉ cần trong admin, cron (WP kiểm tra
		// cập nhật định kỳ) và WP-CLI -> không nạp ở front-end.
		if ( is_admin() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			require_once MT_SEC_DIR . 'includes/class-mt-updater.php';
			( new MT_Sec_Updater() )->run();
		}

		// Trang quản trị chỉ nạp trong admin -> không ảnh hưởng tốc độ front-end.
		if ( is_admin() ) {
			require_once MT_SEC_DIR . 'includes/class-mt-admin.php';
			( new MT_Sec_Admin( $this->settings ) )->run();
			// Quản lý 2FA từng tài khoản (cài sẵn được cả khi module 2FA chưa bật).
			require_once MT_SEC_DIR . 'includes/class-mt-2fa.php';
			require_once MT_SEC_DIR . 'includes/class-mt-2fa-admin.php';
			( new MT_Sec_Two_Factor_Admin( $this->settings ) )->run();
		}
	}

	/**
	 * Chỉ nạp trang quản trị (dùng ở chế độ khẩn cấp).
	 */
	public function load_admin_only() {
		// Vẫn cho cập nhật plugin khi đang ở chế độ khẩn cấp (có thể bản mới sửa đúng lỗi khiến bị khóa).
		require_once MT_SEC_DIR . 'includes/class-mt-updater.php';
		( new MT_Sec_Updater() )->run();
		require_once MT_SEC_DIR . 'includes/class-mt-admin.php';
		( new MT_Sec_Admin( $this->settings ) )->run();
	}

	/**
	 * Cảnh báo khi chế độ khẩn cấp đang bật (MT_SEC_DISABLE trong wp-config.php).
	 */
	public function emergency_notice() {
		echo '<div class="notice notice-error"><p>';
		echo '<strong>⚠ MT Security ĐANG TẮT!</strong> ';
		echo esc_html__( 'Hằng số MT_SEC_DISABLE đang bật trong wp-config.php nên TOÀN BỘ tính năng bảo mật (tường lửa, khóa IP, đổi link đăng nhập, 2FA...) không hoạt động. Hãy xóa dòng', 'mt-security' );
		echo ' <code>define(\'MT_SEC_DISABLE\', true);</code> ';
		echo esc_html__( 'khỏi wp-config.php để bật lại bảo vệ.', 'mt-security' );
		echo '</p></div>';
	}

	/**
	 * Cấu hình mặc định.
	 *
	 * @return array
	 */
	public static function default_settings() {
		return array(
			// Bật/tắt module.
			'firewall'              => 1,
			'hardening'             => 1,
			'antispam'              => 1,
			'brute_force'           => 1,
			'custom_login'          => 0, // Mặc định TẮT để tránh người dùng tự khóa mình; bật trong cài đặt.
			'two_factor'            => 0, // Mặc định TẮT; bật khi đã cấu hình email gửi được.
			'user_guard'            => 1,
			'integrity'             => 1,

			// Gia cố.
			'hide_wp_version'       => 1,
			'disable_xmlrpc'        => 1,
			'disable_file_edit'     => 1,
			'block_user_enum'       => 1,
			'disable_rest_users'    => 1,
			'disable_app_passwords' => 1,    // Tắt Application Passwords (vượt 2FA/khóa IP, hacker dùng làm cửa hậu).

			// Chống spam.
			'spam_honeypot'         => 1,
			'spam_min_time'         => 4,    // Giây tối thiểu để điền form.
			'spam_max_links'        => 2,    // Số link tối đa trong bình luận.
			'spam_block_keywords'   => 1,
			'spam_keywords'         => "viagra\ncasino\nporn\nxxx\ncialis\nبكام\n[url=",

			// Brute force.
			'bf_max_attempts'       => 3,    // Sai 3 lần.
			'bf_lockout_minutes'    => 30,   // Khóa 30 phút.
			'bf_long_lockout'       => 24,   // Khóa dài (giờ) nếu tái phạm nhiều.
			'bf_long_threshold'     => 3,    // Số lần bị khóa trước khi khóa dài.

			// Đổi đường dẫn login.
			'login_slug'            => 'secure-login',

			// 2FA.
			'2fa_roles'             => array( 'administrator', 'editor' ),
			'2fa_code_ttl'          => 10,   // Phút hiệu lực mã OTP (email).
			'2fa_method'            => 'totp', // 'totp' (app xác thực) hoặc 'email'.
			'2fa_backup_count'      => 10,   // Số mã dự phòng cấp cho mỗi user.

			// Bảo vệ tài khoản (User Guard).
			'block_registration'    => 1,
			'guard_admins'          => 1,
			'block_new_admins'      => 0,    // Chặn cứng: hạ quyền admin lạ ngay lập tức.
			'block_anon_admins'     => 1,    // Hạ quyền admin do khách/user thường/admin chưa duyệt tạo (chống leo thang đặc quyền).
			'guard_alert_email'     => '',   // Rỗng = dùng admin_email.

			// Tường lửa.
			'fw_block_bad_agents'   => 1,
			'fw_block_sqli'         => 1,
			'fw_block_xss'          => 1,
			'fw_protect_files'      => 1,
			'fw_block_uploads'      => 1,    // Chặn upload file thực thi / webshell.
			'fw_block_rce'          => 1,    // Chặn RCE / PHP Object Injection.
			'fw_trust_proxy'        => 0,    // Bật nếu dùng Cloudflare/Proxy đáng tin.
			'fw_whitelist_ips'      => '',   // Danh sách IP tin cậy, mỗi dòng 1 IP.

			// Chống mã độc & cài cắm.
			'lock_installs'         => 1,    // Chỉ admin đã duyệt được cài/kích hoạt plugin, theme, nâng quyền user.
			'lock_critical_options' => 1,    // Kẻ lạ không sửa được siteurl, home, admin_email, default_role...
			'protect_uploads'       => 1,    // Chặn chạy PHP trong wp-content/uploads.
			'scan_daily'            => 1,    // Quét toàn vẹn hằng ngày + email.
			'scan_plugins'          => 1,    // So checksum plugin với WordPress.org.
		);
	}

	/**
	 * Lấy cấu hình (merge với mặc định).
	 *
	 * @return array
	 */
	public function get_settings() {
		if ( ! empty( $this->settings ) ) {
			return $this->settings;
		}
		$saved          = get_option( MT_SEC_OPTION, array() );
		$this->settings = wp_parse_args( is_array( $saved ) ? $saved : array(), self::default_settings() );
		return $this->settings;
	}

	/**
	 * Kiểm tra một module/tùy chọn có bật không.
	 *
	 * @param string $key Khóa cấu hình.
	 * @return bool
	 */
	public function enabled( $key ) {
		return ! empty( $this->settings[ $key ] );
	}

	/**
	 * Dải IP của Cloudflare (https://www.cloudflare.com/ips/).
	 */
	const CLOUDFLARE_RANGES = array(
		'173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
		'108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
		'162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
		'2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
		'2a06:98c0::/29', '2c0f:f248::/32',
	);

	/**
	 * Lấy IP thật của khách (an toàn trước giả mạo).
	 *
	 * Header proxy (CF-Connecting-IP, X-Real-IP, X-Forwarded-For) CHỈ được tin khi kết nối
	 * thật sự đến từ Cloudflare hoặc từ proxy nội bộ (127.0.0.1, mạng LAN). Nếu không, kẻ
	 * tấn công gửi header giả để mạo danh IP whitelist hoặc đổi IP liên tục né khóa brute-force.
	 *
	 * @param bool $trust_proxy Có tin header proxy không.
	 * @return string
	 */
	public static function get_ip( $trust_proxy = false ) {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( (string) $_SERVER['REMOTE_ADDR'] ) : '';
		$remote = filter_var( $remote, FILTER_VALIDATE_IP ) ? $remote : '0.0.0.0';
		if ( ! $trust_proxy ) {
			return $remote;
		}

		$from_cf    = self::ip_in_ranges( $remote, self::CLOUDFLARE_RANGES );
		$from_local = ! filter_var( $remote, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
		if ( ! $from_cf && ! $from_local ) {
			return $remote; // Kết nối trực tiếp từ Internet -> bỏ qua mọi header tự khai.
		}

		if ( $from_cf ) {
			$ip = self::public_ip( 'HTTP_CF_CONNECTING_IP' );
			return $ip ? $ip : $remote;
		}

		// Proxy nội bộ (nginx, cân bằng tải): tin địa chỉ do proxy ghi. CF-Connecting-IP chỉ đáng tin
		// khi proxy cho biết nó nhận request từ Cloudflare; nếu không, khách tự khai được header này.
		$ip = self::public_ip( 'HTTP_X_FORWARDED_FOR' );
		$ip = $ip ? $ip : self::public_ip( 'HTTP_X_REAL_IP' );
		if ( ! $ip || self::ip_in_ranges( $ip, self::CLOUDFLARE_RANGES ) ) {
			$cf = self::public_ip( 'HTTP_CF_CONNECTING_IP' );
			$ip = $cf ? $cf : $ip;
		}
		return $ip ? $ip : $remote;
	}

	/**
	 * IP công khai gần proxy nhất trong một header (đọc từ phải sang trái, vì phần đầu
	 * chuỗi X-Forwarded-For do client tự ghi được).
	 *
	 * @param string $header Khóa trong $_SERVER.
	 * @return string Rỗng nếu không có.
	 */
	private static function public_ip( $header ) {
		if ( empty( $_SERVER[ $header ] ) ) {
			return '';
		}
		foreach ( array_reverse( explode( ',', (string) $_SERVER[ $header ] ) ) as $maybe ) {
			$maybe = trim( $maybe );
			if ( filter_var( $maybe, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
				return $maybe;
			}
		}
		return '';
	}

	/**
	 * Chuẩn hóa tên option / meta key giống cách MySQL so sánh (không phân biệt hoa/thường, dấu).
	 * Nếu so sánh nguyên văn, kẻ tấn công ghi "Default_Role" hay "wp_cãpabilities" sẽ lách được.
	 *
	 * @param string $key Tên.
	 * @return string
	 */
	public static function norm_key( $key ) {
		return strtolower( remove_accents( trim( (string) $key ) ) );
	}

	/**
	 * IP có thuộc một trong các dải CIDR không (IPv4 & IPv6).
	 *
	 * @param string   $ip     IP.
	 * @param string[] $ranges Dải CIDR.
	 * @return bool
	 */
	public static function ip_in_ranges( $ip, $ranges ) {
		$bin = @inet_pton( $ip ); // phpcs:ignore
		if ( false === $bin ) {
			return false;
		}
		foreach ( $ranges as $cidr ) {
			list( $net, $bits ) = array_pad( explode( '/', $cidr, 2 ), 2, null );
			$nbin = @inet_pton( $net ); // phpcs:ignore
			if ( false === $nbin || strlen( $nbin ) !== strlen( $bin ) ) {
				continue;
			}
			$bits  = null === $bits ? strlen( $bin ) * 8 : (int) $bits;
			$bytes = intdiv( $bits, 8 );
			if ( substr( $bin, 0, $bytes ) !== substr( $nbin, 0, $bytes ) ) {
				continue;
			}
			$rem = $bits % 8;
			if ( 0 === $rem || ( ( ord( $bin[ $bytes ] ) ^ ord( $nbin[ $bytes ] ) ) & ( 0xff << ( 8 - $rem ) ) & 0xff ) === 0 ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * IP có trong danh sách tin cậy không (dùng chung cho tường lửa & chống brute-force).
	 * Mỗi dòng một IP hoặc một dải CIDR (vd 203.0.113.0/24).
	 *
	 * @param string $ip       IP.
	 * @param array  $settings Cấu hình.
	 * @return bool
	 */
	public static function is_whitelisted_ip( $ip, $settings ) {
		if ( empty( $settings['fw_whitelist_ips'] ) ) {
			return false;
		}
		$list = array_filter( array_map( 'trim', preg_split( '/[\r\n,]+/', $settings['fw_whitelist_ips'] ) ) );
		return in_array( $ip, $list, true ) || self::ip_in_ranges( $ip, array_filter( $list, function ( $e ) {
			return false !== strpos( $e, '/' );
		} ) );
	}

	/**
	 * Gửi email cảnh báo bảo mật tới địa chỉ đã cấu hình (hoặc admin_email).
	 *
	 * @param array    $settings Cấu hình.
	 * @param string   $subject  Tiêu đề (không kèm tên site).
	 * @param string[] $lines    Nội dung từng dòng.
	 */
	public static function alert_mail( $settings, $subject, $lines ) {
		$to   = ! empty( $settings['guard_alert_email'] ) ? $settings['guard_alert_email'] : get_option( 'admin_email' );
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		wp_mail( $to, '[' . $site . '] ' . $subject, implode( "\n", $lines ) );
	}

	/**
	 * Kích hoạt plugin.
	 */
	public static function activate() {
		// Lưu cấu hình mặc định nếu chưa có.
		if ( false === get_option( MT_SEC_OPTION ) ) {
			add_option( MT_SEC_OPTION, self::default_settings() );
		}

		// Khởi tạo baseline admin 1 lần (coi các admin hiện tại là hợp lệ) ->
		// tránh phải truy vấn kiểm tra ở mỗi request về sau.
		require_once MT_SEC_DIR . 'includes/class-mt-user-guard.php';
		MT_Sec_User_Guard::seed_baseline();

		// Phục hồi ngay quyền quản trị tài khoản (nếu bản cũ từng gỡ khỏi role).
		MT_Sec_User_Guard::restore_admin_user_caps();

		$settings = wp_parse_args( (array) get_option( MT_SEC_OPTION, array() ), self::default_settings() );

		// Chống mã độc: chặn PHP trong uploads + lịch quét hằng ngày.
		require_once MT_SEC_DIR . 'includes/class-mt-scanner.php';
		if ( ! empty( $settings['integrity'] ) && ! empty( $settings['protect_uploads'] ) ) {
			MT_Sec_Scanner::protect_uploads_dir();
		}
		MT_Sec_Integrity::sync_schedule( $settings );
	}

	/**
	 * Hủy kích hoạt plugin.
	 */
	public static function deactivate() {
		wp_clear_scheduled_hook( 'mt_sec_daily_scan' );
	}
}
