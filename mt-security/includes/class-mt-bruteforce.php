<?php
/**
 * Chống dò mật khẩu (brute-force).
 *
 * - Khóa theo IP: sai quá N lần -> khóa, tái phạm -> khóa dài.
 * - Khóa theo TÀI KHOẢN: chống tấn công phân tán (botnet đổi IP liên tục dò 1 tài khoản).
 * - Khi bị khóa, WordPress KHÔNG kiểm tra mật khẩu nữa (không lộ mật khẩu đúng qua
 *   phản hồi khác biệt, không lọt sang bước 2FA).
 * - "Thiết bị tin cậy": trình duyệt đã từng đăng nhập thành công nhận một cookie ký HMAC,
 *   nên chủ site vẫn đăng nhập được khi IP/tài khoản đang bị kẻ khác dò.
 * - Áp dụng cho mọi đường dùng bộ lọc `authenticate` (form đăng nhập, XML-RPC...).
 *
 * @package MT_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MT_Sec_Bruteforce {

	const DEVICE_COOKIE = 'mt_sec_td';
	const DEVICE_DAYS   = 180;

	/**
	 * Cấu hình.
	 *
	 * @var array
	 */
	private $s;

	/**
	 * Lý do request hiện tại bị chặn ('' = không chặn).
	 *
	 * @var string
	 */
	private $blocked = '';

	/**
	 * Constructor.
	 *
	 * @param array $settings Cấu hình.
	 */
	public function __construct( $settings ) {
		$this->s = $settings;
	}

	/**
	 * Chạy module.
	 */
	public function run() {
		add_filter( 'authenticate', array( $this, 'gate' ), 1, 3 );           // Trước khi kiểm tra mật khẩu.
		add_filter( 'authenticate', array( $this, 'enforce' ), PHP_INT_MAX, 3 ); // Chốt chặn cuối.
		add_action( 'wp_login_failed', array( $this, 'on_failed' ), 10, 1 );
		add_action( 'wp_login', array( $this, 'on_success' ), 10, 2 );
	}

	/* ------------------------------------------------------------------
	 * Khóa lưu trữ
	 * ---------------------------------------------------------------- */

	private function ip() {
		return MT_Security::get_ip( ! empty( $this->s['fw_trust_proxy'] ) );
	}

	/**
	 * Khóa đếm theo IP. Một thuê bao IPv6 có cả dải /64 nên đếm theo dải, tránh né khóa bằng đổi IP.
	 *
	 * @param string $ip IP.
	 * @return string
	 */
	private static function ip_id( $ip ) {
		$bin = false !== strpos( $ip, ':' ) ? @inet_pton( $ip ) : false; // phpcs:ignore
		return $bin && 0 !== strpos( $bin, str_repeat( "\0", 10 ) ) ? bin2hex( substr( $bin, 0, 8 ) ) : $ip;
	}

	private function key( $type, $id ) {
		return 'mt_sec_' . $type . '_' . md5( (string) $id );
	}

	/**
	 * Tìm user theo tên đăng nhập hoặc email (chỉ user có thật mới có bộ đếm riêng,
	 * tránh kẻ tấn công rải tên ngẫu nhiên làm phình bảng options).
	 *
	 * @param string $username Tên đã nhập.
	 * @return WP_User|false
	 */
	private function find_user( $username ) {
		$username = trim( (string) $username );
		if ( '' === $username ) {
			return false;
		}
		$user = get_user_by( 'login', $username );
		if ( ! $user && is_email( $username ) ) {
			$user = get_user_by( 'email', $username );
		}
		return $user;
	}

	private function lock_left( $type, $id ) {
		$until = (int) get_transient( $this->key( $type . '_lock', $id ) );
		return $until > time() ? $until - time() : 0;
	}

	/* ------------------------------------------------------------------
	 * Thiết bị tin cậy
	 * ---------------------------------------------------------------- */

	private function device_sig( $user, $exp ) {
		// Gắn với mật khẩu hiện tại: đổi mật khẩu -> mọi cookie cũ mất hiệu lực.
		$frag = substr( (string) $user->user_pass, 8, 8 );
		return hash_hmac( 'sha256', $user->ID . '|' . $exp . '|' . $frag, wp_hash( 'mt_sec_trusted_device', 'auth' ) );
	}

	/**
	 * Trình duyệt này đã được tin cậy cho user này chưa.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	private function is_trusted_device( $user ) {
		if ( ! $user || empty( $_COOKIE[ self::DEVICE_COOKIE ] ) ) {
			return false;
		}
		$parts = explode( '|', (string) wp_unslash( $_COOKIE[ self::DEVICE_COOKIE ] ) );
		if ( 3 !== count( $parts ) || (int) $parts[0] !== (int) $user->ID || (int) $parts[1] < time() ) {
			return false;
		}
		return hash_equals( $this->device_sig( $user, (int) $parts[1] ), $parts[2] );
	}

	private function remember_device( $user ) {
		if ( headers_sent() ) {
			return;
		}
		$exp   = time() + self::DEVICE_DAYS * DAY_IN_SECONDS;
		$value = $user->ID . '|' . $exp . '|' . $this->device_sig( $user, $exp );
		setcookie(
			self::DEVICE_COOKIE,
			$value,
			array(
				'expires'  => $exp,
				'path'     => COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/* ------------------------------------------------------------------
	 * Luồng xác thực
	 * ---------------------------------------------------------------- */

	/**
	 * Trước khi WordPress kiểm tra mật khẩu: nếu đang bị khóa thì bỏ hẳn bước kiểm tra.
	 *
	 * @param mixed  $user     User/WP_Error/null.
	 * @param string $username Tên đăng nhập.
	 * @param string $password Mật khẩu.
	 * @return mixed
	 */
	public function gate( $user, $username = '', $password = '' ) {
		$this->blocked = '';
		if ( '' === (string) $username && '' === (string) $password ) {
			return $user; // Không phải lần thử mật khẩu (vd: kiểm tra cookie).
		}

		$ip = $this->ip();
		if ( MT_Security::is_whitelisted_ip( $ip, $this->s ) ) {
			return $user;
		}

		$target = $this->find_user( $username );
		if ( $target && $this->is_trusted_device( $target ) ) {
			return $user; // Chính chủ trên trình duyệt quen.
		}

		$left = max( $this->lock_left( 'ip', self::ip_id( $ip ) ), $target ? $this->lock_left( 'user', $target->ID ) : 0 );
		if ( $left > 0 ) {
			$this->blocked = (string) ceil( $left / 60 );
			remove_filter( 'authenticate', 'wp_authenticate_username_password', 20 );
			remove_filter( 'authenticate', 'wp_authenticate_email_password', 20 );
			remove_filter( 'authenticate', 'wp_authenticate_application_password', 20 );
		}
		return $user;
	}

	/**
	 * Chốt chặn cuối: request đã bị khóa thì luôn trả lỗi, bất kể bộ lọc khác trả gì.
	 *
	 * @param mixed $user User/WP_Error/null.
	 * @return mixed
	 */
	public function enforce( $user ) {
		if ( '' === $this->blocked ) {
			return $user;
		}
		return new WP_Error(
			'mt_sec_locked',
			sprintf(
				/* translators: %d: số phút còn lại */
				__( '<strong>Bị khóa:</strong> Có quá nhiều lần đăng nhập sai. Vui lòng thử lại sau %d phút.', 'mt-security' ),
				(int) $this->blocked
			)
		);
	}

	/**
	 * Đăng nhập sai.
	 *
	 * @param string $username Tên đăng nhập đã thử.
	 */
	public function on_failed( $username ) {
		if ( '' !== $this->blocked ) {
			return; // Đang khóa: không đếm thêm (không kéo dài khóa vô hạn).
		}
		$ip = $this->ip();
		if ( MT_Security::is_whitelisted_ip( $ip, $this->s ) ) {
			return;
		}

		$max      = max( 1, (int) $this->s['bf_max_attempts'] );
		$lock_min = max( 1, (int) $this->s['bf_lockout_minutes'] );

		// 1) Theo IP.
		$id       = self::ip_id( $ip );
		$attempts = (int) get_transient( $this->key( 'bf', $id ) ) + 1;
		set_transient( $this->key( 'bf', $id ), $attempts, $lock_min * MINUTE_IN_SECONDS );
		if ( $attempts >= $max ) {
			$strikes = (int) get_transient( $this->key( 'strikes', $id ) ) + 1;
			set_transient( $this->key( 'strikes', $id ), $strikes, DAY_IN_SECONDS );

			$long     = ! empty( $this->s['bf_long_lockout'] ) && $strikes >= max( 1, (int) $this->s['bf_long_threshold'] );
			$duration = $long ? (int) $this->s['bf_long_lockout'] * HOUR_IN_SECONDS : $lock_min * MINUTE_IN_SECONDS;

			set_transient( $this->key( 'ip_lock', $id ), time() + $duration, $duration );
			delete_transient( $this->key( 'bf', $id ) );
			update_option( 'mt_sec_bf_locks', (int) get_option( 'mt_sec_bf_locks', 0 ) + 1, false );
		}

		// 2) Theo tài khoản (chống dò phân tán qua nhiều IP). Ngưỡng cao hơn để
		// người ngoài khó cố ý khóa tài khoản; chủ site vẫn vào được bằng thiết bị tin cậy.
		$target = $this->find_user( $username );
		if ( $target ) {
			$u_max = max( 10, $max * 3 );
			$count = (int) get_transient( $this->key( 'ubf', $target->ID ) ) + 1;
			set_transient( $this->key( 'ubf', $target->ID ), $count, HOUR_IN_SECONDS );
			if ( $count >= $u_max ) {
				$duration = max( 15, $lock_min ) * MINUTE_IN_SECONDS;
				set_transient( $this->key( 'user_lock', $target->ID ), time() + $duration, $duration );
				delete_transient( $this->key( 'ubf', $target->ID ) );
				if ( class_exists( 'MT_Sec_Integrity' ) ) {
					MT_Sec_Integrity::record( 'account_locked', $target->user_login );
				}
			}
		}
	}

	/**
	 * Đăng nhập thành công.
	 *
	 * @param string  $user_login Tên đăng nhập.
	 * @param WP_User $user       User.
	 */
	public function on_success( $user_login, $user ) {
		delete_transient( $this->key( 'ubf', $user->ID ) );
		$this->remember_device( $user );

		// Chỉ admin ĐÃ DUYỆT mới xóa được bộ đếm của IP. Nếu không, kẻ tấn công có một tài
		// khoản thường (vd đăng ký thành viên) sẽ đăng nhập xen kẽ để reset bộ đếm mãi mãi.
		require_once MT_SEC_DIR . 'includes/class-mt-user-guard.php';
		if ( MT_Sec_User_Guard::has_baseline() && MT_Sec_User_Guard::is_authorized( $user->ID ) ) {
			$id = self::ip_id( $this->ip() );
			delete_transient( $this->key( 'bf', $id ) );
			delete_transient( $this->key( 'ip_lock', $id ) );
			delete_transient( $this->key( 'strikes', $id ) );
		}
	}
}
