<?php
/**
 * Tường lửa ứng dụng web (WAF) đơn giản, tối ưu tốc độ.
 *
 * Triết lý: chạy CỰC SỚM, kiểm tra RẺ trước (user-agent, file nhạy cảm),
 * chỉ chạy regex nặng khi request có dấu hiệu nghi ngờ (có query string).
 * Bỏ qua hoàn toàn user đã đăng nhập là quản trị để không cản trở thao tác.
 *
 * @package MT_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MT_Sec_Firewall {

	/**
	 * Mẫu tấn công (payload đã chuyển chữ thường). Khóa = tùy chọn fw_block_{khóa}.
	 */
	const PATTERNS = array(
		// SQL Injection — hạn chế chặn nhầm.
		'sqli' => array(
			'/union[\s+(]+(all[\s+(]+|distinct[\s+(]+)?select/i',
			'/\bor\b\s+1\s*=\s*1/i',
			'/information_schema/i',
			'/\bsleep\s*\(\s*\d+\s*\)/i',
			'/\bbenchmark\s*\(/i',
			'/load_file\s*\(/i',
			'/\bconcat\s*\(.{0,200}select/i',
		),
		// SQL Injection dạng dễ trùng câu chữ thường: chỉ áp cho form/URL, không áp cho JSON (webhook).
		'sqli_loose' => array(
			'/\b(select|insert|update|delete)\b.{1,200}\b(from|into|where)\b.{1,200}(--|#|;)/i',
			'/(\%27|\')\s*(or|and)\s*[\'"\d]/i',
		),
		// XSS / Path Traversal / LFI.
		'xss' => array(
			'/<script\b/i',
			'/javascript:/i',
			'/onerror\s*=/i',
			'/onload\s*=/i',
			'/document\.cookie/i',
			'/\.\.\/\.\.\//',                 // Path traversal.
			'/(etc\/passwd|proc\/self\/environ)/i',
			'/php:\/\/(input|filter)/i',
			'/base64_decode\s*\(/i',
			'/\$\{[^}]{0,200}\}/',                   // Một số dạng template/RCE.
		),
		// Thực thi mã từ xa / PHP Object Injection / tải mã độc.
		'rce' => array(
			'/\bo:\d+:"[a-z_\\\\][a-z0-9_\\\\]*":\d+:\{/i',                     // PHP Object Injection (serialize).
			'/\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\(\s*[\'"$`]/i', // Gọi hàm với tham số (tránh chặn nhầm "system (OS)").
			'/\$_(get|post|request|cookie|server)\s*\[/i',                                  // Mã PHP đọc biến người dùng.
			'/\b(file_put_contents|fwrite|move_uploaded_file)\s*\(.{0,200}\.ph(p\d?|tml|ar)/i',
			'/(phar|expect|zip|glob|data):\/\//i',                                     // Wrapper nguy hiểm.
			'/<\?(php|=)/i',                                                           // Chèn mã PHP.
			'/\b(wget|curl)\s+(-[a-z]+\s+)*https?:\/\/.{0,200}\|\s*(ba)?sh/i',          // Tải & chạy script.
			'/`[^`]{0,100}(wget|curl|bash|nc|python)\b/i',
		),
	);

	/**
	 * Cấu hình.
	 *
	 * @var array
	 */
	private $s;

	/**
	 * Constructor.
	 *
	 * @param array $settings Cấu hình.
	 */
	public function __construct( $settings ) {
		$this->s = $settings;
	}

	/**
	 * Chạy kiểm tra.
	 */
	public function run() {
		// Bỏ qua CLI / cron để không ảnh hưởng tác vụ nền.
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return;
		}

		$ip = MT_Security::get_ip( ! empty( $this->s['fw_trust_proxy'] ) );

		// IP trong whitelist -> bỏ qua tường lửa.
		if ( MT_Security::is_whitelisted_ip( $ip, $this->s ) ) {
			return;
		}

		$uri = isset( $_SERVER['REQUEST_URI'] ) ? rawurldecode( $_SERVER['REQUEST_URI'] ) : '';
		$qs  = isset( $_SERVER['QUERY_STRING'] ) ? rawurldecode( $_SERVER['QUERY_STRING'] ) : '';
		$ua  = isset( $_SERVER['HTTP_USER_AGENT'] ) ? $_SERVER['HTTP_USER_AGENT'] : '';

		// 1) Chặn user-agent xấu (rẻ nhất).
		if ( ! empty( $this->s['fw_block_bad_agents'] ) && $this->bad_user_agent( $ua ) ) {
			$this->block();
		}

		// 2) Bảo vệ file nhạy cảm.
		if ( ! empty( $this->s['fw_protect_files'] ) && $this->hit_sensitive_file( $uri ) ) {
			$this->block();
		}

		// 3) Chặn upload file thực thi (webshell) — lỗ hổng upload tùy ý là con đường hack
		//    phổ biến nhất 2025–2026 (Ninja Forms File Upload, WPvivid, Bricksforge...).
		if ( ! empty( $this->s['fw_block_uploads'] ) && ! empty( $_FILES ) && $this->bad_upload( $_FILES ) ) {
			$this->block();
		}

		// Nếu không có query string và không có POST -> request sạch, dừng sớm.
		$has_payload = ( '' !== $qs ) || ! empty( $_POST ) || $this->is_json();
		if ( ! $has_payload ) {
			return;
		}

		// Quét sâu (SQLi/XSS) hoãn tới 'init' để biết được user đăng nhập,
		// tránh chặn nhầm khi admin/editor lưu nội dung hợp lệ (chứa <script>, code...).
		add_action( 'init', array( $this, 'deep_scan' ), 0 );
	}

	/**
	 * Quét sâu payload. Bỏ qua người dùng có quyền biên tập.
	 */
	public function deep_scan() {
		// Người đăng nhập có quyền đăng bài -> tin tưởng, không quét (tránh false-positive khi soạn thảo).
		if ( is_user_logged_in() && current_user_can( 'edit_posts' ) ) {
			return;
		}

		$qs = isset( $_SERVER['QUERY_STRING'] ) ? rawurldecode( $_SERVER['QUERY_STRING'] ) : '';

		// Gộp dữ liệu cần soi (bỏ qua trường mật khẩu để không chặn nhầm khi đăng nhập).
		$skip     = array( 'pwd', 'pass', 'pass1', 'pass2', 'user_pass', 'password' );
		$haystack = $qs;
		if ( ! empty( $_POST ) ) {
			// WP đã addslashes() vào $_POST/$_GET (wp_magic_quotes) -> gỡ ra để mẫu khớp đúng payload gốc.
			$haystack .= ' ' . $this->flatten( wp_unslash( array_diff_key( $_POST, array_flip( $skip ) ) ) );
		}
		if ( ! empty( $_GET ) ) {
			$haystack .= ' ' . $this->flatten( wp_unslash( $_GET ) );
		}
		$haystack = self::normalize( $haystack );
		$json     = $this->is_json() ? self::normalize( $this->json_body() ) : '';

		foreach ( self::PATTERNS as $rule => $patterns ) {
			if ( empty( $this->s[ 'fw_block_' . str_replace( '_loose', '', $rule ) ] ) ) {
				continue;
			}
			$strict = 'sqli' === $rule || 'rce' === $rule; // Nhóm mẫu đủ chặt để soi JSON.
			foreach ( $patterns as $p ) {
				if ( preg_match( $p, $haystack ) || ( '' !== $json && $strict && preg_match( $p, $json ) ) ) {
					$this->block();
				}
			}
		}
	}

	/**
	 * Request gửi thân JSON (REST API)? Dữ liệu này không nằm trong $_POST.
	 *
	 * @return bool
	 */
	private function is_json() {
		return isset( $_SERVER['CONTENT_TYPE'] ) && false !== stripos( (string) $_SERVER['CONTENT_TYPE'], 'json' );
	}

	/**
	 * Nội dung JSON đã giải mã (giới hạn 1MB).
	 *
	 * @return string
	 */
	private function json_body() {
		$raw  = (string) file_get_contents( 'php://input', false, null, 0, MB_IN_BYTES );
		$data = json_decode( $raw, true );
		return is_array( $data ) ? $this->flatten( $data ) : $raw;
	}

	/**
	 * Đưa dữ liệu về một dạng trước khi dò mẫu: chữ thường, bỏ chú thích SQL, gộp khoảng trắng —
	 * để chú thích chen giữa từ khóa, xuống dòng hay hàng nghìn dấu cách không lách được. Chạy tuyến tính.
	 *
	 * @param string $str Dữ liệu.
	 * @return string
	 */
	private static function normalize( $str ) {
		$parts = explode( '/*', strtolower( $str ) );
		$out   = array_shift( $parts );
		foreach ( $parts as $p ) {
			if ( '' !== $p && '!' === $p[0] ) {
				$p = ltrim( substr( $p, 1 ), '0123456789' ); // Chú thích phiên bản MySQL: nội dung VẪN chạy.
			} else {
				$end = strpos( $p, '*/' );
				$p   = false === $end ? $p : substr( $p, $end + 2 );
			}
			$out .= ' ' . $p;
		}
		$out   = str_replace( '*/', ' ', $out );
		if ( $parts ) {
			$out .= ' ' . strtolower( $str ); // Giữ cả bản gốc: mã độc có thể nằm ngay trong chú thích.
		}
		$clean = preg_replace( '/[\s\x00]++/', ' ', $out );
		return null === $clean ? $out : $clean;
	}

	/**
	 * File upload nguy hiểm: đuôi thực thi (kể cả đuôi kép shell.php.jpg), file cấu hình
	 * máy chủ (.htaccess, .user.ini), hoặc nội dung chứa mã PHP ngụy trang ảnh.
	 *
	 * @param array $files $_FILES.
	 * @return bool
	 */
	private function bad_upload( $files ) {
		$names = array();
		$tmps  = array();
		array_walk_recursive(
			$files,
			function ( $v, $k ) use ( &$names, &$tmps ) {
				if ( 'name' === $k ) {
					$names[] = (string) $v;
				} elseif ( 'tmp_name' === $k ) {
					$tmps[] = (string) $v;
				}
			}
		);
		// array_walk_recursive với $_FILES dạng mảng (name[]) trả khóa số -> lấy thêm theo cấu trúc.
		foreach ( $files as $f ) {
			if ( isset( $f['name'] ) && is_array( $f['name'] ) ) {
				array_walk_recursive( $f['name'], function ( $v ) use ( &$names ) { $names[] = (string) $v; } );
				array_walk_recursive( $f['tmp_name'], function ( $v ) use ( &$tmps ) { $tmps[] = (string) $v; } );
			}
		}

		foreach ( $names as $n ) {
			$n = strtolower( trim( $n ) );
			if ( '' === $n ) {
				continue;
			}
			if ( preg_match( '/\.(php[0-9]?|phtml|phar|pht|phps|pgif|shtml|cgi|pl|asp|aspx|jsp|sh)(\.|$|\s|::)/', $n )
				|| preg_match( '/^\.(htaccess|htpasswd|user\.ini)$|(^|\/)\.user\.ini$|php\.ini$/', $n ) ) {
				return true;
			}
		}

		// Soi nội dung (giới hạn 512KB đầu) – bỏ qua file nén vì nội dung đã mã hóa.
		foreach ( $tmps as $t ) {
			if ( '' === $t || ! is_uploaded_file( $t ) ) {
				continue;
			}
			$fh = @fopen( $t, 'rb' ); // phpcs:ignore
			if ( ! $fh ) {
				continue;
			}
			$head = (string) fread( $fh, 524288 );
			fclose( $fh );
			if ( "PK\x03\x04" === substr( $head, 0, 4 ) || "\x1f\x8b" === substr( $head, 0, 2 ) ) {
				continue; // zip / gzip (cài plugin, import...).
			}
			if ( preg_match( '/<\?php|<\?=|<script\s+language\s*=\s*["\']?php/i', $head ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * User-agent độc hại / rỗng đáng ngờ.
	 *
	 * @param string $ua User agent.
	 * @return bool
	 */
	private function bad_user_agent( $ua ) {
		if ( '' === $ua ) {
			return false; // Không chặn UA rỗng để tránh chặn nhầm trình kiểm tra/uptime.
		}
		$bad = array( 'sqlmap', 'nikto', 'fimap', 'nessus', 'whatweb', 'nmap', 'masscan', 'zgrab', 'libwww-perl', 'wpscan', 'havij', 'acunetix', 'netsparker', 'dirbuster' );
		$ua  = strtolower( $ua );
		foreach ( $bad as $needle ) {
			if ( false !== strpos( $ua, $needle ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Truy cập file/đường dẫn nhạy cảm.
	 *
	 * @param string $uri URI.
	 * @return bool
	 */
	private function hit_sensitive_file( $uri ) {
		$uri = strtolower( $uri );
		$bad = array( '/.env', '/.git/', '/wp-config.php', '/wp-config.bak', '.sql', '/.htaccess', '/.aws/', '/.ssh/', 'wlwmanifest.xml' );
		foreach ( $bad as $needle ) {
			if ( false !== strpos( $uri, $needle ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Làm phẳng mảng thành chuỗi (giới hạn độ sâu để tránh tốn CPU).
	 *
	 * @param array $arr   Mảng đầu vào.
	 * @param int   $depth Độ sâu hiện tại.
	 * @return string
	 */
	private function flatten( $arr, $depth = 0 ) {
		if ( $depth > 20 || ! is_array( $arr ) ) {
			return is_scalar( $arr ) ? (string) $arr : '';
		}
		$out = '';
		foreach ( $arr as $k => $v ) {
			if ( is_string( $k ) ) {
				$out .= ' ' . $k; // Tên biến cũng do khách đặt.
			}
			if ( is_array( $v ) ) {
				$out .= ' ' . $this->flatten( $v, $depth + 1 );
			} elseif ( is_scalar( $v ) ) {
				$out .= ' ' . $v;
			}
		}
		return $out;
	}

	/**
	 * Chặn request và dừng.
	 */
	private function block() {
		$this->bump_blocked();

		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'Content-Type: text/html; charset=utf-8' );
		}
		// Phản hồi tối giản, không lộ thông tin.
		echo '403 Forbidden';
		exit;
	}

	/**
	 * Tăng bộ đếm request đã chặn — có tiết chế ghi DB.
	 *
	 * Cộng dồn trong object cache; chỉ ghi xuống DB tối đa ~1 lần/60s để tránh
	 * khuếch đại lượt GHI khi bị tấn công dồn dập (mỗi request xấu = 1 write).
	 * Với site có object cache bền (Redis/Memcached) số đếm vẫn chính xác;
	 * không có cache bền thì chấp nhận sai số nhỏ, đổi lấy việc không spam ghi DB.
	 */
	private function bump_blocked() {
		$pending = (int) wp_cache_get( 'fw_pending', 'mt_sec' ) + 1;
		wp_cache_set( 'fw_pending', $pending, 'mt_sec' );

		// Khóa tiết chế: còn hiệu lực -> chưa ghi DB.
		if ( get_transient( 'mt_sec_fw_wlock' ) ) {
			return;
		}
		set_transient( 'mt_sec_fw_wlock', 1, MINUTE_IN_SECONDS );
		wp_cache_set( 'fw_pending', 0, 'mt_sec' );

		$count = (int) get_option( 'mt_sec_fw_blocked', 0 );
		update_option( 'mt_sec_fw_blocked', $count + $pending, false );
	}
}
