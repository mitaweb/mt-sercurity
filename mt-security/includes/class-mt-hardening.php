<?php
/**
 * Gia cố WordPress: ẩn phiên bản, tắt XML-RPC, chặn dò user, gỡ thông tin lộ.
 *
 * @package MT_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MT_Sec_Hardening {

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
	 * Chạy module.
	 */
	public function run() {
		// ----- Ẩn phiên bản WordPress -----
		if ( ! empty( $this->s['hide_wp_version'] ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			// Gỡ ?ver=x.x.x khỏi CSS/JS (chỉ với asset của core, để không phá cache-busting của theme).
			add_filter( 'style_loader_src', array( $this, 'strip_core_version' ), 9999, 1 );
			add_filter( 'script_loader_src', array( $this, 'strip_core_version' ), 9999, 1 );
			// Gỡ generator khỏi RSS.
			add_filter( 'get_the_generator_html', '__return_empty_string' );
			add_filter( 'get_the_generator_xhtml', '__return_empty_string' );
		}

		// ----- Tắt XML-RPC (gồm các filter anh tham khảo) -----
		if ( ! empty( $this->s['disable_xmlrpc'] ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'pings_open', '__return_false', 9999 );
			add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ) );
			// Chặn thẳng file xmlrpc.php nếu bị gọi trực tiếp.
			add_action( 'init', array( $this, 'block_xmlrpc_request' ), 1 );
			// Gỡ phương thức pingback khỏi danh sách XML-RPC (nếu vẫn còn bật ở nơi khác).
			add_filter( 'xmlrpc_methods', array( $this, 'remove_pingback_methods' ) );
			// Gỡ link RSD/WLW manifest trong head.
			remove_action( 'wp_head', 'rsd_link' );
			remove_action( 'wp_head', 'wlwmanifest_link' );
		}

		// ----- Cấm sửa file trong admin -----
		if ( ! empty( $this->s['disable_file_edit'] ) && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true );
		}

		// ----- Chặn dò username (?author=1, /?author=...) -----
		if ( ! empty( $this->s['block_user_enum'] ) ) {
			add_action( 'template_redirect', array( $this, 'block_author_scan' ) );
			// Bỏ chỉ mục ID tác giả ở comment.
			add_filter( 'redirect_canonical', array( $this, 'block_author_canonical' ), 10, 2 );
			// Sitemap /wp-sitemap-users-1.xml liệt kê toàn bộ tác giả -> gỡ.
			add_filter( 'wp_sitemaps_add_provider', array( $this, 'drop_users_sitemap' ), 10, 2 );
			// oEmbed (/wp-json/oembed/...) trả tên & link tác giả -> gỡ.
			add_filter( 'oembed_response_data', array( $this, 'strip_oembed_author' ), 10, 1 );
			// Thông báo lỗi đăng nhập chung chung: không cho biết username/email có tồn tại.
			add_filter( 'authenticate', array( $this, 'generic_login_error' ), 98, 1 );
			// Quên mật khẩu: không báo "không có tài khoản này".
			add_action( 'lostpassword_post', array( $this, 'hide_lostpassword_miss' ), 10, 2 );
		}

		// ----- Tắt Application Passwords -----
		// Mật khẩu ứng dụng đăng nhập REST/XML-RPC KHÔNG qua 2FA & khóa IP; hacker hay tạo
		// một cái làm cửa hậu sau khi chiếm được admin. Hầu hết website không cần.
		if ( ! empty( $this->s['disable_app_passwords'] ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}

		// ----- Ẩn user qua REST API -----
		if ( ! empty( $this->s['disable_rest_users'] ) ) {
			add_filter( 'rest_endpoints', array( $this, 'disable_rest_user_endpoints' ) );
		}
	}

	/**
	 * Gỡ query ?ver khỏi asset của WordPress core.
	 *
	 * @param string $src URL asset.
	 * @return string
	 */
	public function strip_core_version( $src ) {
		// Chỉ xử lý asset của WP core (wp-includes / wp-admin) để KHÔNG phá
		// cache-busting của theme/plugin. Version core mới là thứ cần ẩn nhất.
		if ( $src && false !== strpos( $src, 'ver=' )
			&& ( false !== strpos( $src, '/wp-includes/' ) || false !== strpos( $src, '/wp-admin/' ) ) ) {
			$src = remove_query_arg( 'ver', $src );
		}
		return $src;
	}

	/**
	 * Gỡ header X-Pingback.
	 *
	 * @param array $headers Headers.
	 * @return array
	 */
	public function remove_pingback_header( $headers ) {
		unset( $headers['X-Pingback'], $headers['x-pingback'] );
		return $headers;
	}

	/**
	 * Gỡ các phương thức pingback của XML-RPC.
	 *
	 * @param array $methods Phương thức.
	 * @return array
	 */
	public function remove_pingback_methods( $methods ) {
		unset(
			$methods['pingback.ping'],
			$methods['pingback.extensions.getPingbacks'],
			$methods['system.multicall']
		);
		return $methods;
	}

	/**
	 * Chặn request trực tiếp tới xmlrpc.php.
	 */
	public function block_xmlrpc_request() {
		if ( isset( $_SERVER['SCRIPT_FILENAME'] ) && 'xmlrpc.php' === basename( $_SERVER['SCRIPT_FILENAME'] ) ) {
			status_header( 403 );
			exit( '403 Forbidden' );
		}
	}

	/**
	 * Chặn dò user qua ?author=N.
	 */
	public function block_author_scan() {
		if ( is_admin() ) {
			return;
		}
		// WordPress đọc biến "author" từ cả $_GET lẫn $_POST.
		foreach ( array( $_GET, $_POST ) as $src ) { // phpcs:ignore
			if ( empty( $src['author'] ) ) {
				continue;
			}
			// Số (kể cả dạng mảng author[]=1) -> đây là kiểu dò username.
			$a = is_array( $src['author'] ) ? reset( $src['author'] ) : $src['author'];
			if ( ! is_scalar( $a ) || preg_match( '/^\s*-?\d+/', (string) $a ) ) {
				wp_safe_redirect( home_url(), 301 );
				exit;
			}
		}
	}

	/**
	 * Chặn redirect canonical lộ tác giả.
	 *
	 * @param string $redirect_url  URL đích.
	 * @param string $requested_url URL yêu cầu.
	 * @return string|false
	 */
	public function block_author_canonical( $redirect_url, $requested_url ) {
		if ( preg_match( '/\?author=\d+/i', $requested_url ) ) {
			return false;
		}
		return $redirect_url;
	}

	/**
	 * Tắt endpoint liệt kê user của REST API cho khách.
	 *
	 * @param array $endpoints Danh sách endpoint.
	 * @return array
	 */
	public function disable_rest_user_endpoints( $endpoints ) {
		if ( is_user_logged_in() ) {
			return $endpoints; // Người đã đăng nhập vẫn dùng bình thường (admin, Gutenberg...).
		}
		if ( isset( $endpoints['/wp/v2/users'] ) ) {
			unset( $endpoints['/wp/v2/users'] );
		}
		if ( isset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] ) ) {
			unset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
		}
		return $endpoints;
	}

	/**
	 * Gỡ sitemap người dùng.
	 *
	 * @param WP_Sitemaps_Provider|false $provider Provider.
	 * @param string                     $name     Tên.
	 * @return WP_Sitemaps_Provider|false
	 */
	public function drop_users_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Gỡ tên & link tác giả khỏi dữ liệu oEmbed.
	 *
	 * @param array $data Dữ liệu.
	 * @return array
	 */
	public function strip_oembed_author( $data ) {
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}

	/**
	 * Gộp các lỗi "sai username / sai email / sai mật khẩu" thành một thông báo.
	 *
	 * @param mixed $user User/WP_Error/null.
	 * @return mixed
	 */
	public function generic_login_error( $user ) {
		if ( ! is_wp_error( $user ) ) {
			return $user;
		}
		$codes = array( 'invalid_username', 'invalid_email', 'incorrect_password' );
		if ( array_intersect( $user->get_error_codes(), $codes ) ) {
			return new WP_Error(
				'mt_sec_invalid_login',
				__( '<strong>Lỗi:</strong> Tên đăng nhập hoặc mật khẩu không đúng.', 'mt-security' )
			);
		}
		return $user;
	}

	/**
	 * Quên mật khẩu với tài khoản không tồn tại: chuyển về trang "đã gửi email" như bình thường.
	 *
	 * @param WP_Error      $errors    Lỗi.
	 * @param WP_User|false $user_data User tìm được.
	 */
	public function hide_lostpassword_miss( $errors, $user_data = false ) {
		if ( $user_data || is_admin() || ! isset( $_POST['user_login'] ) || ! is_wp_error( $errors ) ) {
			return;
		}
		// Chỉ còn lỗi "không có tài khoản" (hoặc chưa có lỗi) -> giả như đã gửi.
		if ( array_diff( $errors->get_error_codes(), array( 'invalid_email', 'invalidcombo' ) ) ) {
			return;
		}
		wp_safe_redirect( add_query_arg( 'checkemail', 'confirm', wp_login_url() ) );
		exit;
	}
}
