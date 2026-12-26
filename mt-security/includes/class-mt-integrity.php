<?php
/**
 * Chống mã độc & cài cắm (Integrity Guard).
 *
 * Dựa trên các chiến dịch hack WordPress 2025–2026:
 *  - Lỗ hổng upload file tùy ý (Ninja Forms File Upload, WPvivid, Bricksforge...) -> webshell PHP trong uploads.
 *  - Lỗ hổng cài plugin tùy ý / leo thang đặc quyền (Kirki, LiteSpeed, WPGraphQL...) -> tạo admin, cài plugin độc.
 *  - Backdoor giấu trong mu-plugins / drop-in, plugin giả tự ẩn khỏi trang Plugins.
 *  - Sửa siteurl/home để chuyển hướng, đổi default_role thành administrator để tự đăng ký làm admin.
 *  - Sửa file core / file plugin (bản "cập nhật" bị chèn mã).
 *
 * Mọi thứ nặng (quét file, gọi checksum) chỉ chạy trong cron hằng ngày hoặc khi admin bấm "Quét ngay".
 *
 * @package MT_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MT_Sec_Integrity {

	const LOG_OPTION      = 'mt_sec_activity_log';
	const REPORT_OPTION   = 'mt_sec_scan_report';
	const FILES_BASELINE  = 'mt_sec_file_baseline';
	const CRON_HOOK       = 'mt_sec_daily_scan';

	/**
	 * Option quan trọng: kẻ lạ (không phải admin đã duyệt) không được sửa.
	 */
	const CRITICAL_OPTIONS = array(
		'siteurl', 'home', 'admin_email', 'default_role', 'users_can_register', 'active_plugins', 'template', 'stylesheet',
		// Chính cấu hình MT Security: admin lạ không được tự tắt bảo vệ hay tự duyệt mình.
		'mt_security_settings', 'mt_sec_authorized_admins', 'mt_sec_file_baseline',
	);

	/**
	 * Quyền cài cắm code: chỉ admin đã duyệt mới có.
	 */
	/*
	 * activate_plugins được GIỮ để admin chưa duyệt vẫn vào trang Plugins và cập nhật
	 * plugin đã cài; thao tác bật/tắt/xóa bị chặn riêng trong gate_plugin_actions().
	 */
	const CODE_CAPS = array(
		'install_plugins', 'upload_plugins', 'delete_plugins', 'edit_plugins',
		'install_themes', 'upload_themes', 'switch_themes', 'delete_themes', 'edit_themes',
		'promote_users', 'create_users', 'edit_users', 'delete_users', 'remove_users', 'unfiltered_upload',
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
		require_once MT_SEC_DIR . 'includes/class-mt-user-guard.php';
	}

	/**
	 * Bộ quét (chỉ nạp khi cần, không nạp ở trang ngoài).
	 *
	 * @param array $settings Cấu hình.
	 * @return MT_Sec_Scanner
	 */
	private static function scanner( $settings ) {
		require_once MT_SEC_DIR . 'includes/class-mt-scanner.php';
		return new MT_Sec_Scanner( $settings );
	}

	/**
	 * Chạy module.
	 */
	public function run() {
		// ----- Khóa quyền cài plugin/theme cho admin chưa duyệt -----
		if ( ! empty( $this->s['lock_installs'] ) ) {
			add_filter( 'user_has_cap', array( $this, 'filter_caps' ), 9999, 4 );
			// Admin chưa duyệt: vẫn vào trang Plugins & CẬP NHẬT được plugin đã cài,
			// nhưng không bật/tắt/xóa plugin (bật plugin = chạy code của nó).
			add_action( 'load-plugins.php', array( $this, 'gate_plugin_actions' ), 0 );
			add_action( 'load-update.php', array( $this, 'gate_plugin_actions' ), 0 );
			add_filter( 'rest_pre_dispatch', array( $this, 'gate_rest_plugins' ), 10, 3 );
			add_filter( 'plugin_action_links', array( $this, 'hide_plugin_links' ), 9999 );
			add_filter( 'network_admin_plugin_action_links', array( $this, 'hide_plugin_links' ), 9999 );
			add_filter( 'bulk_actions-plugins', array( $this, 'hide_bulk_actions' ), 9999 );
		}

		// ----- Khóa option quan trọng trước kẻ lạ -----
		if ( ! empty( $this->s['lock_critical_options'] ) ) {
			// Hook chung (không theo từng tên) vì tên option viết hoa/có dấu vẫn trúng cùng dòng trong DB.
			add_filter( 'pre_update_option', array( $this, 'guard_update' ), 1, 3 );
			add_action( 'delete_option', array( $this, 'guard_delete' ), 1 );
			// Nếu DB đã bị sửa thẳng default_role = vai trò có quyền quản trị -> ép về subscriber.
			add_filter( 'option_default_role', array( $this, 'safe_default_role' ), 9999 );
		}

		// ----- Nhật ký cài/cập nhật/kích hoạt plugin & theme -----
		add_action( 'upgrader_process_complete', array( $this, 'on_upgrade' ), 10, 2 );
		// Cho phép quy trình CẬP NHẬT plugin đã cài (tắt tạm -> thay file -> bật lại) chạy trọn vẹn.
		add_filter( 'upgrader_pre_install', array( $this, 'open_update_window' ), 9, 2 );
		add_action( 'activated_plugin', array( $this, 'on_activate' ), 10, 1 );
		add_action( 'deactivated_plugin', array( $this, 'on_deactivate' ), 10, 1 );
		add_action( 'switch_theme', array( $this, 'on_switch_theme' ), 10, 1 );

		// ----- Quét định kỳ -----
		add_action( self::CRON_HOOK, array( $this, 'cron_scan' ) );

		if ( is_admin() ) {
			add_action( 'admin_init', array( $this, 'admin_maintenance' ) );
			add_action( 'admin_post_mt_sec_scan', array( $this, 'handle_scan_now' ) );
			add_action( 'admin_post_mt_sec_accept_files', array( $this, 'handle_accept_files' ) );
			add_action( 'admin_notices', array( $this, 'scan_notice' ) );
		}
	}

	/* =====================================================================
	 * Ngữ cảnh tin cậy
	 * ===================================================================== */

	/**
	 * Option mà trang quản lý hosting được sửa => thao tác tương ứng. Không có cấu hình
	 * MT Security, vai trò mặc định, email quản trị.
	 */
	const HOST_OPTIONS = array(
		'active_plugins' => 'plugin',
		'siteurl'        => 'sync_url',
		'home'           => 'sync_url',
	);

	/**
	 * Thao tác của trang quản lý hosting trong request này, '' nếu không có mã tạm hợp lệ.
	 *
	 * Máy chủ (root) ghi file .mtm-token NGOÀI thư mục web, chứa sha256(mã)|hạn dùng, và xóa
	 * ngay khi xong việc. Khách không đọc/ghi được file này nên không giả được mã.
	 *
	 * @return string
	 */
	public static function host_action() {
		static $action = null;
		if ( null !== $action ) {
			return $action;
		}
		$action = '';
		$token  = isset( $_GET['_mtm_token'] ) ? $_GET['_mtm_token'] : ''; // phpcs:ignore
		$want   = isset( $_GET['_mtm_action'] ) ? $_GET['_mtm_action'] : ''; // phpcs:ignore
		if ( ! is_string( $token ) || ! is_string( $want ) || ! preg_match( '/^[a-f0-9]{64}$/D', $token ) ) {
			return $action;
		}
		$file = dirname( rtrim( ABSPATH, '/\\' ) ) . '/.mtm-token';
		if ( is_link( $file ) || ! is_file( $file ) || ! is_readable( $file ) ) {
			return $action;
		}
		$parts = explode( '|', trim( (string) file_get_contents( $file ) ) ); // phpcs:ignore
		if ( 2 === count( $parts ) && preg_match( '/^[a-f0-9]{64}$/D', $parts[0] ) && ctype_digit( $parts[1] )
			&& (int) $parts[1] >= time() && (int) $parts[1] <= time() + HOUR_IN_SECONDS
			&& hash_equals( $parts[0], hash( 'sha256', $token ) ) ) {
			$action = $want;
		}
		return $action;
	}

	/**
	 * Request hiện tại có do người/tiến trình tin cậy thực hiện không.
	 * Tin cậy: WP-CLI, cron, admin đã duyệt, hoặc chưa có baseline (không thể phân biệt).
	 *
	 * @return bool
	 */
	public static function trusted_context() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'DOING_CRON' ) && DOING_CRON ) || ( defined( 'WP_INSTALLING' ) && WP_INSTALLING ) || ( defined( 'RELOCATE' ) && RELOCATE ) ) {
			return true;
		}
		if ( ! MT_Sec_User_Guard::has_baseline() ) {
			return true;
		}
		if ( ! function_exists( 'get_current_user_id' ) ) {
			return true; // Quá sớm (trước pluggable) – không thể xác định, không chặn để tránh vỡ site.
		}
		return MT_Sec_User_Guard::is_authorized( get_current_user_id() );
	}

	/**
	 * Gỡ quyền cài cắm code khỏi admin chưa được duyệt.
	 *
	 * @param array   $allcaps Quyền.
	 * @param array   $caps    Quyền cần.
	 * @param array   $args    Tham số.
	 * @param WP_User $user    User.
	 * @return array
	 */
	public function filter_caps( $allcaps, $caps, $args, $user ) {
		if ( empty( $allcaps['install_plugins'] ) && empty( $allcaps['activate_plugins'] ) && empty( $allcaps['promote_users'] ) && empty( $allcaps['switch_themes'] ) ) {
			return $allcaps; // User thường -> không cần xét (đường nhanh).
		}
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ! MT_Sec_User_Guard::has_baseline() ) {
			return $allcaps;
		}
		if ( is_multisite() && ! empty( $user->ID ) && in_array( $user->user_login, (array) get_super_admins(), true ) ) {
			return $allcaps;
		}
		if ( ! empty( $user->ID ) && MT_Sec_User_Guard::is_authorized( $user->ID ) ) {
			return $allcaps;
		}
		foreach ( self::CODE_CAPS as $cap ) {
			$allcaps[ $cap ] = false;
		}
		return $allcaps;
	}

	/**
	 * User hiện tại có bị khóa thao tác cài cắm code không (admin chưa duyệt).
	 *
	 * @return bool
	 */
	private function is_locked_user() {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ! MT_Sec_User_Guard::has_baseline() || ! is_user_logged_in() ) {
			return false;
		}
		if ( is_multisite() && is_super_admin() ) {
			return false;
		}
		return ! MT_Sec_User_Guard::is_authorized( get_current_user_id() );
	}

	/**
	 * Chặn bật / tắt / xóa plugin với admin chưa duyệt (trước khi WP nạp code plugin).
	 * Cập nhật plugin (upgrade-plugin, update-selected) và bật/tắt tự động cập nhật vẫn cho phép.
	 */
	public function gate_plugin_actions() {
		if ( ! $this->is_locked_user() ) {
			return;
		}
		global $pagenow;
		$actions = array();
		foreach ( array( 'action', 'action2' ) as $k ) {
			if ( isset( $_REQUEST[ $k ] ) && is_string( $_REQUEST[ $k ] ) ) { // phpcs:ignore
				$actions[] = sanitize_key( $_REQUEST[ $k ] ); // phpcs:ignore
			}
		}
		$blocked = array( 'activate', 'activate-selected', 'deactivate', 'deactivate-selected', 'delete-selected', 'error_scrape', 'resume' );

		if ( 'update.php' === $pagenow ) {
			// Chỉ cho "bật lại" đúng plugin vừa được chính user này cập nhật.
			if ( in_array( 'activate-plugin', $actions, true ) ) {
				$plugin = isset( $_GET['plugin'] ) ? sanitize_text_field( wp_unslash( $_GET['plugin'] ) ) : ''; // phpcs:ignore
				if ( get_transient( 'mt_sec_reactivate_' . md5( get_current_user_id() . '|' . $plugin ) ) ) {
					return;
				}
				// Trang kết quả sau khi bật lại (WP tự chuyển hướng tới &success=1 / &failure=1):
				// không bật thêm gì — chỉ cho qua khi plugin đó vốn đã đang chạy.
				if ( ( isset( $_GET['success'] ) || isset( $_GET['failure'] ) ) && function_exists( 'is_plugin_active' ) && is_plugin_active( $plugin ) ) { // phpcs:ignore
					return;
				}
				$blocked = array( 'activate-plugin' );
			} else {
				return;
			}
		}

		if ( array_intersect( $actions, $blocked ) ) {
			$this->log( 'action_blocked', implode( ',', $actions ) . ( isset( $_REQUEST['plugin'] ) && is_string( $_REQUEST['plugin'] ) ? ' ' . sanitize_text_field( wp_unslash( $_REQUEST['plugin'] ) ) : '' ), true ); // phpcs:ignore
			wp_die(
				esc_html__( 'MT Security: tài khoản của bạn chưa được duyệt là quản trị viên tin cậy nên chỉ được CẬP NHẬT plugin, không được bật/tắt/xóa plugin. Nhờ quản trị viên chính duyệt tài khoản trong MT Security.', 'mt-security' ),
				esc_html__( 'Không được phép', 'mt-security' ),
				array( 'response' => 403, 'back_link' => true )
			);
		}
	}

	/**
	 * Chặn bật/tắt/xóa plugin qua REST API (/wp/v2/plugins) với admin chưa duyệt.
	 *
	 * @param mixed           $result  Kết quả.
	 * @param WP_REST_Server  $server  Server.
	 * @param WP_REST_Request $request Request.
	 * @return mixed
	 */
	public function gate_rest_plugins( $result, $server, $request ) {
		if ( null !== $result || 'GET' === $request->get_method() || 0 !== stripos( $request->get_route(), '/wp/v2/plugins' ) ) {
			return $result;
		}
		if ( $this->is_locked_user() ) {
			return new WP_Error( 'mt_sec_plugin_locked', __( 'Chỉ quản trị viên đã duyệt mới bật/tắt/xóa được plugin.', 'mt-security' ), array( 'status' => 403 ) );
		}
		return $result;
	}

	/**
	 * Ẩn link Kích hoạt / Tắt / Xóa với admin chưa duyệt (vẫn giữ link cập nhật).
	 *
	 * @param array $links Links.
	 * @return array
	 */
	public function hide_plugin_links( $links ) {
		if ( $this->is_locked_user() ) {
			unset( $links['activate'], $links['deactivate'], $links['delete'], $links['network_activate'], $links['network_deactivate'] );
		}
		return $links;
	}

	/**
	 * Ẩn thao tác hàng loạt bật/tắt/xóa với admin chưa duyệt (giữ "Cập nhật").
	 *
	 * @param array $actions Thao tác.
	 * @return array
	 */
	public function hide_bulk_actions( $actions ) {
		if ( $this->is_locked_user() ) {
			unset( $actions['activate-selected'], $actions['deactivate-selected'], $actions['delete-selected'], $actions['network-activate-selected'], $actions['network-deactivate-selected'] );
		}
		return $actions;
	}

	/**
	 * Lọc mọi lần ghi option, chỉ xét các option quan trọng.
	 *
	 * @param mixed  $value     Giá trị mới.
	 * @param string $option    Tên option.
	 * @param mixed  $old_value Giá trị cũ.
	 * @return mixed
	 */
	public function guard_update( $value, $option, $old_value ) {
		$name = MT_Security::norm_key( $option );
		if ( in_array( $name, self::CRITICAL_OPTIONS, true ) ) {
			return $this->guard_option( $value, $old_value, $name );
		}
		return self::roles_option() === $name ? $this->guard_roles( $value, $old_value ) : $value;
	}

	/**
	 * Tên option chứa bảng vai trò & quyền.
	 *
	 * @return string
	 */
	private static function roles_option() {
		global $wpdb;
		return strtolower( $wpdb->prefix ) . 'user_roles';
	}

	/**
	 * Người lạ không được thêm quyền quản trị cho vai trò khác (vd biến mọi Subscriber thành admin).
	 * Chỉ gỡ đúng các quyền nguy hiểm vừa thêm, phần còn lại vẫn lưu để plugin khác nâng cấp bình thường.
	 *
	 * @param mixed $value     Bảng vai trò mới.
	 * @param mixed $old_value Bảng vai trò cũ.
	 * @return mixed
	 */
	private function guard_roles( $value, $old_value ) {
		if ( $value === $old_value || ! is_array( $old_value ) || self::trusted_context() || 'plugin' === self::host_action() ) {
			return $value;
		}
		if ( ! is_array( $value ) || empty( $value['administrator'] ) ) {
			$this->log( 'option_blocked', 'user_roles', true );
			return $old_value;
		}
		$blocked = array();
		foreach ( $value as $role => $def ) {
			if ( 'administrator' === $role || empty( $def['capabilities'] ) || ! is_array( $def['capabilities'] ) ) {
				continue;
			}
			foreach ( MT_Sec_User_Guard::ADMIN_CAPS as $cap ) {
				if ( ! empty( $def['capabilities'][ $cap ] ) && empty( $old_value[ $role ]['capabilities'][ $cap ] ) ) {
					unset( $value[ $role ]['capabilities'][ $cap ] );
					$blocked[] = $role . ' + ' . $cap;
				}
			}
		}
		if ( $blocked ) {
			$this->log( 'option_blocked', 'user_roles: ' . self::short( $blocked ), true );
		}
		return $value;
	}

	/**
	 * Người lạ không được xóa option quan trọng (vd xóa danh sách admin đã duyệt để lập lại từ đầu).
	 *
	 * @param string $option Tên option.
	 */
	public function guard_delete( $option ) {
		$name = MT_Security::norm_key( $option );
		if ( ( ! in_array( $name, self::CRITICAL_OPTIONS, true ) && self::roles_option() !== $name ) || self::trusted_context() || 'plugin' === self::host_action() ) {
			return;
		}
		$this->log( 'option_blocked', sprintf( __( 'xóa %s', 'mt-security' ), $name ), true );
		wp_die( '403 Forbidden', '', array( 'response' => 403 ) );
	}

	/**
	 * Chặn kẻ lạ sửa option quan trọng (giữ giá trị cũ).
	 *
	 * @param mixed  $value     Giá trị mới.
	 * @param mixed  $old_value Giá trị cũ.
	 * @param string $option    Tên option.
	 * @return mixed
	 */
	public function guard_option( $value, $old_value, $option ) {
		if ( $value === $old_value ) {
			return $value;
		}

		// Lệnh từ trang quản lý hosting (shopweb) có mã tạm hợp lệ: chỉ đúng option của việc đó.
		if ( isset( self::HOST_OPTIONS[ $option ] ) && self::host_action() === self::HOST_OPTIONS[ $option ] ) {
			if ( 'active_plugins' !== $option ) {
				$this->log( 'option_changed', sprintf( '%s: %s → %s', $option, self::short( $old_value ), self::short( $value ) ), true );
			}
			return $value;
		}

		// default_role không bao giờ được là vai trò có quyền quản trị — chỉ admin đã duyệt
		// (thao tác tay trong Cài đặt) hoặc WP-CLI mới được đặt; cron/khách/admin lạ đều bị chặn.
		$by_owner = ( defined( 'WP_CLI' ) && WP_CLI )
			|| ( function_exists( 'get_current_user_id' ) && MT_Sec_User_Guard::is_authorized( get_current_user_id() ) );
		if ( 'default_role' === $option && self::is_privileged_role( $value ) && ! $by_owner ) {
			$this->log( 'option_blocked', sprintf( 'default_role → %s', is_scalar( $value ) ? $value : '?' ), true );
			return $old_value;
		}

		if ( 'active_plugins' === $option && $this->is_update_toggle( $value, $old_value ) ) {
			return $value; // Tắt/bật lại đúng plugin đang được cập nhật -> hợp lệ.
		}

		if ( self::trusted_context() ) {
			if ( in_array( $option, array( 'siteurl', 'home', 'admin_email' ), true ) ) {
				$this->log( 'option_changed', sprintf( '%s: %s → %s', $option, self::short( $old_value ), self::short( $value ) ), true );
			}
			return $value;
		}

		$detail = 0 === strpos( $option, 'mt_sec' ) ? $option : sprintf( '%s: %s → %s', $option, self::short( $old_value ), self::short( $value ) );
		$this->log( 'option_blocked', $detail, true );
		return $old_value;
	}

	/**
	 * Plugin đang được cập nhật trong request này (được phép tắt tạm).
	 *
	 * @var string[]
	 */
	private $updating = array();

	/**
	 * Trước khi WordPress thay file của plugin đã cài: ghi nhận để cho phép
	 * tắt tạm plugin đó, và bật lại nó sau cập nhật (iframe "Kích hoạt lại").
	 * Chỉ áp dụng cho plugin ĐÃ CÀI và đang bật, với user có quyền update_plugins.
	 *
	 * @param bool|WP_Error $response Phản hồi.
	 * @param array         $extra    Thông tin (plugin).
	 * @return bool|WP_Error
	 */
	public function open_update_window( $response, $extra ) {
		if ( is_wp_error( $response ) || empty( $extra['plugin'] ) || ! is_string( $extra['plugin'] ) ) {
			return $response;
		}
		$plugin = $extra['plugin'];
		if ( ! current_user_can( 'update_plugins' ) || ! file_exists( WP_PLUGIN_DIR . '/' . $plugin ) ) {
			return $response;
		}
		if ( ! function_exists( 'is_plugin_active' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( is_plugin_active( $plugin ) ) {
			$this->updating[ $plugin ] = true;
			// Vé bật lại: 1 lần, gắn với user, hết hạn sau 1 giờ.
			set_transient( 'mt_sec_reactivate_' . md5( get_current_user_id() . '|' . $plugin ), 1, HOUR_IN_SECONDS );
		}
		return $response;
	}

	/**
	 * Thay đổi active_plugins có phải chỉ là tắt tạm / bật lại plugin đang cập nhật không.
	 *
	 * @param mixed $value     Mới.
	 * @param mixed $old_value Cũ.
	 * @return bool
	 */
	private function is_update_toggle( $value, $old_value ) {
		if ( ! is_array( $value ) || ! is_array( $old_value ) || ! function_exists( 'get_current_user_id' ) ) {
			return false;
		}
		$added   = array_values( array_diff( $value, $old_value ) );
		$removed = array_values( array_diff( $old_value, $value ) );

		// Tắt tạm đúng 1 plugin đang được cập nhật trong request này.
		if ( empty( $added ) && 1 === count( $removed ) && isset( $this->updating[ $removed[0] ] ) ) {
			return true;
		}
		// Bật lại đúng 1 plugin vừa cập nhật, bằng vé của chính user đó.
		if ( empty( $removed ) && 1 === count( $added ) && is_string( $added[0] ) ) {
			$key = 'mt_sec_reactivate_' . md5( get_current_user_id() . '|' . $added[0] );
			if ( get_transient( $key ) && current_user_can( 'update_plugins' ) ) {
				delete_transient( $key );
				return true;
			}
		}
		return false;
	}

	/**
	 * Ép default_role an toàn nếu DB đã bị sửa thẳng.
	 *
	 * @param string $role Vai trò.
	 * @return string
	 */
	public function safe_default_role( $role ) {
		if ( 'administrator' === $role || ( did_action( 'init' ) && self::is_privileged_role( $role, true ) ) ) {
			return 'subscriber';
		}
		return $role;
	}

	/**
	 * Vai trò có quyền quản trị/cài code không.
	 *
	 * @param mixed $role   Slug vai trò.
	 * @param bool  $strict Chỉ tính quyền quản trị site (không tính editor).
	 * @return bool
	 */
	public static function is_privileged_role( $role, $strict = false ) {
		if ( ! is_string( $role ) ) {
			return false;
		}
		if ( 'administrator' === $role ) {
			return true;
		}
		$obj = function_exists( 'get_role' ) ? get_role( $role ) : null;
		if ( ! $obj ) {
			return false;
		}
		$danger = array( 'manage_options', 'install_plugins', 'activate_plugins', 'edit_users', 'promote_users', 'create_users', 'unfiltered_upload' );
		if ( ! $strict ) {
			$danger[] = 'edit_others_posts';
			$danger[] = 'unfiltered_html';
		}
		foreach ( $danger as $cap ) {
			if ( $obj->has_cap( $cap ) ) {
				return true;
			}
		}
		return false;
	}

	/* =====================================================================
	 * Nhật ký & cảnh báo
	 * ===================================================================== */

	/**
	 * Ghi nhật ký (tối đa 100 dòng) và gửi email nếu cần.
	 *
	 * @param string $event  Mã sự kiện.
	 * @param string $detail Chi tiết.
	 * @param bool   $email  Gửi email cảnh báo.
	 */
	public function log( $event, $detail, $email = false ) {
		$actor = function_exists( 'wp_get_current_user' ) && is_user_logged_in() ? wp_get_current_user()->user_login : '';
		if ( '' === $actor ) {
			$actor = '' !== self::host_action() ? 'shopweb' : ( ( defined( 'WP_CLI' ) && WP_CLI ) ? 'WP-CLI' : ( ( defined( 'DOING_CRON' ) && DOING_CRON ) ? 'cron' : __( '(khách / không đăng nhập)', 'mt-security' ) ) );
		}
		$ip = MT_Security::get_ip( ! empty( $this->s['fw_trust_proxy'] ) );

		// Chống spam log/email khi bị tấn công dồn dập: cùng sự kiện + chi tiết chỉ ghi 1 lần / 30 phút.
		$dedupe = 'mt_sec_ev_' . md5( $event . '|' . $detail . '|' . $actor . '|' . $ip );
		if ( get_transient( $dedupe ) ) {
			return;
		}
		set_transient( $dedupe, 1, 30 * MINUTE_IN_SECONDS );

		$log = get_option( self::LOG_OPTION, array() );
		$log = is_array( $log ) ? $log : array();
		array_unshift(
			$log,
			array(
				't'      => time(),
				'event'  => $event,
				'detail' => $detail,
				'actor'  => $actor,
				'ip'     => $ip,
			)
		);
		update_option( self::LOG_OPTION, array_slice( $log, 0, 100 ), false );

		if ( $email ) {
			$labels = self::event_labels();
			$label  = isset( $labels[ $event ] ) ? $labels[ $event ] : $event;
			MT_Security::alert_mail(
				$this->s,
				sprintf( __( 'CẢNH BÁO: %s', 'mt-security' ), $label ),
				array(
					$label,
					'',
					sprintf( __( 'Chi tiết:  %s', 'mt-security' ), $detail ),
					sprintf( __( 'Người làm: %s', 'mt-security' ), $actor ),
					sprintf( __( 'IP:        %s', 'mt-security' ), $ip ),
					sprintf( __( 'Thời gian: %s', 'mt-security' ), wp_date( 'd/m/Y H:i:s' ) ),
					'',
					__( 'Nếu KHÔNG phải bạn làm, website có thể đã bị xâm nhập. Kiểm tra ngay:', 'mt-security' ),
					admin_url( 'admin.php?page=mt-security#integrity' ),
				)
			);
		}
	}

	/**
	 * Ghi nhật ký từ module khác (không cần giữ instance).
	 *
	 * @param string $event  Mã sự kiện.
	 * @param string $detail Chi tiết.
	 * @param bool   $email  Gửi email cảnh báo.
	 */
	public static function record( $event, $detail, $email = false ) {
		( new self( mt_security()->get_settings() ) )->log( $event, $detail, $email );
	}

	/**
	 * Nhãn sự kiện.
	 *
	 * @return array
	 */
	public static function event_labels() {
		return array(
			'plugin_installed' => __( 'Plugin mới được cài', 'mt-security' ),
			'plugin_updated'   => __( 'Plugin được cập nhật', 'mt-security' ),
			'theme_installed'  => __( 'Theme mới được cài', 'mt-security' ),
			'theme_updated'    => __( 'Theme được cập nhật', 'mt-security' ),
			'core_updated'     => __( 'WordPress được cập nhật', 'mt-security' ),
			'plugin_activated' => __( 'Plugin được kích hoạt', 'mt-security' ),
			'plugin_reactivated' => __( 'Plugin được bật lại sau cập nhật', 'mt-security' ),
			'plugin_deactivated' => __( 'Plugin bị tắt', 'mt-security' ),
			'theme_switched'   => __( 'Đổi theme', 'mt-security' ),
			'option_changed'   => __( 'Cấu hình quan trọng bị thay đổi', 'mt-security' ),
			'option_blocked'   => __( 'ĐÃ CHẶN thay đổi cấu hình quan trọng', 'mt-security' ),
			'action_blocked'   => __( 'ĐÃ CHẶN bật/tắt/xóa plugin bởi admin chưa duyệt', 'mt-security' ),
			'admin_blocked'    => __( 'ĐÃ CHẶN tạo/nâng quyền admin trái phép', 'mt-security' ),
			'takeover_blocked' => __( 'ĐÃ CHẶN đổi email/mật khẩu quản trị viên bởi người lạ', 'mt-security' ),
			'admin_password'   => __( 'Mật khẩu quản trị viên vừa được đặt lại', 'mt-security' ),
			'scan_issues'      => __( 'Quét phát hiện dấu hiệu mã độc', 'mt-security' ),
			'2fa_enabled'      => __( 'Admin bật / đổi khóa 2FA của tài khoản', 'mt-security' ),
			'2fa_disabled'     => __( 'Admin TẮT 2FA của tài khoản', 'mt-security' ),
			'2fa_blocked'      => __( 'Nhập sai mã 2FA nhiều lần (mật khẩu đã đúng) — nên đổi mật khẩu', 'mt-security' ),
			'2fa_backup'       => __( 'Admin tạo lại mã dự phòng 2FA', 'mt-security' ),
			'update_rejected'  => __( 'ĐÃ HỦY cập nhật MT Security: gói không khớp SHA-256', 'mt-security' ),
			'account_locked'   => __( 'Tạm khóa đăng nhập tài khoản (bị dò mật khẩu từ nhiều IP)', 'mt-security' ),
		);
	}

	/**
	 * Rút gọn giá trị để ghi log.
	 *
	 * @param mixed $v Giá trị.
	 * @return string
	 */
	private static function short( $v ) {
		if ( is_array( $v ) ) {
			$v = implode( ', ', array_map( 'strval', array_filter( $v, 'is_scalar' ) ) );
		}
		$v = (string) ( is_scalar( $v ) ? $v : '' );
		return strlen( $v ) > 200 ? substr( $v, 0, 200 ) . '…' : $v;
	}

	/**
	 * Sau khi cài/cập nhật plugin/theme/core.
	 *
	 * @param WP_Upgrader $upgrader Upgrader.
	 * @param array       $extra    Thông tin.
	 */
	public function on_upgrade( $upgrader, $extra ) {
		$type   = isset( $extra['type'] ) ? $extra['type'] : '';
		$action = isset( $extra['action'] ) ? $extra['action'] : '';
		if ( ! in_array( $type, array( 'plugin', 'theme', 'core' ), true ) ) {
			return;
		}
		if ( 'core' === $type ) {
			$this->log( 'core_updated', get_bloginfo( 'version' ) );
			return;
		}

		$items = array();
		if ( 'install' === $action ) {
			if ( 'plugin' === $type && is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ) {
				$items[] = (string) $upgrader->plugin_info();
			} elseif ( is_object( $upgrader ) && ! empty( $upgrader->result['destination_name'] ) ) {
				$items[] = $upgrader->result['destination_name'];
			}
		} else {
			$key   = 'plugin' === $type ? 'plugins' : 'themes';
			$items = isset( $extra[ $key ] ) ? (array) $extra[ $key ] : ( isset( $extra[ $type ] ) ? (array) $extra[ $type ] : array() );
		}
		$detail = implode( ', ', array_filter( $items ) );

		// "Thay thế bản hiện tại bằng bản tải lên" (cập nhật plugin trả phí bằng file zip) là CẬP NHẬT, không phải cài mới.
		$overwrite = is_object( $upgrader ) && isset( $upgrader->skin->overwrite ) ? (string) $upgrader->skin->overwrite : '';
		$is_new    = 'install' === $action && ! in_array( $overwrite, array( 'update-plugin', 'downgrade-plugin', 'update-theme', 'downgrade-theme' ), true );
		$event     = $type . ( $is_new ? '_installed' : '_updated' );

		// Cài mới -> luôn email; cập nhật -> chỉ ghi log (tránh spam khi auto-update).
		$this->log( $event, '' !== $detail ? $detail : '?', $is_new );

		// Plugin cache/object-cache thường ghi lại drop-in (advanced-cache.php, object-cache.php...)
		// sau khi cập nhật -> tự chấp nhận thay đổi drop-in trong 1 giờ tới để không báo động nhầm.
		update_option( 'mt_sec_dropin_window', time() + HOUR_IN_SECONDS, false );

		// File vừa thay đổi -> nhắc quét lại sau ít phút để so checksum bản mới.
		if ( ! empty( $this->s['scan_daily'] ) && ! wp_next_scheduled( self::CRON_HOOK, array( 'after_upgrade' ) ) ) {
			wp_schedule_single_event( time() + 15 * MINUTE_IN_SECONDS, self::CRON_HOOK, array( 'after_upgrade' ) );
		}
	}

	/**
	 * Plugin được kích hoạt.
	 *
	 * @param string $plugin Plugin file.
	 */
	public function on_activate( $plugin ) {
		global $pagenow;
		// Bật lại tự động sau khi cập nhật (update.php?action=activate-plugin) -> chỉ ghi log, không email.
		$reactivate = 'update.php' === $pagenow && isset( $_GET['action'] ) && 'activate-plugin' === $_GET['action']; // phpcs:ignore
		$this->log( $reactivate ? 'plugin_reactivated' : 'plugin_activated', $plugin, ! $reactivate );
	}

	/**
	 * Plugin bị tắt (hacker hay tắt plugin bảo mật trước).
	 *
	 * @param string $plugin Plugin file.
	 */
	public function on_deactivate( $plugin ) {
		$this->log( 'plugin_deactivated', $plugin, MT_SEC_BASENAME === $plugin );
	}

	/**
	 * Đổi theme.
	 *
	 * @param string $name Tên theme mới.
	 */
	public function on_switch_theme( $name ) {
		$this->log( 'theme_switched', $name, true );
	}

	/* =====================================================================
	 * Bảo trì trong admin
	 * ===================================================================== */

	/**
	 * Việc nhẹ trong admin: đảm bảo cron, .htaccess uploads, baseline admin.
	 * Chỉ chạy tối đa 1 lần / 12 giờ.
	 */
	public function admin_maintenance() {
		if ( get_transient( 'mt_sec_integrity_tick' ) ) {
			return;
		}
		set_transient( 'mt_sec_integrity_tick', 1, 12 * HOUR_IN_SECONDS );

		MT_Sec_User_Guard::seed_baseline();
		self::sync_schedule( $this->s );
		if ( ! empty( $this->s['protect_uploads'] ) ) {
			self::scanner( $this->s )->protect_uploads_dir();
		}
	}

	/**
	 * Bật/tắt lịch quét hằng ngày theo cấu hình.
	 *
	 * @param array $settings Cấu hình.
	 */
	public static function sync_schedule( $settings ) {
		$on = ! empty( $settings['integrity'] ) && ! empty( $settings['scan_daily'] );
		$ts = wp_next_scheduled( self::CRON_HOOK );
		if ( $on && ! $ts ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		} elseif ( ! $on && $ts ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		}
	}

	/* =====================================================================
	 * Quét toàn vẹn
	 * ===================================================================== */

	/**
	 * Cron: quét và email nếu có vấn đề MỚI.
	 *
	 * @param string $context Ngữ cảnh ('after_upgrade' khi vừa cài/cập nhật).
	 */
	public function cron_scan( $context = '' ) {
		$scanner = self::scanner( $this->s );
		$issues  = $scanner->issue_keys( $scanner->scan() );
		if ( ! $issues ) {
			return;
		}
		$sig = md5( wp_json_encode( $issues ) );
		if ( get_option( 'mt_sec_scan_mailed' ) === $sig ) {
			return; // Đã báo đúng danh sách này rồi.
		}
		update_option( 'mt_sec_scan_mailed', $sig, false );

		$lines = array( sprintf( __( 'Quét bảo mật phát hiện %d dấu hiệu bất thường:', 'mt-security' ), count( $issues ) ), '' );
		foreach ( $issues as $k ) {
			$lines[] = '- ' . $k;
			if ( count( $lines ) > 40 ) {
				$lines[] = '…';
				break;
			}
		}
		$lines[] = '';
		$lines[] = admin_url( 'admin.php?page=mt-security#integrity' );
		MT_Security::alert_mail( $this->s, __( 'CẢNH BÁO: Phát hiện dấu hiệu mã độc', 'mt-security' ), $lines );
	}

	/* =====================================================================
	 * Thao tác trong admin
	 * ===================================================================== */

	/**
	 * Admin đang thao tác có được phép không.
	 *
	 * @return bool
	 */
	private function can_operate() {
		return current_user_can( 'manage_options' ) && ( ! MT_Sec_User_Guard::has_baseline() || MT_Sec_User_Guard::is_authorized( get_current_user_id() ) );
	}

	/**
	 * Nút "Quét ngay".
	 */
	public function handle_scan_now() {
		if ( ! $this->can_operate() ) {
			wp_die( esc_html__( 'Bạn không có quyền.', 'mt-security' ), 403 );
		}
		check_admin_referer( 'mt_sec_scan' );
		self::scanner( $this->s )->scan();
		wp_safe_redirect( admin_url( 'admin.php?page=mt-security&mt_sec_scanned=1#integrity' ) );
		exit;
	}

	/**
	 * Nút "Chấp nhận hiện trạng file" (sau khi đã kiểm tra mu-plugins/drop-in là hợp lệ).
	 */
	public function handle_accept_files() {
		if ( ! $this->can_operate() ) {
			wp_die( esc_html__( 'Bạn không có quyền.', 'mt-security' ), 403 );
		}
		check_admin_referer( 'mt_sec_accept_files' );
		update_option( self::FILES_BASELINE, self::scanner( $this->s )->persistence_hashes(), false );
		$report = get_option( self::REPORT_OPTION, array() );
		if ( is_array( $report ) ) {
			$report['new_files']     = array();
			$report['changed_files'] = array();
			update_option( self::REPORT_OPTION, $report, false );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=mt-security#integrity' ) );
		exit;
	}

	/**
	 * Thông báo trên đầu admin khi lần quét gần nhất có vấn đề.
	 */
	public function scan_notice() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$n = count( self::scanner( $this->s )->issue_keys( get_option( self::REPORT_OPTION, array() ) ) );
		if ( $n ) {
			echo '<div class="notice notice-error"><p><strong>MT Security:</strong> ';
			printf( esc_html__( 'Lần quét gần nhất phát hiện %d dấu hiệu mã độc / file bị sửa. ', 'mt-security' ), (int) $n );
			echo '<a href="' . esc_url( admin_url( 'admin.php?page=mt-security#integrity' ) ) . '">' . esc_html__( 'Xem chi tiết', 'mt-security' ) . '</a></p></div>';
		}
		if ( ! empty( $this->s['lock_installs'] ) && MT_Sec_User_Guard::has_baseline() && ! MT_Sec_User_Guard::is_authorized( get_current_user_id() ) ) {
			echo '<div class="notice notice-warning"><p><strong>MT Security:</strong> ';
			esc_html_e( 'Tài khoản của bạn chưa được duyệt là quản trị viên tin cậy nên chỉ được CẬP NHẬT plugin/theme đã cài — không thể cài mới, bật/tắt/xóa plugin, đổi theme hay nâng quyền user. Nhờ quản trị viên chính duyệt trong MT Security → Danh sách tài khoản quản trị.', 'mt-security' );
			echo '</p></div>';
		}
	}
}
