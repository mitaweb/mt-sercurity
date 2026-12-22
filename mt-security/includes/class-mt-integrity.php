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
	const HTACCESS_MARKER = 'MT Security';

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
			foreach ( self::CRITICAL_OPTIONS as $opt ) {
				add_filter( 'pre_update_option_' . $opt, array( $this, 'guard_option' ), 1, 3 );
			}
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
		if ( null !== $result || 'GET' === $request->get_method() || 0 !== strpos( $request->get_route(), '/wp/v2/plugins' ) ) {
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
			$this->mail(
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
			'scan_issues'      => __( 'Quét phát hiện dấu hiệu mã độc', 'mt-security' ),
			'2fa_enabled'      => __( 'Admin bật / đổi khóa 2FA của tài khoản', 'mt-security' ),
			'2fa_disabled'     => __( 'Admin TẮT 2FA của tài khoản', 'mt-security' ),
			'2fa_blocked'      => __( 'Nhập sai mã 2FA nhiều lần (mật khẩu đã đúng) — nên đổi mật khẩu', 'mt-security' ),
			'2fa_backup'       => __( 'Admin tạo lại mã dự phòng 2FA', 'mt-security' ),
			'update_rejected'  => __( 'ĐÃ HỦY cập nhật MT Security: gói không khớp SHA-256', 'mt-security' ),
		);
	}

	/**
	 * Gửi email tới địa chỉ cảnh báo.
	 *
	 * @param string   $subject Tiêu đề.
	 * @param string[] $lines   Nội dung.
	 */
	public function mail( $subject, $lines ) {
		$to   = ! empty( $this->s['guard_alert_email'] ) ? $this->s['guard_alert_email'] : get_option( 'admin_email' );
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		wp_mail( $to, '[' . $site . '] ' . $subject, implode( "\n", $lines ) );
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
			self::protect_uploads_dir();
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

	/**
	 * Chặn thực thi PHP trong thư mục uploads (Apache / LiteSpeed).
	 * Không ghi đè .htaccess có sẵn – chỉ chèn khối của MT Security.
	 *
	 * @return bool
	 */
	public static function protect_uploads_dir() {
		$up = wp_upload_dir( null, false );
		if ( empty( $up['basedir'] ) || ! is_dir( $up['basedir'] ) ) {
			return false;
		}
		$file    = trailingslashit( $up['basedir'] ) . '.htaccess';
		$current = file_exists( $file ) ? (string) file_get_contents( $file ) : '';
		if ( false !== strpos( $current, '# BEGIN ' . self::HTACCESS_MARKER ) ) {
			return true;
		}
		$block = "# BEGIN " . self::HTACCESS_MARKER . "\n"
			. "# Chặn chạy file PHP trong uploads (chống webshell)\n"
			. "<FilesMatch \"\\.(?i:php[0-9]?|phtml|phar|pht|phps|cgi|pl|py|sh|shtml)$\">\n"
			. "  <IfModule mod_authz_core.c>\n    Require all denied\n  </IfModule>\n"
			. "  <IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n  </IfModule>\n"
			. "</FilesMatch>\n"
			. "<IfModule mod_php.c>\n  php_flag engine off\n</IfModule>\n"
			. "<IfModule mod_php7.c>\n  php_flag engine off\n</IfModule>\n"
			. "# END " . self::HTACCESS_MARKER . "\n";
		$new = '' === $current ? $block : rtrim( $current ) . "\n\n" . $block;
		return false !== @file_put_contents( $file, $new ); // phpcs:ignore
	}

	/**
	 * Gỡ khối .htaccess của MT Security trong uploads (khi gỡ plugin).
	 */
	public static function unprotect_uploads_dir() {
		$up = wp_upload_dir( null, false );
		if ( empty( $up['basedir'] ) ) {
			return;
		}
		$file = trailingslashit( $up['basedir'] ) . '.htaccess';
		if ( ! file_exists( $file ) ) {
			return;
		}
		$c   = (string) file_get_contents( $file );
		$new = preg_replace( '/\n*# BEGIN ' . preg_quote( self::HTACCESS_MARKER, '/' ) . '.*?# END ' . preg_quote( self::HTACCESS_MARKER, '/' ) . "\n?/s", "\n", $c );
		$new = trim( (string) $new );
		if ( '' === $new ) {
			@unlink( $file ); // phpcs:ignore
		} else {
			@file_put_contents( $file, $new . "\n" ); // phpcs:ignore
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
		$report = $this->scan();
		$issues = self::count_issues( $report );
		if ( ! $issues ) {
			return;
		}
		$sig = md5( wp_json_encode( self::issue_keys( $report ) ) );
		if ( get_option( 'mt_sec_scan_mailed' ) === $sig ) {
			return; // Đã báo đúng danh sách này rồi.
		}
		update_option( 'mt_sec_scan_mailed', $sig, false );

		$lines = array( sprintf( __( 'Quét bảo mật phát hiện %d dấu hiệu bất thường:', 'mt-security' ), $issues ), '' );
		foreach ( self::issue_keys( $report ) as $k ) {
			$lines[] = '- ' . $k;
			if ( count( $lines ) > 40 ) {
				$lines[] = '…';
				break;
			}
		}
		$lines[] = '';
		$lines[] = admin_url( 'admin.php?page=mt-security#integrity' );
		$this->mail( __( 'CẢNH BÁO: Phát hiện dấu hiệu mã độc', 'mt-security' ), $lines );
	}

	/**
	 * Thực hiện quét. Kết quả lưu vào option REPORT_OPTION.
	 *
	 * @return array
	 */
	public function scan() {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 300 ); // phpcs:ignore
		}
		$report = array(
			'time'            => time(),
			'core_modified'   => array(),
			'core_unknown'    => array(),
			'core_skipped'    => false,
			'plugin_modified' => array(),
			'plugin_unknown'  => array(),
			'plugin_nochecks' => array(),
			'hidden_plugins'  => array(),
			'new_files'       => array(),
			'changed_files'   => array(),
			'upload_php'      => array(),
			'bad_options'     => array(),
		);

		$this->scan_core( $report );
		if ( ! empty( $this->s['scan_plugins'] ) ) {
			$this->scan_plugins( $report );
		}
		$this->scan_hidden_plugins( $report );
		$this->scan_persistence_files( $report );
		$this->scan_uploads( $report );
		$this->scan_options( $report );

		update_option( self::REPORT_OPTION, $report, false );
		return $report;
	}

	/**
	 * So file core với checksum chính thức của WordPress.org.
	 *
	 * @param array $report Báo cáo.
	 */
	private function scan_core( &$report ) {
		global $wp_version, $wp_local_package;
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$locale = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
		$sums   = get_core_checksums( $wp_version, $locale );
		if ( ! is_array( $sums ) && 'en_US' !== $locale ) {
			$sums = get_core_checksums( $wp_version, 'en_US' );
		}
		if ( ! is_array( $sums ) || empty( $sums ) ) {
			$report['core_skipped'] = true;
			return;
		}

		foreach ( $sums as $file => $md5 ) {
			if ( 0 === strpos( $file, 'wp-content/' ) || in_array( $file, array( 'readme.html', 'license.txt', 'wp-config-sample.php' ), true ) ) {
				continue;
			}
			$path = ABSPATH . $file;
			if ( file_exists( $path ) && md5_file( $path ) !== $md5 ) {
				$report['core_modified'][] = $file;
			}
		}

		// File PHP lạ trong wp-admin, wp-includes và thư mục gốc (nơi backdoor hay ẩn).
		$known = array_flip( array_keys( $sums ) );
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			foreach ( self::list_php( ABSPATH . $dir, 20000 ) as $abs ) {
				$rel = $dir . '/' . self::rel( $abs, ABSPATH . $dir );
				if ( ! isset( $known[ $rel ] ) ) {
					$report['core_unknown'][] = $rel;
				}
			}
		}
		foreach ( (array) glob( ABSPATH . '*.php' ) as $abs ) {
			$rel = basename( $abs );
			if ( ! isset( $known[ $rel ] ) && ! in_array( $rel, array( 'wp-config.php', 'wordfence-waf.php' ), true ) ) {
				$report['core_unknown'][] = $rel;
			}
		}
	}

	/**
	 * So file plugin đang bật với checksum của WordPress.org (phát hiện bản cập nhật bị chèn mã).
	 *
	 * @param array $report Báo cáo.
	 */
	private function scan_plugins( &$report ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$all    = get_plugins();
		$active = (array) get_option( 'active_plugins', array() );
		$done   = 0;
		foreach ( $active as $file ) {
			$slug = dirname( $file );
			if ( MT_SEC_BASENAME === $file ) {
				$this->scan_self( $report );
				continue;
			}
			if ( '.' === $slug || empty( $all[ $file ]['Version'] ) || $done >= 40 ) {
				continue;
			}
			$done++;
			$ver = $all[ $file ]['Version'];
			$res = wp_remote_get(
				'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $ver ) . '.json',
				array( 'timeout' => 10 )
			);
			if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
				$report['plugin_nochecks'][] = $slug;
				continue;
			}
			$data = json_decode( wp_remote_retrieve_body( $res ), true );
			if ( empty( $data['files'] ) || ! is_array( $data['files'] ) ) {
				$report['plugin_nochecks'][] = $slug;
				continue;
			}
			$base = WP_PLUGIN_DIR . '/' . $slug;
			foreach ( $data['files'] as $rel => $info ) {
				$path = $base . '/' . $rel;
				if ( ! file_exists( $path ) || ! isset( $info['md5'] ) ) {
					continue;
				}
				$ok  = (array) $info['md5'];
				$md5 = md5_file( $path );
				if ( ! in_array( $md5, $ok, true ) ) {
					$report['plugin_modified'][] = $slug . '/' . $rel;
				}
			}
			foreach ( self::list_php( $base, 5000 ) as $abs ) {
				$rel = self::rel( $abs, $base );
				if ( ! isset( $data['files'][ $rel ] ) ) {
					$report['plugin_unknown'][] = $slug . '/' . $rel;
				}
			}
		}
	}

	/**
	 * So file của chính MT Security với md5 trong update.json trên GitHub
	 * (hacker hay sửa / vô hiệu plugin bảo mật trước tiên).
	 *
	 * @param array $report Báo cáo.
	 */
	private function scan_self( &$report ) {
		require_once MT_SEC_DIR . 'includes/class-mt-updater.php';
		$sums = MT_Sec_Updater::own_checksums();
		if ( ! $sums ) {
			$report['plugin_nochecks'][] = dirname( MT_SEC_BASENAME );
			return;
		}
		$base = untrailingslashit( MT_SEC_DIR );
		$slug = dirname( MT_SEC_BASENAME );
		foreach ( $sums as $rel => $md5 ) {
			$path = $base . '/' . $rel;
			if ( file_exists( $path ) && md5_file( $path ) !== $md5 ) {
				$report['plugin_modified'][] = $slug . '/' . $rel;
			}
		}
		foreach ( self::list_php( $base, 500 ) as $abs ) {
			$rel = self::rel( $abs, $base );
			if ( ! isset( $sums[ $rel ] ) ) {
				$report['plugin_unknown'][] = $slug . '/' . $rel;
			}
		}
	}

	/**
	 * Plugin đang chạy nhưng bị giấu khỏi trang Plugins (thủ đoạn của plugin giả).
	 *
	 * @param array $report Báo cáo.
	 */
	private function scan_hidden_plugins( &$report ) {
		global $wpdb;
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		// Đọc thẳng DB để bỏ qua filter option_active_plugins mà malware có thể gắn.
		$raw    = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", 'active_plugins' ) );
		$active = maybe_unserialize( $raw );
		if ( ! is_array( $active ) ) {
			return;
		}
		$listed = apply_filters( 'all_plugins', get_plugins() );
		foreach ( $active as $file ) {
			if ( is_string( $file ) && ! isset( $listed[ $file ] ) ) {
				$report['hidden_plugins'][] = $file;
			}
		}
	}

	/**
	 * File "cài cắm lâu dài": mu-plugins, drop-in & file PHP ở gốc wp-content.
	 * Lần quét đầu lấy làm mốc; về sau file mới / bị sửa sẽ bị báo.
	 *
	 * @param array $report Báo cáo.
	 */
	private function scan_persistence_files( &$report ) {
		$now = self::persistence_hashes();
		$old = get_option( self::FILES_BASELINE, false );
		if ( ! is_array( $old ) ) {
			update_option( self::FILES_BASELINE, $now, false );
			return;
		}
		// Ngay sau khi cập nhật plugin/theme: chấp nhận drop-in chuẩn của WordPress
		// (advanced-cache.php, object-cache.php, db.php...) do plugin cache ghi lại.
		// mu-plugins và file lạ khác vẫn bị báo như thường.
		$window  = (int) get_option( 'mt_sec_dropin_window', 0 );
		$dropins = array();
		if ( $window > time() ) {
			if ( ! function_exists( '_get_dropins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			foreach ( array_keys( _get_dropins() ) as $name ) {
				$dropins[ 'wp-content/' . $name ] = true;
			}
		}
		$accepted = false;
		foreach ( $now as $rel => $md5 ) {
			if ( isset( $old[ $rel ] ) && $old[ $rel ] === $md5 ) {
				continue;
			}
			if ( isset( $dropins[ $rel ] ) ) {
				$old[ $rel ] = $md5;
				$accepted    = true;
			} elseif ( ! isset( $old[ $rel ] ) ) {
				$report['new_files'][] = $rel;
			} else {
				$report['changed_files'][] = $rel;
			}
		}
		if ( $accepted ) {
			update_option( self::FILES_BASELINE, $old, false );
		}
	}

	/**
	 * Hash các file cài cắm lâu dài.
	 *
	 * @return array rel => md5
	 */
	public static function persistence_hashes() {
		$out     = array();
		$content = wp_normalize_path( WP_CONTENT_DIR );
		$files   = (array) glob( WP_CONTENT_DIR . '/*.php' );
		if ( defined( 'WPMU_PLUGIN_DIR' ) && is_dir( WPMU_PLUGIN_DIR ) ) {
			$files = array_merge( $files, self::list_php( WPMU_PLUGIN_DIR, 3000 ) );
		}
		foreach ( $files as $abs ) {
			if ( ! is_file( $abs ) ) {
				continue;
			}
			$rel         = ltrim( str_replace( $content, '', wp_normalize_path( $abs ) ), '/' );
			$out[ 'wp-content/' . $rel ] = md5_file( $abs );
		}
		ksort( $out );
		return $out;
	}

	/**
	 * File PHP trong uploads = gần như chắc chắn là webshell.
	 *
	 * @param array $report Báo cáo.
	 */
	private function scan_uploads( &$report ) {
		$up = wp_upload_dir( null, false );
		if ( empty( $up['basedir'] ) || ! is_dir( $up['basedir'] ) ) {
			return;
		}
		foreach ( self::list_php( $up['basedir'], 200 ) as $abs ) {
			// Bỏ qua index.php "Silence is golden" mà nhiều plugin tạo sẵn.
			if ( 'index.php' === basename( $abs ) && filesize( $abs ) < 120 ) {
				continue;
			}
			$report['upload_php'][] = 'uploads/' . self::rel( $abs, $up['basedir'] );
		}
	}

	/**
	 * Cấu hình nguy hiểm.
	 *
	 * @param array $report Báo cáo.
	 */
	private function scan_options( &$report ) {
		global $wpdb;
		$raw = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", 'default_role' ) );
		if ( $raw && self::is_privileged_role( $raw ) ) {
			$report['bad_options'][] = 'default_role = ' . $raw;
		}
		$reg = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", 'users_can_register' ) );
		if ( '1' === (string) $reg && $raw && 'subscriber' !== $raw && 'customer' !== $raw ) {
			$report['bad_options'][] = 'users_can_register = 1 + default_role = ' . $raw;
		}
	}

	/**
	 * Liệt kê file có đuôi PHP (đệ quy, có giới hạn).
	 *
	 * @param string $dir   Thư mục.
	 * @param int    $limit Số kết quả tối đa.
	 * @return string[]
	 */
	public static function list_php( $dir, $limit ) {
		$out = array();
		if ( ! is_dir( $dir ) ) {
			return $out;
		}
		try {
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::LEAVES_ONLY,
				RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			$seen = 0;
			foreach ( $it as $f ) {
				if ( ++$seen > 200000 ) {
					break; // Chặn trên để không treo khi thư mục khổng lồ.
				}
				if ( $f->isFile() && preg_match( '/\.(php[0-9]?|phtml|phar|pht)$/i', $f->getFilename() ) ) {
					$out[] = $f->getPathname();
					if ( count( $out ) >= $limit ) {
						break;
					}
				}
			}
		} catch ( Exception $e ) {
			return $out;
		}
		return $out;
	}

	/**
	 * Đường dẫn tương đối.
	 *
	 * @param string $abs  Tuyệt đối.
	 * @param string $base Gốc.
	 * @return string
	 */
	private static function rel( $abs, $base ) {
		return ltrim( substr( wp_normalize_path( $abs ), strlen( wp_normalize_path( untrailingslashit( $base ) ) ) ), '/' );
	}

	/**
	 * Tổng số vấn đề trong báo cáo.
	 *
	 * @param array $r Báo cáo.
	 * @return int
	 */
	public static function count_issues( $r ) {
		return count( self::issue_keys( $r ) );
	}

	/**
	 * Danh sách vấn đề dạng chuỗi.
	 *
	 * @param array $r Báo cáo.
	 * @return string[]
	 */
	public static function issue_keys( $r ) {
		if ( ! is_array( $r ) ) {
			return array();
		}
		$out = array();
		foreach ( self::issue_labels() as $key => $label ) {
			if ( ! empty( $r[ $key ] ) ) {
				foreach ( (array) $r[ $key ] as $item ) {
					$out[] = $label . ': ' . $item;
				}
			}
		}
		return $out;
	}

	/**
	 * Nhãn các loại vấn đề.
	 *
	 * @return array
	 */
	public static function issue_labels() {
		return array(
			'upload_php'      => __( 'File PHP trong uploads (nghi webshell)', 'mt-security' ),
			'hidden_plugins'  => __( 'Plugin đang chạy nhưng bị GIẤU', 'mt-security' ),
			'new_files'       => __( 'File mới ở mu-plugins / wp-content', 'mt-security' ),
			'changed_files'   => __( 'File bị sửa ở mu-plugins / wp-content', 'mt-security' ),
			'core_modified'   => __( 'File lõi WordPress bị sửa', 'mt-security' ),
			'core_unknown'    => __( 'File PHP lạ trong thư mục lõi', 'mt-security' ),
			'plugin_modified' => __( 'File plugin khác bản gốc', 'mt-security' ),
			'plugin_unknown'  => __( 'File PHP lạ trong plugin', 'mt-security' ),
			'bad_options'     => __( 'Cấu hình nguy hiểm', 'mt-security' ),
		);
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
		$this->scan();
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
		update_option( self::FILES_BASELINE, self::persistence_hashes(), false );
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
		$n = self::count_issues( get_option( self::REPORT_OPTION, array() ) );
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
