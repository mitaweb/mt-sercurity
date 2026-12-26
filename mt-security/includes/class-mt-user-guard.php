<?php
/**
 * Bảo vệ tài khoản: chặn đăng ký mới & giám sát/phát hiện tài khoản quản trị ẩn.
 *
 * Kiểu tấn công phổ biến: sau khi chiếm quyền, hacker tạo một tài khoản admin
 * rồi dùng filter pre_user_query để ẩn nó khỏi danh sách Users. Module này dò
 * admin bằng truy vấn THẲNG vào bảng usermeta -> lộ nguyên tài khoản ẩn.
 *
 * @package MT_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MT_Sec_User_Guard {

	/**
	 * Cấu hình.
	 *
	 * @var array
	 */
	private $s;

	/**
	 * Tên option lưu danh sách admin đã được duyệt (baseline).
	 */
	/**
	 * Quyền tương đương quản trị viên: có một trong các quyền này là điều khiển được website.
	 */
	const ADMIN_CAPS = array( 'manage_options', 'install_plugins', 'activate_plugins', 'edit_plugins', 'install_themes', 'edit_themes', 'promote_users' );

	const AUTHORIZED_OPTION = 'mt_sec_authorized_admins';

	/**
	 * Transient cache cờ cảnh báo (số admin lạ / bị ẩn).
	 */
	const ALERT_TRANSIENT = 'mt_sec_admin_alert';


	/**
	 * Constructor.
	 *
	 * @param array $settings Cấu hình.
	 */
	public function __construct( $settings ) {
		$this->s = $settings;
	}

	/**
	 * Khởi tạo baseline admin nếu chưa có (chạy lúc kích hoạt hoặc lazy khi cần).
	 * Coi các admin hiện tại là hợp lệ. Không truy vấn nếu đã tồn tại.
	 */
	public static function seed_baseline() {
		if ( false === get_option( self::AUTHORIZED_OPTION, false ) ) {
			$guard = new self( array() );
			self::save_authorized( $guard->real_admin_ids() );
		}
	}

	/**
	 * Cache danh sách admin đã duyệt trong request.
	 *
	 * @var int[]|null
	 */
	private static $authorized_cache = null;

	/**
	 * User đã xử lý trong request (tránh cảnh báo trùng).
	 *
	 * @var array
	 */
	private static $handled = array();

	/**
	 * Danh sách ID admin đã duyệt (false nếu chưa có baseline).
	 *
	 * @return int[]|false
	 */
	public static function authorized_ids() {
		if ( null === self::$authorized_cache ) {
			$list                   = get_option( self::AUTHORIZED_OPTION, false );
			self::$authorized_cache = is_array( $list ) ? array_map( 'intval', $list ) : false;
		}
		return self::$authorized_cache;
	}

	/**
	 * Đã có baseline admin hợp lệ (không rỗng) chưa.
	 *
	 * @return bool
	 */
	public static function has_baseline() {
		$ids = self::authorized_ids();
		return is_array( $ids ) && ! empty( $ids );
	}

	/**
	 * User có phải admin đã được duyệt không.
	 *
	 * @param int $uid User ID.
	 * @return bool
	 */
	public static function is_authorized( $uid ) {
		$ids = self::authorized_ids();
		return $uid > 0 && is_array( $ids ) && in_array( (int) $uid, $ids, true );
	}

	/**
	 * Cập nhật danh sách duyệt (và cache).
	 *
	 * @param int[] $ids Danh sách.
	 */
	private static function save_authorized( $ids ) {
		$ids                    = array_values( array_unique( array_map( 'intval', $ids ) ) );
		self::$authorized_cache = $ids;
		update_option( self::AUTHORIZED_OPTION, $ids, false );
	}

	/**
	 * Tự phục hồi quyền quản trị TÀI KHOẢN cho vai trò Administrator.
	 * Bản plugin cũ / plugin bảo mật khác có thể đã gỡ hẳn các quyền này khỏi role
	 * trong DB (admin mất nút "Thêm mới" ở menu Tài khoản) — tắt plugin cũng không
	 * tự trả lại. Kiểm tra mỗi lần vào wp-admin, thiếu quyền nào thì thêm lại
	 * (chỉ ghi DB khi thật sự thiếu).
	 */
	public static function restore_admin_user_caps() {
		$role = get_role( 'administrator' );
		if ( ! $role ) {
			return;
		}
		foreach ( array( 'create_users', 'edit_users', 'delete_users', 'promote_users', 'list_users', 'remove_users' ) as $cap ) {
			if ( ! $role->has_cap( $cap ) ) {
				$role->add_cap( $cap );
			}
		}
	}

	/**
	 * Chạy module.
	 */
	public function run() {
		// Baseline admin được khởi tạo 1 lần lúc kích hoạt (MT_Security::activate) và
		// lazy-init trong guard_user() nếu thiếu -> KHÔNG truy vấn DB ở mỗi request.

		// ----- Chặn tạo tài khoản mới (đăng ký công khai) -----
		if ( ! empty( $this->s['block_registration'] ) ) {
			add_filter( 'pre_option_users_can_register', array( $this, 'force_no_register' ), 9999 );
			// Chặn thẳng action=register trên trang đăng nhập.
			add_action( 'login_init', array( $this, 'block_register_action' ), 1 );
			// Chặn tạo user qua REST cho người chưa đăng nhập.
			add_filter( 'rest_pre_insert_user', array( $this, 'block_rest_user' ), 10, 1 );
		}

		// ----- Giám sát tài khoản quản trị -----
		if ( ! empty( $this->s['guard_admins'] ) ) {
			add_action( 'user_register', array( $this, 'on_user_register' ), 10, 1 );
			add_action( 'set_user_role', array( $this, 'on_set_role' ), 10, 3 );
			// Bắt cả trường hợp exploit ghi thẳng usermeta wp_capabilities (bỏ qua set_role).
			add_action( 'added_user_meta', array( $this, 'on_caps_meta' ), 10, 4 );
			add_action( 'updated_user_meta', array( $this, 'on_caps_meta' ), 10, 4 );
			// Chiếm admin thật: lỗ hổng cho khách đổi email / mật khẩu của tài khoản quản trị.
			add_filter( 'wp_pre_insert_user_data', array( $this, 'protect_admin_login' ), 9999, 3 );
			add_action( 'wp_set_password', array( $this, 'on_admin_password' ), 10, 2 );

			// Xử lý thao tác trong admin (duyệt / gỡ quyền / xóa).
			if ( is_admin() ) {
				add_action( 'admin_init', array( $this, 'handle_actions' ) );
				add_action( 'admin_notices', array( $this, 'rogue_admin_notice' ) );
			}
		}
	}

	/**
	 * Ép tắt đăng ký.
	 *
	 * @return int
	 */
	public function force_no_register() {
		return 0;
	}

	/**
	 * Chặn action=register.
	 */
	public function block_register_action() {
		$action = isset( $_REQUEST['action'] ) ? $_REQUEST['action'] : '';
		if ( 'register' === $action ) {
			$count = (int) get_option( 'mt_sec_blocked_regs', 0 );
			update_option( 'mt_sec_blocked_regs', $count + 1, false );
			wp_safe_redirect( wp_login_url() );
			exit;
		}
	}

	/**
	 * Chặn tạo user qua REST khi chưa đăng nhập / không đủ quyền.
	 *
	 * @param object $prepared_user Dữ liệu user.
	 * @return object|WP_Error
	 */
	public function block_rest_user( $prepared_user ) {
		if ( ! is_user_logged_in() || ! current_user_can( 'create_users' ) ) {
			return new WP_Error(
				'mt_sec_registration_disabled',
				__( 'Việc tạo tài khoản đã bị vô hiệu hóa.', 'mt-security' ),
				array( 'status' => 403 )
			);
		}
		return $prepared_user;
	}

	/**
	 * Khi có user mới được tạo.
	 *
	 * @param int $user_id User ID.
	 */
	public function on_user_register( $user_id ) {
		$this->guard_user( $user_id, 'created' );
	}

	/**
	 * Khi vai trò user thay đổi.
	 *
	 * @param int      $user_id   User ID.
	 * @param string   $role      Vai trò mới.
	 * @param string[] $old_roles Vai trò cũ.
	 */
	public function on_set_role( $user_id, $role, $old_roles ) {
		if ( ! in_array( $role, (array) $old_roles, true ) && self::caps_admin_like( array( $role => true ) ) ) {
			$this->guard_user( $user_id, 'elevated' );
		}
	}

	/**
	 * Mảng quyền (dạng wp_capabilities) có cho quyền quản trị không — qua vai trò administrator,
	 * vai trò tự tạo, hay quyền gắn thẳng.
	 *
	 * @param mixed $caps Mảng quyền/vai trò => bool.
	 * @return bool
	 */
	public static function caps_admin_like( $caps ) {
		foreach ( is_array( $caps ) ? array_keys( array_filter( $caps ) ) : array() as $name ) {
			if ( 'administrator' === $name || in_array( $name, self::ADMIN_CAPS, true ) ) {
				return true;
			}
			$role = get_role( $name );
			if ( $role && array_intersect( self::ADMIN_CAPS, array_keys( array_filter( $role->capabilities ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Hạ về Subscriber. set_role() chỉ gỡ vai trò, không gỡ quyền gắn thẳng -> phải xóa sạch trước.
	 *
	 * @param int $user_id User ID.
	 */
	private static function demote( $user_id ) {
		$user = new WP_User( $user_id );
		$user->remove_all_caps();
		$user->set_role( 'subscriber' );
	}

	/**
	 * Tài khoản đích là admin đã duyệt, còn người thao tác thì không?
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	private static function stranger_on_admin( $user_id ) {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return false;
		}
		// Lệnh từ trang quản lý hosting có mã tạm hợp lệ (vd đặt lại mật khẩu admin).
		if ( class_exists( 'MT_Sec_Integrity' ) && '' !== MT_Sec_Integrity::host_action() ) {
			return false;
		}
		return self::is_authorized( (int) $user_id ) && ! self::is_authorized( get_current_user_id() );
	}

	/**
	 * Giữ nguyên email & mật khẩu của admin đã duyệt khi người khác sửa qua wp_update_user().
	 * "Quên mật khẩu" của WordPress không đi đường này nên vẫn dùng được.
	 *
	 * @param array    $data    Dữ liệu sắp ghi.
	 * @param bool     $update  Đang cập nhật?
	 * @param int|null $user_id User ID.
	 * @return array
	 */
	public function protect_admin_login( $data, $update, $user_id ) {
		if ( ! $update || ! self::stranger_on_admin( $user_id ) ) {
			return $data;
		}
		$old     = get_userdata( $user_id );
		$blocked = array();
		foreach ( array( 'user_email' => 'email', 'user_pass' => __( 'mật khẩu', 'mt-security' ) ) as $field => $label ) {
			if ( $old && isset( $data[ $field ] ) && $data[ $field ] !== $old->$field ) {
				$data[ $field ] = $old->$field;
				$blocked[]      = $label;
			}
		}
		if ( $blocked && class_exists( 'MT_Sec_Integrity' ) ) {
			MT_Sec_Integrity::record( 'takeover_blocked', $old->user_login . ': ' . implode( ', ', $blocked ), true );
		}
		return $data;
	}

	/**
	 * Báo khi mật khẩu admin đã duyệt bị đổi mà không phải do admin đang đăng nhập (đặt lại mật khẩu).
	 *
	 * @param string $password Mật khẩu (không dùng).
	 * @param int    $user_id  User ID.
	 */
	public function on_admin_password( $password, $user_id ) {
		// WordPress tự băm lại mật khẩu ngay lúc đăng nhập -> không phải đổi mật khẩu.
		if ( doing_filter( 'authenticate' ) || ! self::stranger_on_admin( $user_id ) || ! class_exists( 'MT_Sec_Integrity' ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		MT_Sec_Integrity::record( 'admin_password', $user ? $user->user_login : (string) $user_id, true );
	}

	/**
	 * Usermeta quyền thay đổi trực tiếp.
	 *
	 * @param int    $meta_id    Meta ID.
	 * @param int    $user_id    User ID.
	 * @param string $meta_key   Khóa.
	 * @param mixed  $meta_value Giá trị.
	 */
	public function on_caps_meta( $meta_id, $user_id, $meta_key, $meta_value ) {
		global $wpdb;
		if ( strtolower( $wpdb->prefix ) . 'capabilities' !== MT_Security::norm_key( $meta_key ) || ! self::caps_admin_like( $meta_value ) ) {
			return;
		}
		// Đường set_role() bình thường đã có hook set_user_role xử lý ngay sau đó; ở đây chỉ
		// hoãn tới cuối request để bắt trường hợp ghi thẳng meta (không xử lý lồng trong set_role).
		$uid = (int) $user_id;
		if ( empty( $this->deferred ) ) {
			add_action( 'shutdown', array( $this, 'check_deferred' ), 0 );
		}
		$this->deferred[ $uid ] = $uid;
	}

	/**
	 * User chờ kiểm tra cuối request.
	 *
	 * @var int[]
	 */
	private $deferred = array();

	/**
	 * Kiểm tra các user bị sửa meta quyền trực tiếp.
	 */
	public function check_deferred() {
		foreach ( $this->deferred as $uid ) {
			clean_user_cache( $uid );
			$this->guard_user( $uid, 'elevated' );
		}
		$this->deferred = array();
	}

	/**
	 * Kiểm tra một user: nếu là admin lạ -> cảnh báo (và chặn nếu bật).
	 *
	 * Admin mới do KHÁCH / user thường / admin chưa duyệt tạo ra gần như chắc chắn là
	 * do khai thác lỗ hổng (leo thang đặc quyền) -> hạ quyền ngay nếu bật block_anon_admins.
	 *
	 * @param int    $user_id User ID.
	 * @param string $context Ngữ cảnh.
	 */
	private function guard_user( $user_id, $context ) {
		$user_id = (int) $user_id;
		if ( isset( self::$handled[ $user_id ] ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( ! $user || ! self::caps_admin_like( $user->caps ) ) {
			return;
		}

		// Lazy-init baseline nếu thiếu (vd cập nhật ghi đè file mà không kích hoạt lại).
		if ( false === self::authorized_ids() ) {
			self::seed_baseline();
			return; // Lần đầu: coi toàn bộ admin hiện tại là hợp lệ.
		}
		if ( self::is_authorized( $user_id ) ) {
			return; // Admin đã được duyệt.
		}
		self::$handled[ $user_id ] = true;

		$is_cli      = defined( 'WP_CLI' ) && WP_CLI;
		$by_owner    = $is_cli || ( self::has_baseline() && self::is_authorized( get_current_user_id() ) );
		$hard_block  = ! empty( $this->s['block_new_admins'] );
		$anon_block  = ! empty( $this->s['block_anon_admins'] ) && ! $by_owner && self::has_baseline();
		$will_demote = $hard_block || $anon_block;

		// Admin lạ -> xóa cache cảnh báo để tính lại, rồi gửi cảnh báo.
		delete_transient( self::ALERT_TRANSIENT );
		$this->alert_rogue_admin( $user, $context, $will_demote, $anon_block && ! $hard_block );

		if ( $will_demote ) {
			self::demote( $user_id );
			$count = (int) get_option( 'mt_sec_blocked_admins', 0 );
			update_option( 'mt_sec_blocked_admins', $count + 1, false );

			if ( $anon_block && class_exists( 'MT_Sec_Integrity' ) ) {
				MT_Sec_Integrity::record( 'admin_blocked', $user->user_login . ' (' . $context . ')' );
			}
		}
	}

	/**
	 * Gửi email cảnh báo có admin lạ.
	 *
	 * @param WP_User $user    User.
	 * @param string  $context Ngữ cảnh.
	 * @param bool    $blocked Đã hạ quyền.
	 * @param bool    $exploit Do kẻ lạ tạo (nghi khai thác lỗ hổng).
	 */
	private function alert_rogue_admin( $user, $context, $blocked, $exploit = false ) {
		$actor   = is_user_logged_in() ? wp_get_current_user()->user_login : __( '(không rõ / không đăng nhập)', 'mt-security' );

		$subject = __( 'CẢNH BÁO: Tài khoản quản trị mới', 'mt-security' );
		$lines   = array(
			__( 'Phát hiện một tài khoản QUẢN TRỊ (administrator) mới trên website của bạn.', 'mt-security' ),
			'',
			sprintf( __( 'Tài khoản: %s', 'mt-security' ), $user->user_login ),
			sprintf( __( 'Email:     %s', 'mt-security' ), $user->user_email ),
			sprintf( __( 'Người tạo: %s', 'mt-security' ), $actor ),
			sprintf( __( 'IP:        %s', 'mt-security' ), MT_Security::get_ip( ! empty( $this->s['fw_trust_proxy'] ) ) ),
			$exploit ? __( '!! Tài khoản được tạo/nâng quyền bởi người KHÔNG phải admin đã duyệt — rất có thể hacker đang khai thác lỗ hổng plugin. Hãy cập nhật toàn bộ plugin và đổi mật khẩu.', 'mt-security' ) : '',
			'',
			$blocked
				? __( '>> Tài khoản này ĐÃ BỊ HẠ QUYỀN tự động. Vào MT Security để duyệt nếu là của bạn.', 'mt-security' )
				: __( '>> Nếu KHÔNG phải bạn tạo, hãy vào MT Security để gỡ quyền/xóa ngay.', 'mt-security' ),
			admin_url( 'admin.php?page=mt-security' ),
		);
		MT_Security::alert_mail( $this->s, $subject, $lines );
	}

	/**
	 * Lấy danh sách ID admin THỰC (truy vấn thẳng usermeta -> bỏ qua mọi filter che giấu).
	 *
	 * @return int[]
	 */
	public function real_admin_ids() {
		global $wpdb;
		$meta_key = $wpdb->prefix . 'capabilities';
		$ids      = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s AND ( meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s )",
				$meta_key,
				'%administrator%',
				'%manage_options%', // Quyền gắn thẳng vào tài khoản, không qua vai trò.
				'%install_plugins%'
			)
		);
		return array_map( 'intval', (array) $ids );
	}

	/**
	 * Báo cáo admin: đánh dấu admin lạ (chưa duyệt) và admin bị ẩn.
	 *
	 * @return array
	 */
	public function get_admin_report() {
		$real_ids   = $this->real_admin_ids();
		$authorized = array_map( 'intval', (array) get_option( self::AUTHORIZED_OPTION, array() ) );

		// ID admin mà WP_User_Query "nhìn thấy" (có thể bị filter che bớt).
		$visible = get_users( array( 'role' => 'administrator', 'fields' => 'ID' ) );
		$visible = array_map( 'intval', (array) $visible );

		$report = array();
		foreach ( $real_ids as $id ) {
			$u = get_userdata( $id );
			if ( ! $u ) {
				continue;
			}
			$report[] = array(
				'id'         => $id,
				'login'      => $u->user_login,
				'email'      => $u->user_email,
				'registered' => $u->user_registered,
				'authorized' => in_array( $id, $authorized, true ),
				'hidden'     => in_array( 'administrator', (array) $u->roles, true ) && ! in_array( $id, $visible, true ), // Có trong DB nhưng bị ẩn khỏi danh sách.
			);
		}
		return $report;
	}

	/**
	 * Xử lý thao tác duyệt / gỡ quyền / xóa từ trang cài đặt.
	 */
	public function handle_actions() {
		if ( empty( $_GET['mt_sec_ug'] ) || empty( $_GET['uid'] ) ) {
			return;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		// Admin chưa duyệt (vd do hacker tạo) KHÔNG được tự duyệt mình hay xóa admin thật.
		if ( self::has_baseline() && ! self::is_authorized( get_current_user_id() ) ) {
			wp_die( esc_html__( 'Chỉ quản trị viên đã được duyệt mới thực hiện được thao tác này.', 'mt-security' ), 403 );
		}
		$action = sanitize_key( $_GET['mt_sec_ug'] );
		$uid    = (int) $_GET['uid'];

		check_admin_referer( 'mt_sec_ug_' . $uid );

		$authorized = array_map( 'intval', (array) get_option( self::AUTHORIZED_OPTION, array() ) );

		if ( 'authorize' === $action ) {
			if ( ! in_array( $uid, $authorized, true ) ) {
				$authorized[] = $uid;
				self::save_authorized( $authorized );
			}
			// Nếu đã bị hạ quyền trước đó thì khôi phục lại admin.
			$u = get_userdata( $uid );
			if ( $u && ! in_array( 'administrator', (array) $u->roles, true ) ) {
				( new WP_User( $uid ) )->set_role( 'administrator' );
			}
		} elseif ( 'revoke' === $action ) {
			// Không tự gỡ quyền chính mình để tránh mất quyền.
			if ( $uid !== get_current_user_id() ) {
				self::demote( $uid );
				self::save_authorized( array_diff( $authorized, array( $uid ) ) );
			}
		} elseif ( 'delete' === $action ) {
			if ( $uid !== get_current_user_id() ) {
				require_once ABSPATH . 'wp-admin/includes/user.php';
				wp_delete_user( $uid );
				self::save_authorized( array_diff( $authorized, array( $uid ) ) );
			}
		}

		// Trạng thái admin đã đổi -> xóa cache cảnh báo để tính lại.
		delete_transient( self::ALERT_TRANSIENT );

		wp_safe_redirect( admin_url( 'admin.php?page=mt-security&mt_sec_done=1#user-guard' ) );
		exit;
	}

	/**
	 * Cờ cảnh báo (số admin lạ / bị ẩn), cache trong transient để không quét DB
	 * ở mỗi trang admin. Chỉ tính lại khi cache hết hạn hoặc bị xóa.
	 *
	 * @return array{rogue:int,hidden:int}
	 */
	private function get_alert_flags() {
		$cached = get_transient( self::ALERT_TRANSIENT );
		if ( is_array( $cached ) && isset( $cached['rogue'], $cached['hidden'] ) ) {
			return $cached;
		}

		$rogue  = 0;
		$hidden = 0;
		foreach ( $this->get_admin_report() as $r ) {
			if ( ! $r['authorized'] ) {
				$rogue++;
			}
			if ( $r['hidden'] ) {
				$hidden++;
			}
		}
		$flags = array( 'rogue' => $rogue, 'hidden' => $hidden );
		set_transient( self::ALERT_TRANSIENT, $flags, 12 * HOUR_IN_SECONDS );
		return $flags;
	}

	/**
	 * Hiện cảnh báo trên đầu admin nếu có admin lạ / admin ẩn.
	 */
	public function rogue_admin_notice() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$flags  = $this->get_alert_flags();
		$rogue  = $flags['rogue'];
		$hidden = $flags['hidden'];
		if ( $rogue || $hidden ) {
			echo '<div class="notice notice-error"><p>';
			echo '<strong>MT Security:</strong> ';
			if ( $hidden ) {
				printf( esc_html__( 'Phát hiện %d tài khoản admin ĐANG BỊ ẨN! ', 'mt-security' ), (int) $hidden );
			}
			if ( $rogue ) {
				printf( esc_html__( 'Có %d tài khoản admin chưa được duyệt. ', 'mt-security' ), (int) $rogue );
			}
			echo '<a href="' . esc_url( admin_url( 'admin.php?page=mt-security#user-guard' ) ) . '">' . esc_html__( 'Kiểm tra ngay', 'mt-security' ) . '</a>';
			echo '</p></div>';
		}
	}

	/**
	 * URL thao tác có nonce.
	 *
	 * @param string $action Hành động.
	 * @param int    $uid    User ID.
	 * @return string
	 */
	public static function action_url( $action, $uid ) {
		$url = admin_url( 'admin.php?page=mt-security&mt_sec_ug=' . $action . '&uid=' . $uid );
		return wp_nonce_url( $url, 'mt_sec_ug_' . $uid );
	}
}
