<?php
/**
 * Trang "2FA từng tài khoản": admin đã duyệt cài / tắt 2FA cho từng user.
 *
 * Khóa đang dùng của người khác KHÔNG hiển thị lại; khóa mới và mã dự phòng chỉ hiện
 * một lần, cho đúng admin vừa tạo.
 *
 * @package MT_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MT_Sec_Two_Factor_Admin {

	const PAGE = 'mt-security-2fa';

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
	 * Đăng ký hook.
	 */
	public function run() {
		add_action( 'admin_menu', array( $this, 'add_menu' ), 20 );
		add_action( 'admin_post_mt_sec_2fa_user', array( $this, 'handle' ) );
	}

	/**
	 * Chỉ admin đã duyệt: người đặt được khóa 2FA của tài khoản khác là người vượt được 2FA của họ.
	 *
	 * @return bool
	 */
	public static function can_manage() {
		require_once MT_SEC_DIR . 'includes/class-mt-user-guard.php';
		return current_user_can( 'manage_options' )
			&& ( ! MT_Sec_User_Guard::has_baseline() || MT_Sec_User_Guard::is_authorized( get_current_user_id() ) );
	}

	/**
	 * Link trang quản lý (của một user).
	 *
	 * @param int $user_id User ID.
	 * @return string
	 */
	public static function url( $user_id = 0 ) {
		return admin_url( 'admin.php?page=' . self::PAGE . ( $user_id ? '&user=' . (int) $user_id : '' ) );
	}

	/**
	 * Menu con.
	 */
	public function add_menu() {
		if ( self::can_manage() ) {
			add_submenu_page( 'mt-security', __( '2FA từng tài khoản', 'mt-security' ), __( '2FA từng tài khoản', 'mt-security' ), 'manage_options', self::PAGE, array( $this, 'render' ) );
		}
	}

	/**
	 * Xử lý thao tác trên một user.
	 */
	public function handle() {
		$uid = isset( $_POST['user_id'] ) ? absint( $_POST['user_id'] ) : 0;
		if ( ! self::can_manage() ) {
			wp_die( esc_html__( 'Chỉ quản trị viên đã duyệt mới cài được 2FA cho tài khoản khác.', 'mt-security' ), 403 );
		}
		check_admin_referer( 'mt_sec_2fa_user_' . $uid );
		$user = get_user_by( 'id', $uid );
		if ( ! $user ) {
			wp_die( esc_html__( 'Không tìm thấy tài khoản.', 'mt-security' ), 404 );
		}

		require_once MT_SEC_DIR . 'includes/class-mt-integrity.php';
		$log    = new MT_Sec_Integrity( $this->s );
		$tf     = new MT_Sec_Two_Factor( $this->s );
		$op     = isset( $_POST['op'] ) ? sanitize_key( $_POST['op'] ) : '';
		$result = array( 'user' => $uid, 'error' => '' );

		if ( 'generate' === $op || 'set' === $op ) {
			$raw    = isset( $_POST['secret'] ) && is_string( $_POST['secret'] ) ? wp_unslash( $_POST['secret'] ) : '';
			$secret = 'generate' === $op ? $tf->generate_secret() : MT_Sec_Two_Factor::clean_secret( $raw );
			if ( '' === $secret ) {
				$result['error'] = __( 'Khóa không hợp lệ: chỉ gồm chữ A–Z và số 2–7, ít nhất 16 ký tự. Chưa thay đổi gì.', 'mt-security' );
			} else {
				MT_Sec_Two_Factor::enable_user( $uid, $secret );
				$result['codes'] = $tf->issue_backup_codes( $uid );
				$result['msg']   = __( 'Đã bật 2FA.', 'mt-security' );
				if ( 'generate' === $op ) {
					$result['secret'] = $secret;
				}
				$log->log( '2fa_enabled', $user->user_login );
			}
		} elseif ( 'backup' === $op && MT_Sec_Two_Factor::has_totp( $uid ) ) {
			$result['codes'] = $tf->issue_backup_codes( $uid );
			$result['msg']   = __( 'Đã tạo bộ mã dự phòng mới, bộ cũ không dùng được nữa.', 'mt-security' );
			$log->log( '2fa_backup', $user->user_login );
		} elseif ( 'disable' === $op ) {
			MT_Sec_Two_Factor::disable_user( $uid );
			$result['msg'] = __( 'Đã tắt 2FA.', 'mt-security' );
			$log->log( '2fa_disabled', $user->user_login, true );
		} else {
			$result['error'] = __( 'Thao tác không hợp lệ.', 'mt-security' );
		}

		set_transient( $this->flash_key(), $result, 5 * MINUTE_IN_SECONDS );
		wp_safe_redirect( self::url( $uid ) );
		exit;
	}

	/**
	 * Khóa transient kết quả, riêng từng admin.
	 *
	 * @return string
	 */
	private function flash_key() {
		return 'mt_sec_2fa_flash_' . get_current_user_id();
	}

	/**
	 * Nút thao tác (form POST riêng).
	 *
	 * @param int    $uid     User ID.
	 * @param string $op      Thao tác.
	 * @param string $label   Nhãn.
	 * @param string $confirm Câu hỏi xác nhận.
	 * @param string $extra   HTML thêm trước nút (đã escape).
	 */
	private function button( $uid, $op, $label, $confirm = '', $extra = '' ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" autocomplete="off" style="margin:0 0 14px;"'
			. ( $confirm ? ' onsubmit="return confirm(' . esc_attr( wp_json_encode( $confirm ) ) . ')"' : '' ) . '>';
		wp_nonce_field( 'mt_sec_2fa_user_' . $uid );
		echo '<input type="hidden" name="action" value="mt_sec_2fa_user"><input type="hidden" name="user_id" value="' . (int) $uid . '"><input type="hidden" name="op" value="' . esc_attr( $op ) . '">';
		echo $extra; // phpcs:ignore -- HTML cố định, đã escape nơi gọi.
		echo '<button class="button' . ( 'disable' === $op ? ' button-link-delete' : '' ) . '">' . esc_html( $label ) . '</button></form>';
	}

	/**
	 * Trang.
	 */
	public function render() {
		if ( ! self::can_manage() ) {
			return;
		}
		nocache_headers();
		$uid  = isset( $_GET['user'] ) ? absint( $_GET['user'] ) : 0;
		$user = $uid ? get_user_by( 'id', $uid ) : false;
		echo '<div class="wrap"><h1>' . esc_html__( '2FA từng tài khoản', 'mt-security' ) . '</h1>';
		if ( empty( $this->s['two_factor'] ) ) {
			echo '<div class="notice notice-warning inline"><p><strong>' . esc_html__( 'Module "Đăng nhập 2 lớp (2FA)" đang TẮT', 'mt-security' ) . '</strong> — '
				. esc_html__( 'khóa đã cài được lưu sẵn nhưng chưa ai bị hỏi mã khi đăng nhập.', 'mt-security' )
				. ' <a href="' . esc_url( admin_url( 'admin.php?page=mt-security' ) ) . '">' . esc_html__( 'Bật ở trang cài đặt', 'mt-security' ) . '</a></p></div>';
		}
		if ( $user ) {
			$this->render_user( $user );
		} else {
			$this->render_list();
		}
		echo '</div>';
	}

	/**
	 * Danh sách tài khoản.
	 */
	private function render_list() {
		$users = get_users( array( 'orderby' => 'login', 'number' => 500 ) );
		$on    = 0;
		$rows  = '';
		foreach ( $users as $u ) {
			$has   = MT_Sec_Two_Factor::has_totp( $u->ID );
			$on   += $has ? 1 : 0;
			$roles = array();
			foreach ( (array) $u->roles as $r ) {
				$names   = wp_roles()->role_names;
				$roles[] = isset( $names[ $r ] ) ? translate_user_role( $names[ $r ] ) : $r;
			}
			$rows .= '<tr><td><strong><a href="' . esc_url( self::url( $u->ID ) ) . '">' . esc_html( $u->user_login ) . '</a></strong></td><td>' . esc_html( $u->display_name ) . '</td><td>' . esc_html( implode( ', ', $roles ) ) . '</td><td>'
				. ( $has ? '<span style="color:#227a22;font-weight:600;">● ' . esc_html__( 'Đang bật', 'mt-security' ) . '</span>' : '<span style="color:#787c82;">○ ' . esc_html__( 'Chưa bật', 'mt-security' ) . '</span>' )
				. '</td><td>' . ( $has ? (int) MT_Sec_Two_Factor::backup_count( $u->ID ) : '–' ) . '</td><td><a class="button button-small" href="' . esc_url( self::url( $u->ID ) ) . '">' . esc_html__( 'Cài đặt', 'mt-security' ) . '</a></td></tr>';
		}
		echo '<p>' . esc_html( sprintf( __( '%1$d/%2$d tài khoản đã bật 2FA.', 'mt-security' ), $on, count( $users ) ) ) . '</p>';
		echo '<table class="wp-list-table widefat striped"><thead><tr><th>' . esc_html__( 'Tên đăng nhập', 'mt-security' ) . '</th><th>' . esc_html__( 'Tên hiển thị', 'mt-security' ) . '</th><th>' . esc_html__( 'Vai trò', 'mt-security' ) . '</th><th>2FA</th><th>' . esc_html__( 'Mã dự phòng còn', 'mt-security' ) . '</th><th></th></tr></thead><tbody>';
		echo $rows; // phpcs:ignore -- Đã escape từng ô.
		echo '</tbody></table>';
	}

	/**
	 * Trang của một tài khoản.
	 *
	 * @param WP_User $user User.
	 */
	private function render_user( $user ) {
		$has   = MT_Sec_Two_Factor::has_totp( $user->ID );
		$flash = get_transient( $this->flash_key() );
		echo '<p><a href="' . esc_url( self::url() ) . '">← ' . esc_html__( 'Tất cả tài khoản', 'mt-security' ) . '</a></p>';
		echo '<h2>' . esc_html( $user->user_login ) . ' <span style="font-weight:400;">(' . esc_html( $user->display_name ) . ')</span></h2>';

		if ( is_array( $flash ) && (int) $flash['user'] === (int) $user->ID ) {
			delete_transient( $this->flash_key() );
			echo '<div class="notice inline notice-' . ( $flash['error'] ? 'error' : 'success' ) . '"><p>' . esc_html( $flash['error'] ? $flash['error'] : $flash['msg'] ) . '</p>';
			if ( ! empty( $flash['secret'] ) ) {
				$tf = new MT_Sec_Two_Factor( $this->s );
				echo '<p><strong>' . esc_html__( 'Khóa nhập vào app xác thực:', 'mt-security' ) . '</strong> <code style="font-size:15px;">' . esc_html( trim( chunk_split( $flash['secret'], 4, ' ' ) ) ) . '</code><br><a href="' . esc_url( $tf->otpauth_uri( $user, $flash['secret'] ), array( 'otpauth' ) ) . '">' . esc_html__( 'Mở trong app xác thực (trên điện thoại)', 'mt-security' ) . '</a></p>';
			}
			if ( ! empty( $flash['codes'] ) ) {
				echo '<p><strong>' . esc_html__( 'Mã dự phòng (mỗi mã dùng một lần):', 'mt-security' ) . '</strong></p><pre style="font-size:14px;line-height:1.8;">' . esc_html( implode( "\n", $flash['codes'] ) ) . '</pre>';
			}
			if ( ! empty( $flash['secret'] ) || ! empty( $flash['codes'] ) ) {
				echo '<p><strong>' . esc_html__( 'Lưu và gửi riêng cho chủ tài khoản ngay — trang này không hiện lại.', 'mt-security' ) . '</strong></p>';
			}
			echo '</div>';
		}

		echo '<p>' . ( $has
			? '<span style="color:#227a22;font-weight:600;">● ' . esc_html__( 'ĐANG BẬT', 'mt-security' ) . '</span> — ' . esc_html( sprintf( __( 'còn %d mã dự phòng', 'mt-security' ), MT_Sec_Two_Factor::backup_count( $user->ID ) ) )
			: '○ ' . esc_html__( 'Chưa bật 2FA', 'mt-security' ) ) . '</p>';

		$replace = $has ? __( 'Thay khóa đang dùng? App xác thực và mã dự phòng hiện tại của người này sẽ không dùng được nữa.', 'mt-security' ) : '';
		echo '<h3>' . esc_html__( 'Nhập khóa có sẵn', 'mt-security' ) . '</h3>';
		$this->button( $user->ID, 'set', $has ? __( 'Thay khóa', 'mt-security' ) : __( 'Lưu và bật', 'mt-security' ), $replace, '<input type="text" name="secret" class="regular-text code" required autocomplete="off" spellcheck="false" placeholder="ABCD EFGH IJKL MNOP" aria-label="' . esc_attr__( 'Khóa 2FA', 'mt-security' ) . '"> ' );
		echo '<h3>' . esc_html__( 'Hoặc tạo khóa mới', 'mt-security' ) . '</h3>';
		$this->button( $user->ID, 'generate', __( 'Tạo khóa mới và bật', 'mt-security' ), $replace );
		if ( $has ) {
			echo '<h3>' . esc_html__( 'Khác', 'mt-security' ) . '</h3>';
			$this->button( $user->ID, 'backup', __( 'Tạo lại mã dự phòng', 'mt-security' ) );
			$this->button( $user->ID, 'disable', __( 'Tắt 2FA tài khoản này', 'mt-security' ), __( 'Tắt 2FA? Tài khoản này sẽ chỉ còn mật khẩu.', 'mt-security' ) );
		}
	}
}
