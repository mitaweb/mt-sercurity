<?php
/**
 * Tự cập nhật MT Security từ GitHub (nút "Cập nhật ngay" như plugin WordPress.org).
 *
 * Kênh cập nhật cũng là đích tấn công ("bản cập nhật bị chèn mã"), nên:
 *  - Chỉ tải từ đúng repo cố định qua HTTPS (không nhận URL từ nơi khác).
 *  - Gói zip PHẢI khớp SHA-256 ghi trong update.json, sai là hủy cập nhật.
 *  - update.json kèm md5 từng file để bộ quét phát hiện file MT Security bị sửa.
 *
 * @package MT_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MT_Sec_Updater {

	const REPO          = 'mitaweb/mt-sercurity';
	const BRANCH        = 'main';
	const SLUG          = 'mt-security';
	const CACHE         = 'mt_sec_update_manifest';
	const CACHE_TTL     = 6 * HOUR_IN_SECONDS;
	const FAIL_TTL      = HOUR_IN_SECONDS;

	/**
	 * URL thô trên GitHub.
	 *
	 * @param string $path Đường dẫn trong repo.
	 * @return string
	 */
	public static function raw_url( $path ) {
		return 'https://raw.githubusercontent.com/' . self::REPO . '/' . self::BRANCH . '/' . ltrim( $path, '/' );
	}

	/**
	 * Đăng ký hook.
	 */
	public function run() {
		add_filter( 'pre_set_site_transient_update_plugins', array( $this, 'inject_update' ) );
		add_filter( 'plugins_api', array( $this, 'plugin_info' ), 20, 3 );
		add_filter( 'upgrader_pre_download', array( $this, 'verified_download' ), 10, 4 );
		add_filter( 'upgrader_source_selection', array( $this, 'fix_folder_name' ), 10, 4 );
		add_action( 'admin_post_mt_sec_check_update', array( $this, 'handle_check_now' ) );
	}

	/**
	 * Lấy manifest update.json (có cache).
	 *
	 * @param bool $force Bỏ qua cache.
	 * @return array|null
	 */
	public static function manifest( $force = false ) {
		if ( ! $force ) {
			$cached = get_site_transient( self::CACHE );
			if ( is_array( $cached ) ) {
				return empty( $cached['version'] ) ? null : $cached;
			}
		}
		$res = wp_remote_get(
			self::raw_url( 'update.json' ) . '?t=' . time(), // Né cache CDN khi bấm kiểm tra.
			array( 'timeout' => 10, 'headers' => array( 'Accept' => 'application/json' ) )
		);
		$data = null;
		if ( ! is_wp_error( $res ) && 200 === (int) wp_remote_retrieve_response_code( $res ) ) {
			$json = json_decode( wp_remote_retrieve_body( $res ), true );
			if ( is_array( $json ) && ! empty( $json['version'] ) && ! empty( $json['sha256'] )
				&& preg_match( '/^[0-9a-f]{64}$/', $json['sha256'] ) && preg_match( '/^[0-9][0-9a-z.\-]*$/i', $json['version'] ) ) {
				$data = $json;
			}
		}
		// Thất bại -> nhớ 1 giờ để không gọi GitHub liên tục.
		set_site_transient( self::CACHE, $data ? $data : array(), $data ? self::CACHE_TTL : self::FAIL_TTL );
		return $data;
	}

	/**
	 * URL gói zip — luôn là file cố định trong repo, KHÔNG lấy từ manifest.
	 *
	 * @return string
	 */
	public static function package_url() {
		return self::raw_url( 'mt-security.zip' );
	}

	/**
	 * Có bản mới hơn không.
	 *
	 * @return array|null Manifest nếu có bản mới.
	 */
	public static function available_update() {
		$m = self::manifest();
		return ( $m && version_compare( $m['version'], MT_SEC_VERSION, '>' ) ) ? $m : null;
	}

	/**
	 * Gắn thông tin cập nhật vào transient của WordPress -> hiện nút "Cập nhật ngay".
	 *
	 * @param object $transient Transient update_plugins.
	 * @return object
	 */
	public function inject_update( $transient ) {
		if ( ! is_object( $transient ) || empty( $transient->checked ) ) {
			return $transient;
		}
		$m = self::manifest();
		if ( ! $m ) {
			return $transient;
		}
		$item = (object) array(
			'id'            => 'github.com/' . self::REPO,
			'slug'          => self::SLUG,
			'plugin'        => MT_SEC_BASENAME,
			'new_version'   => $m['version'],
			'url'           => 'https://github.com/' . self::REPO,
			'package'       => self::package_url(),
			'tested'        => isset( $m['tested'] ) ? $m['tested'] : '',
			'requires'      => isset( $m['requires'] ) ? $m['requires'] : '',
			'requires_php'  => isset( $m['requires_php'] ) ? $m['requires_php'] : '',
			'icons'         => array(),
			'banners'       => array(),
		);
		if ( version_compare( $m['version'], MT_SEC_VERSION, '>' ) ) {
			$transient->response[ MT_SEC_BASENAME ] = $item;
			unset( $transient->no_update[ MT_SEC_BASENAME ] );
		} else {
			// Cần có mục no_update để WordPress hiện công tắc "Bật tự động cập nhật".
			$item->new_version                       = MT_SEC_VERSION;
			$transient->no_update[ MT_SEC_BASENAME ] = $item;
			unset( $transient->response[ MT_SEC_BASENAME ] );
		}
		return $transient;
	}

	/**
	 * Popup "Xem chi tiết phiên bản" (changelog lấy từ readme.txt trên GitHub).
	 *
	 * @param false|object $result Kết quả.
	 * @param string       $action Hành động.
	 * @param object       $args   Tham số.
	 * @return false|object
	 */
	public function plugin_info( $result, $action, $args ) {
		if ( 'plugin_information' !== $action || empty( $args->slug ) || self::SLUG !== $args->slug ) {
			return $result;
		}
		$m = self::manifest();
		if ( ! $m ) {
			return $result;
		}
		$changelog = '';
		$res       = wp_remote_get( self::raw_url( 'mt-security/readme.txt' ), array( 'timeout' => 10 ) );
		if ( ! is_wp_error( $res ) && 200 === (int) wp_remote_retrieve_response_code( $res ) ) {
			$changelog = self::changelog_html( wp_remote_retrieve_body( $res ) );
		}
		return (object) array(
			'name'          => 'MT Security',
			'slug'          => self::SLUG,
			'version'       => $m['version'],
			'author'        => 'MT',
			'homepage'      => 'https://github.com/' . self::REPO,
			'requires'      => isset( $m['requires'] ) ? $m['requires'] : '',
			'tested'        => isset( $m['tested'] ) ? $m['tested'] : '',
			'requires_php'  => isset( $m['requires_php'] ) ? $m['requires_php'] : '',
			'last_updated'  => isset( $m['released'] ) ? $m['released'] : '',
			'download_link' => self::package_url(),
			'sections'      => array(
				'description' => '<p>' . esc_html__( 'Bộ bảo mật toàn diện, nhẹ và nhanh cho WordPress.', 'mt-security' ) . '</p>',
				'changelog'   => $changelog ? $changelog : '<p>' . esc_html__( 'Xem trên GitHub.', 'mt-security' ) . '</p>',
			),
		);
	}

	/**
	 * Chuyển phần Changelog của readme.txt sang HTML đơn giản (đã escape).
	 *
	 * @param string $readme Nội dung readme.txt.
	 * @return string
	 */
	public static function changelog_html( $readme ) {
		$pos = strpos( $readme, '== Changelog ==' );
		if ( false === $pos ) {
			return '';
		}
		$lines = preg_split( '/\r?\n/', substr( $readme, $pos + 15 ) );
		$html  = '';
		$in_ul = false;
		foreach ( array_slice( $lines, 0, 120 ) as $line ) {
			$t = trim( $line );
			if ( preg_match( '/^=\s*(.+?)\s*=$/', $t, $mm ) ) {
				$html .= ( $in_ul ? '</ul>' : '' ) . '<h4>' . esc_html( $mm[1] ) . '</h4>';
				$in_ul = false;
			} elseif ( preg_match( '/^\*\s+(.+)$/', $t, $mm ) ) {
				$html .= ( $in_ul ? '' : '<ul>' ) . '<li>' . esc_html( $mm[1] ) . '</li>';
				$in_ul = true;
			} elseif ( '' !== $t ) {
				$html .= ( $in_ul ? '</ul>' : '' ) . '<p>' . esc_html( $t ) . '</p>';
				$in_ul = false;
			}
		}
		$html .= $in_ul ? '</ul>' : '';
		// **đậm** -> <strong>.
		return preg_replace( '/\*\*(.+?)\*\*/', '<strong>$1</strong>', $html );
	}

	/**
	 * Tự tải gói của MT Security và KIỂM TRA SHA-256 trước khi cho WordPress giải nén.
	 *
	 * @param bool|string|WP_Error $reply    Kết quả.
	 * @param string               $package  URL gói.
	 * @param WP_Upgrader          $upgrader Upgrader.
	 * @param array                $extra    Hook extra.
	 * @return bool|string|WP_Error
	 */
	public function verified_download( $reply, $package, $upgrader, $extra = array() ) {
		if ( false !== $reply || self::package_url() !== $package ) {
			return $reply;
		}
		$m = self::manifest( true ); // Luôn lấy manifest mới nhất để so hash.
		if ( ! $m ) {
			return new WP_Error( 'mt_sec_no_manifest', __( 'MT Security: không tải được update.json từ GitHub — hủy cập nhật.', 'mt-security' ) );
		}
		if ( is_object( $upgrader ) && isset( $upgrader->skin ) && method_exists( $upgrader->skin, 'feedback' ) ) {
			$upgrader->skin->feedback( 'downloading_package', $package );
		}
		if ( ! function_exists( 'download_url' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$file = download_url( $package . '?v=' . rawurlencode( $m['version'] ), 300 );
		if ( is_wp_error( $file ) ) {
			return $file;
		}
		$hash = hash_file( 'sha256', $file );
		if ( ! hash_equals( strtolower( $m['sha256'] ), (string) $hash ) ) {
			@unlink( $file ); // phpcs:ignore
			if ( class_exists( 'MT_Sec_Integrity' ) ) {
				( new MT_Sec_Integrity( mt_security()->get_settings() ) )->log( 'update_rejected', 'sha256 ' . substr( (string) $hash, 0, 16 ) . '… ≠ ' . substr( $m['sha256'], 0, 16 ) . '…', true );
			}
			return new WP_Error(
				'mt_sec_bad_hash',
				__( 'MT Security: gói cập nhật KHÔNG khớp mã SHA-256 trong update.json — đã hủy để an toàn. Nếu vừa phát hành bản mới, đợi vài phút (GitHub chưa làm mới cache) rồi thử lại.', 'mt-security' )
			);
		}
		return $file;
	}

	/**
	 * Đảm bảo thư mục sau giải nén trùng tên thư mục plugin đang cài.
	 *
	 * @param string      $source        Thư mục nguồn.
	 * @param string      $remote_source Thư mục giải nén.
	 * @param WP_Upgrader $upgrader      Upgrader.
	 * @param array       $extra         Hook extra.
	 * @return string|WP_Error
	 */
	public function fix_folder_name( $source, $remote_source, $upgrader, $extra = array() ) {
		if ( empty( $extra['plugin'] ) || MT_SEC_BASENAME !== $extra['plugin'] || is_wp_error( $source ) ) {
			return $source;
		}
		global $wp_filesystem;
		$want = trailingslashit( $remote_source ) . dirname( MT_SEC_BASENAME ) . '/';
		if ( untrailingslashit( $source ) === untrailingslashit( $want ) ) {
			return $source;
		}
		if ( ! $wp_filesystem || ! $wp_filesystem->exists( trailingslashit( $source ) . 'mt-security.php' ) ) {
			return new WP_Error( 'mt_sec_bad_package', __( 'MT Security: gói cập nhật không đúng cấu trúc.', 'mt-security' ) );
		}
		return $wp_filesystem->move( $source, $want ) ? $want : new WP_Error( 'mt_sec_rename', __( 'MT Security: không đổi được tên thư mục cập nhật.', 'mt-security' ) );
	}

	/**
	 * Nút "Kiểm tra cập nhật".
	 */
	public function handle_check_now() {
		if ( ! current_user_can( 'update_plugins' ) ) {
			wp_die( esc_html__( 'Bạn không có quyền.', 'mt-security' ), 403 );
		}
		check_admin_referer( 'mt_sec_check_update' );
		self::manifest( true );
		delete_site_transient( 'update_plugins' );
		wp_update_plugins();
		wp_safe_redirect( admin_url( 'admin.php?page=mt-security&mt_sec_checked=1' ) );
		exit;
	}

	/**
	 * md5 từng file của MT Security theo manifest (để bộ quét so sánh).
	 *
	 * @return array|null rel => md5, null nếu không có / khác phiên bản.
	 */
	public static function own_checksums() {
		$m = self::manifest();
		if ( ! $m || empty( $m['files'] ) || ! is_array( $m['files'] ) || MT_SEC_VERSION !== $m['version'] ) {
			return null;
		}
		return $m['files'];
	}
}
