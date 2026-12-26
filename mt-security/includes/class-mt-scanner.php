<?php
/**
 * Bộ quét toàn vẹn: file lõi, plugin, webshell, mu-plugins, plugin bị giấu, cấu hình nguy hiểm;
 * và khối chặn PHP trong uploads. Chỉ nạp khi quét (cron / nút "Quét ngay") hoặc trong wp-admin.
 *
 * @package MT_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once MT_SEC_DIR . 'includes/class-mt-integrity.php';

class MT_Sec_Scanner {

	const HTACCESS_MARKER = 'MT Security';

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
		$block = "# BEGIN " . self::HTACCESS_MARKER . "\n"
			. "# Chặn chạy file PHP trong uploads (chống webshell)\n"
			. "<FilesMatch \"\\.(?i:php[0-9]?|phtml|phar|pht|phps|cgi|pl|py|sh|shtml)$\">\n"
			. "  <IfModule mod_authz_core.c>\n    Require all denied\n  </IfModule>\n"
			. "  <IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n  </IfModule>\n"
			. "</FilesMatch>\n"
			. "<IfModule mod_php.c>\n  php_flag engine off\n</IfModule>\n"
			. "<IfModule mod_php7.c>\n  php_flag engine off\n</IfModule>\n"
			. "# END " . self::HTACCESS_MARKER . "\n";
		if ( false !== strpos( $current, $block ) ) {
			return true;
		}
		// Khối cũ bị sửa/rút ruột -> bỏ đi, ghi lại khối chuẩn.
		$current = self::strip_block( $current );
		$new     = '' === $current ? $block : $current . "\n\n" . $block;
		return false !== @file_put_contents( $file, $new ); // phpcs:ignore
	}

	/**
	 * Gỡ khối của MT Security khỏi nội dung .htaccess.
	 *
	 * @param string $content Nội dung.
	 * @return string
	 */
	private static function strip_block( $content ) {
		$m = preg_quote( self::HTACCESS_MARKER, '/' );
		return trim( (string) preg_replace( '/\n*# BEGIN ' . $m . '.*?# END ' . $m . "\n?/s", "\n", $content ) );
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
		$new = self::strip_block( $c );
		if ( '' === $new ) {
			@unlink( $file ); // phpcs:ignore
		} else {
			@file_put_contents( $file, $new . "\n" ); // phpcs:ignore
		}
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
			'upload_config'   => array(),
			'rogue_admins'    => array(),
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
		$this->scan_admins( $report );

		update_option( MT_Sec_Integrity::REPORT_OPTION, $report, false );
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
		// Đang chạy trước, rồi tới plugin đã tắt: file của plugin tắt vẫn gọi thẳng qua URL được.
		$files = array_unique( array_merge( (array) get_option( 'active_plugins', array() ), array_keys( $all ) ) );
		$done  = 0;
		foreach ( $files as $file ) {
			$slug = dirname( $file );
			if ( MT_SEC_BASENAME === $file ) {
				$this->scan_self( $report );
				continue;
			}
			if ( '.' === $slug || empty( $all[ $file ]['Version'] ) || $done >= 60 ) {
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
		$old = get_option( MT_Sec_Integrity::FILES_BASELINE, false );
		if ( ! is_array( $old ) ) {
			update_option( MT_Sec_Integrity::FILES_BASELINE, $now, false );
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
			update_option( MT_Sec_Integrity::FILES_BASELINE, $old, false );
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
		// File cấu hình khiến ảnh (.jpg...) chạy được như PHP.
		foreach ( self::list_php( $up['basedir'], 200, '/^\.(htaccess|user\.ini)$|^php\.ini$/i' ) as $abs ) {
			$body = '.htaccess' === strtolower( basename( $abs ) ) ? (string) file_get_contents( $abs, false, null, 0, 65536 ) : '';
			if ( '' === $body && '.htaccess' === strtolower( basename( $abs ) ) ) {
				continue;
			}
			if ( '' === $body || preg_match( '/auto_(prepend|append)_file|^\s*(addhandler|addtype|sethandler)\b[^\n]*(php|cgi)/im', $body ) ) {
				$report['upload_config'][] = 'uploads/' . self::rel( $abs, $up['basedir'] );
			}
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
		if ( $raw && MT_Sec_Integrity::is_privileged_role( $raw ) ) {
			$report['bad_options'][] = 'default_role = ' . $raw;
			// Bộ lọc option_default_role trả về 'subscriber' nên trang Cài đặt không lưu đè được
			// giá trị xấu trong DB -> sửa thẳng tại đây.
			if ( ! empty( $this->s['lock_critical_options'] ) && MT_Sec_Integrity::is_privileged_role( $raw, true ) ) {
				$wpdb->update( $wpdb->options, array( 'option_value' => 'subscriber' ), array( 'option_name' => 'default_role' ) );
				wp_cache_delete( 'alloptions', 'options' );
				wp_cache_delete( 'default_role', 'options' );
				$report['bad_options'][ count( $report['bad_options'] ) - 1 ] .= ' → ' . __( 'đã tự sửa về subscriber', 'mt-security' );
				$raw = 'subscriber';
			}
		}
		$reg = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", 'users_can_register' ) );
		if ( '1' === (string) $reg && $raw && 'subscriber' !== $raw && 'customer' !== $raw ) {
			$report['bad_options'][] = 'users_can_register = 1 + default_role = ' . $raw;
		}
	}

	/**
	 * Admin chưa duyệt hoặc bị ẩn. Bắt cả tài khoản chèn thẳng vào DB, không qua hook nào của WordPress.
	 *
	 * @param array $report Báo cáo.
	 */
	private function scan_admins( &$report ) {
		if ( empty( $this->s['user_guard'] ) || empty( $this->s['guard_admins'] ) || ! MT_Sec_User_Guard::has_baseline() ) {
			return;
		}
		foreach ( ( new MT_Sec_User_Guard( $this->s ) )->get_admin_report() as $r ) {
			if ( ! $r['authorized'] || $r['hidden'] ) {
				$report['rogue_admins'][] = $r['login'] . ' (' . $r['email'] . ')';
			}
		}
	}

	/**
	 * Liệt kê file có đuôi PHP, hoặc khớp mẫu tên cho trước (đệ quy, có giới hạn).
	 *
	 * @param string $dir   Thư mục.
	 * @param int    $limit Số kết quả tối đa.
	 * @param string $match Mẫu tên file.
	 * @return string[]
	 */
	public static function list_php( $dir, $limit, $match = '/\.(php[0-9]?|phtml|phar|pht)$/i' ) {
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
				if ( $f->isFile() && preg_match( $match, $f->getFilename() ) ) {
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
			'upload_config'   => __( 'File cấu hình lạ trong uploads (cho ảnh chạy như PHP)', 'mt-security' ),
			'rogue_admins'    => __( 'Tài khoản quản trị chưa duyệt / bị ẩn', 'mt-security' ),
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
}
