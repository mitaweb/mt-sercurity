<?php
/**
 * Dọn dẹp khi gỡ plugin.
 *
 * @package MT_Security
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'mt_security_settings' );
delete_option( 'mt_sec_fw_blocked' );
delete_option( 'mt_sec_bf_locks' );
delete_option( 'mt_sec_blocked_regs' );
delete_option( 'mt_sec_blocked_admins' );
delete_option( 'mt_sec_authorized_admins' );
delete_option( 'mt_sec_activity_log' );
delete_option( 'mt_sec_scan_report' );
delete_option( 'mt_sec_scan_mailed' );
delete_option( 'mt_sec_file_baseline' );
delete_option( 'mt_sec_dropin_window' );
delete_site_transient( 'mt_sec_update_manifest' );
wp_clear_scheduled_hook( 'mt_sec_daily_scan' );

// Gỡ khối chặn PHP trong uploads/.htaccess.
if ( ! defined( 'MT_SEC_DIR' ) ) {
	define( 'MT_SEC_DIR', plugin_dir_path( __FILE__ ) );
}
if ( ! defined( 'MT_SEC_OPTION' ) ) {
	define( 'MT_SEC_OPTION', 'mt_security_settings' );
}
require_once MT_SEC_DIR . 'includes/class-mt-scanner.php';
MT_Sec_Scanner::unprotect_uploads_dir();

global $wpdb;

// Xóa các transient brute-force/2fa còn sót.
$wpdb->query(
	"DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_mt_sec_%' OR option_name LIKE '_transient_timeout_mt_sec_%'"
);

// Xóa user meta của 2FA.
delete_metadata( 'user', 0, 'mt_sec_2fa_secret', '', true );
delete_metadata( 'user', 0, 'mt_sec_2fa_active', '', true );
delete_metadata( 'user', 0, 'mt_sec_2fa_last', '', true );
delete_metadata( 'user', 0, 'mt_sec_2fa_backup', '', true );
delete_metadata( 'user', 0, 'mt_sec_2fa_last_step', '', true );
