<?php
/**
 * Đóng gói bản phát hành MT Security: tạo mt-security.zip và update.json
 * (phiên bản, SHA-256 của zip, md5 từng file) cho nút "Cập nhật ngay".
 *
 * Cách dùng (tại thư mục gốc repo):
 *   1. Tăng "Version" và MT_SEC_VERSION trong mt-security/mt-security.php, ghi changelog trong readme.txt.
 *   2. php build-release.php
 *   3. Commit cả mt-security.zip và update.json rồi đẩy lên main.
 */

if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}

$root = __DIR__;
$dir  = $root . '/mt-security';
$main = file_get_contents( $dir . '/mt-security.php' );
$read = file_get_contents( $dir . '/readme.txt' );

preg_match( '/^\s*\*\s*Version:\s*(\S+)/mi', $main, $v );
preg_match( "/define\(\s*'MT_SEC_VERSION',\s*'([^']+)'/", $main, $c );
preg_match( '/^\s*\*\s*Requires at least:\s*(\S+)/mi', $main, $req );
preg_match( '/^\s*\*\s*Requires PHP:\s*(\S+)/mi', $main, $php );
preg_match( '/^Tested up to:\s*(\S+)/mi', $read, $tested );
preg_match( '/^Stable tag:\s*(\S+)/mi', $read, $stable );

$version = $v[1] ?? '';
if ( '' === $version || ( $c[1] ?? '' ) !== $version || ( $stable[1] ?? '' ) !== $version ) {
	fwrite( STDERR, "Phiên bản không khớp: header={$version}, MT_SEC_VERSION=" . ( $c[1] ?? '?' ) . ', Stable tag=' . ( $stable[1] ?? '?' ) . "\n" );
	exit( 1 );
}

// Danh sách file (sắp xếp cố định).
$files = array();
$it    = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ) );
foreach ( $it as $f ) {
	if ( $f->isFile() && '.DS_Store' !== $f->getFilename() ) {
		$rel           = str_replace( '\\', '/', substr( $f->getPathname(), strlen( $dir ) + 1 ) );
		$files[ $rel ] = $f->getPathname();
	}
}
ksort( $files );

// Zip với thời gian cố định -> cùng nội dung cho ra cùng hash.
$zip_path = $root . '/mt-security.zip';
@unlink( $zip_path );
$zip = new ZipArchive();
if ( true !== $zip->open( $zip_path, ZipArchive::CREATE ) ) {
	fwrite( STDERR, "Không tạo được zip\n" );
	exit( 1 );
}
$zip->addEmptyDir( 'mt-security' );
$md5 = array();
foreach ( $files as $rel => $abs ) {
	$name = 'mt-security/' . $rel;
	$zip->addFile( $abs, $name );
	$zip->setMtimeName( $name, 1704067200 ); // 2024-01-01.
	$md5[ $rel ] = md5_file( $abs );
}
$zip->close();

$manifest = array(
	'version'      => $version,
	'released'     => gmdate( 'Y-m-d H:i:s' ),
	'requires'     => $req[1] ?? '',
	'requires_php' => $php[1] ?? '',
	'tested'       => $tested[1] ?? '',
	'sha256'       => hash_file( 'sha256', $zip_path ),
	'files'        => $md5,
);
file_put_contents( $root . '/update.json', json_encode( $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n" );

echo "MT Security {$version}\n  mt-security.zip  sha256 {$manifest['sha256']}\n  update.json      " . count( $md5 ) . " file\n";
