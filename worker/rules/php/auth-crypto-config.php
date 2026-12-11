<?php
// Test fixtures for php/auth-crypto-config.yaml. Sample code only; all
// credentials below are fake fixture strings.

function hash_cases($password, $user, $file) {
    // ruleid: 8200.php.weak-password-hash
    $h1 = md5($password);
    // ruleid: 8200.php.weak-password-hash
    $h2 = sha1($salt . $_POST['password']);
    // ruleid: 8200.php.weak-password-hash
    $h3 = hash('md5', $user->pwd);
    // ok: 8200.php.weak-password-hash
    $etag = md5($file);
    // ok: 8200.php.weak-password-hash
    $h4 = password_hash($password, PASSWORD_DEFAULT);
    // ok: 8200.php.weak-password-hash
    $h5 = hash('sha256', $file);
}

function random_cases($user) {
    // ruleid: 8200.php.insecure-random-security-token
    $reset_token = md5(uniqid());
    // ruleid: 8200.php.insecure-random-security-token
    $otp = rand(100000, 999999);
    // ruleid: 8200.php.insecure-random-security-token
    $user->api_key = substr(str_shuffle('abcdefghijklmnopqrstuvwxyz0123456789'), 0, 20);
    // ok: 8200.php.insecure-random-security-token
    $token = bin2hex(random_bytes(32));
    // ok: 8200.php.insecure-random-security-token
    $delay = rand(1, 5);
    // ok: 8200.php.insecure-random-security-token
    $otp_code = random_int(100000, 999999);
    // ok: 8200.php.insecure-random-security-token
    $banner = $banners[array_rand($banners)];
}

function cipher_cases($data, $key, $iv) {
    // ruleid: 8200.php.cipher-ecb-mode
    $c1 = openssl_encrypt($data, 'aes-128-ecb', $key);
    // ruleid: 8200.php.cipher-ecb-mode
    $p1 = openssl_decrypt($data, "AES-256-ECB", $key, OPENSSL_RAW_DATA);
    // ruleid: 8200.php.cipher-ecb-mode
    $c2 = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_ECB);
    // ok: 8200.php.cipher-ecb-mode
    $c3 = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
    // ok: 8200.php.cipher-ecb-mode
    $c4 = openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv);
}

function tls_cases($ch, $url) {
    // ruleid: 8200.php.tls-verification-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    // ruleid: 8200.php.tls-verification-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
    // ruleid: 8200.php.tls-verification-disabled
    $resp = wp_remote_get($url, array('timeout' => 10, 'sslverify' => false));
    // ruleid: 8200.php.tls-verification-disabled
    $client = new \GuzzleHttp\Client(['base_uri' => $url, 'verify' => false]);
    // ok: 8200.php.tls-verification-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    // ok: 8200.php.tls-verification-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
    // ok: 8200.php.tls-verification-disabled
    $resp = wp_remote_get($url, array('timeout' => 10));
    // ok: 8200.php.tls-verification-disabled
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
}

// ruleid: 8200.php.hardcoded-database-password
$conn = mysqli_connect('localhost', 'app', 'fixture-db-pass-not-real', 'shop');
// ruleid: 8200.php.hardcoded-database-password
$pdo = new PDO('mysql:host=localhost;dbname=shop', 'app', 'fixture-db-pass-not-real');
// ruleid: 8200.php.hardcoded-database-password
define('DB_PASSWORD', 'fixture-db-pass-not-real');
// ok: 8200.php.hardcoded-database-password
$conn = mysqli_connect(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS'), 'shop');
// ok: 8200.php.hardcoded-database-password
$pdo = new PDO($dsn, $config['user'], $config['password']);
// ok: 8200.php.hardcoded-database-password
define('DB_PASSWORD', 'password_here');
// ok: 8200.php.hardcoded-database-password
define('DB_PASSWORD', '');
// ok: 8200.php.hardcoded-database-password
define('DB_NAME', 'shop');

// ruleid: 8200.php.phpinfo-exposed
phpinfo();
// ruleid: 8200.php.phpinfo-exposed
phpinfo(INFO_ALL);
// ok: 8200.php.phpinfo-exposed
echo phpversion();
// ok: 8200.php.phpinfo-exposed
$info = php_uname();
