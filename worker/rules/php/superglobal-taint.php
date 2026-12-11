<?php
// Test fixtures for php/superglobal-taint.yaml. All code here is deliberately
// vulnerable or deliberately safe sample code; it is never executed.

// ---------- SQL injection ----------
$id = $_GET['id'];
// ruleid: 8200.php.sql-injection-request-input
$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
// ruleid: 8200.php.sql-injection-request-input
$res = $pdo->query("SELECT * FROM users WHERE name = '{$_POST['name']}'");
$email = $_REQUEST['email'];
// ruleid: 8200.php.sql-injection-request-input
$row = $wpdb->get_row("SELECT * FROM {$wpdb->users} WHERE user_email = '$email'");
// ruleid: 8200.php.sql-injection-request-input
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = $id");
// ruleid: 8200.php.sql-injection-request-input
$users = DB::select("SELECT * FROM users WHERE name = '" . $request->input('name') . "'");
// ok: 8200.php.sql-injection-request-input
$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . intval($id));
// ok: 8200.php.sql-injection-request-input
$row = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->users} WHERE user_email = %s", $email));
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
// ok: 8200.php.sql-injection-request-input
$stmt->execute([$id]);
// ok: 8200.php.sql-injection-request-input
$res = mysqli_query($conn, "SELECT * FROM users WHERE name = '" . mysqli_real_escape_string($conn, $_POST['name']) . "'");
// ok: 8200.php.sql-injection-request-input
$res = $pdo->query("SELECT COUNT(*) FROM users");

// ---------- command injection ----------
$host = $_GET['host'];
// ruleid: 8200.php.command-injection-request-input
system("ping -c 1 " . $host);
// ruleid: 8200.php.command-injection-request-input
exec("nslookup {$_POST['domain']}", $out);
// ruleid: 8200.php.command-injection-request-input
$listing = `ls -la $host`;
// ruleid: 8200.php.command-injection-request-input
$o = shell_exec("convert " . $_REQUEST['file'] . " out.png");
// ok: 8200.php.command-injection-request-input
system("ping -c 1 " . escapeshellarg($host));
// ok: 8200.php.command-injection-request-input
exec("uptime", $out);
// ok: 8200.php.command-injection-request-input
$o = shell_exec("df -h");

// ---------- code injection ----------
// ruleid: 8200.php.code-injection-request-input
eval($_POST['code']);
$expr = $_GET['expr'];
// ruleid: 8200.php.code-injection-request-input
eval("\$result = " . $expr . ";");
// ruleid: 8200.php.code-injection-request-input
call_user_func($_GET['callback'], $arg);
// ok: 8200.php.code-injection-request-input
eval('$x = 1;');
// ok: 8200.php.code-injection-request-input
$data = json_decode($_POST['code'], true);
// ok: 8200.php.code-injection-request-input
call_user_func('known_handler', $_GET['arg']);

// ---------- unserialize ----------
// ruleid: 8200.php.unserialize-request-input
$prefs = unserialize($_COOKIE['prefs']);
// ruleid: 8200.php.unserialize-request-input
$obj = unserialize(base64_decode($_POST['state']));
// ok: 8200.php.unserialize-request-input
$prefs = json_decode($_COOKIE['prefs'], true);
// ok: 8200.php.unserialize-request-input
$cached = unserialize(file_get_contents('/var/cache/app/menu.ser'));

// ---------- extract ----------
// ruleid: 8200.php.extract-request-input
extract($_REQUEST);
// ruleid: 8200.php.extract-request-input
extract($_POST);
// ruleid: 8200.php.extract-request-input
parse_str($_SERVER['QUERY_STRING']);
// ok: 8200.php.extract-request-input
extract($defaults);
// ok: 8200.php.extract-request-input
parse_str($_SERVER['QUERY_STRING'], $params);
// ok: 8200.php.extract-request-input
extract(array('a' => 1, 'b' => 2));

// ---------- XSS ----------
$name = $_GET['name'];
// ruleid: 8200.php.xss-echo-request-input
echo "<h1>Hello " . $name . "</h1>";
// ruleid: 8200.php.xss-echo-request-input
echo "<input name=\"q\" value=\"{$_POST['q']}\">";
// ruleid: 8200.php.xss-echo-request-input
print $_REQUEST['msg'];
// ruleid: 8200.php.xss-echo-request-input
printf("<p>%s</p>", $_COOKIE['nick']);
// ok: 8200.php.xss-echo-request-input
echo "<h1>Hello " . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . "</h1>";
// ok: 8200.php.xss-echo-request-input
echo esc_html($_GET['name']);
// ok: 8200.php.xss-echo-request-input
echo "<p>Page " . intval($_GET['page']) . "</p>";
// ok: 8200.php.xss-echo-request-input
echo "<p>Static text</p>";
// ok: 8200.php.xss-echo-request-input
echo esc_attr(sanitize_text_field($_POST['q']));

// ---------- file inclusion ----------
// ruleid: 8200.php.file-inclusion-request-input
include $_GET['page'] . '.php';
$tpl = $_REQUEST['template'];
// ruleid: 8200.php.file-inclusion-request-input
require_once "templates/" . $tpl;
// ruleid: 8200.php.file-inclusion-request-input
include("lang/{$_COOKIE['lang']}.php");
// ok: 8200.php.file-inclusion-request-input
include 'templates/header.php';
// ok: 8200.php.file-inclusion-request-input
require_once __DIR__ . '/vendor/autoload.php';
$pages = array('home' => 'home.php', 'about' => 'about.php');
// ok: 8200.php.file-inclusion-request-input
include 'pages/' . $pages['home'];

// ---------- path traversal ----------
// ruleid: 8200.php.path-traversal-request-input
$content = file_get_contents("uploads/" . $_GET['file']);
$f = $_POST['filename'];
// ruleid: 8200.php.path-traversal-request-input
unlink("/var/www/uploads/$f");
// ruleid: 8200.php.path-traversal-request-input
readfile($_REQUEST['doc']);
// ok: 8200.php.path-traversal-request-input
$content = file_get_contents("uploads/" . basename($_GET['file']));
// ok: 8200.php.path-traversal-request-input
$content = file_get_contents("config/defaults.json");
// ok: 8200.php.path-traversal-request-input
file_put_contents("/var/log/app/messages.log", $_POST['message'], FILE_APPEND);

// ---------- SSRF ----------
// ruleid: 8200.php.ssrf-request-input
$ch = curl_init($_GET['url']);
$target = $_POST['webhook'];
// ruleid: 8200.php.ssrf-request-input
curl_setopt($ch, CURLOPT_URL, $target);
// ruleid: 8200.php.ssrf-request-input
$resp = wp_remote_get("http://" . $_REQUEST['host'] . "/status");
// ok: 8200.php.ssrf-request-input
$ch = curl_init("https://api.example.com/users/" . $_GET['id']);
// ok: 8200.php.ssrf-request-input
$resp = wp_remote_get("https://api.example.com/health");
// ok: 8200.php.ssrf-request-input
curl_setopt($ch, CURLOPT_URL, "https://api.example.com/items?q=" . urlencode($_GET['q']));

// ---------- open redirect ----------
// ruleid: 8200.php.open-redirect-request-input
header("Location: " . $_GET['next']);
$back = $_REQUEST['return'];
// ruleid: 8200.php.open-redirect-request-input
header("Location: $back");
// ruleid: 8200.php.open-redirect-request-input
wp_redirect($_GET['redirect_to']);
// ok: 8200.php.open-redirect-request-input
header("Location: /dashboard.php");
// ok: 8200.php.open-redirect-request-input
header("Location: /item.php?id=" . $_GET['id']);
// ok: 8200.php.open-redirect-request-input
wp_safe_redirect($_GET['redirect_to']);
// ok: 8200.php.open-redirect-request-input
header("Content-Disposition: attachment; filename=" . $_GET['name']);

// ---------- file upload ----------
// ruleid: 8200.php.file-upload-user-controlled-name
move_uploaded_file($_FILES['doc']['tmp_name'], "uploads/" . $_FILES['doc']['name']);
$fname = basename($_FILES['avatar']['name']);
// ruleid: 8200.php.file-upload-user-controlled-name
move_uploaded_file($_FILES['avatar']['tmp_name'], $upload_dir . $fname);
$ext = pathinfo($_FILES['img']['name'], PATHINFO_EXTENSION);
// ruleid: 8200.php.file-upload-user-controlled-name
move_uploaded_file($_FILES['img']['tmp_name'], "uploads/" . uniqid() . "." . $ext);
// ok: 8200.php.file-upload-user-controlled-name
move_uploaded_file($_FILES['img']['tmp_name'], "/var/uploads/" . bin2hex(random_bytes(16)) . ".jpg");
// ok: 8200.php.file-upload-user-controlled-name
move_uploaded_file($_FILES['img']['tmp_name'], $storage_dir . "/" . $generated_name);
