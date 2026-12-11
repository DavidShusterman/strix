<?php
// Test fixtures for php/injection.yaml. Sample code only; never executed.

function wp_cases($id, $name, $ids) {
    global $wpdb;
    $table_name = $wpdb->prefix . 'bookings';
    // ruleid: 8200.php.wpdb-unprepared-query
    $rows = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}bookings WHERE customer = '$name'");
    // ruleid: 8200.php.wpdb-unprepared-query
    $wpdb->query("DELETE FROM $table_name WHERE id = " . $id);
    // ruleid: 8200.php.wpdb-unprepared-query
    $count = $wpdb->get_var("SELECT COUNT(*) FROM " . $wpdb->posts . " WHERE post_author = " . $id);
    // ok: 8200.php.wpdb-unprepared-query
    $rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}bookings WHERE customer = %s", $name));
    // ok: 8200.php.wpdb-unprepared-query
    $all = $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_status = 'publish'");
    // ok: 8200.php.wpdb-unprepared-query
    $all = $wpdb->get_results("SELECT * FROM $table_name ORDER BY id DESC");
    // ok: 8200.php.wpdb-unprepared-query
    $wpdb->query("DELETE FROM $table_name WHERE id = " . intval($id));
    $sql = $wpdb->prepare("SELECT * FROM $table_name WHERE id = %d", $id);
    // ok: 8200.php.wpdb-unprepared-query
    $row = $wpdb->get_row($sql);
}

function laravel_cases($min, $column, $id) {
    // ruleid: 8200.php.laravel-raw-sql-interpolation
    $a = DB::select("SELECT * FROM products WHERE price > $min");
    // ruleid: 8200.php.laravel-raw-sql-interpolation
    $b = Product::whereRaw("price > " . $min)->get();
    // ruleid: 8200.php.laravel-raw-sql-interpolation
    $c = DB::table('products')->orderByRaw("$column DESC")->get();
    // ok: 8200.php.laravel-raw-sql-interpolation
    $d = DB::select('SELECT * FROM products WHERE price > ?', [$min]);
    // ok: 8200.php.laravel-raw-sql-interpolation
    $e = Product::whereRaw('price > ?', [$min])->get();
    // ok: 8200.php.laravel-raw-sql-interpolation
    $f = Product::where('id', $id)->first();
    // ok: 8200.php.laravel-raw-sql-interpolation
    $g = DB::table('products')->select(DB::raw('count(*) as total'))->get();
}

function shell_cases($file, $dir) {
    // ruleid: 8200.php.shell-command-dynamic
    exec("convert $file -resize 200x200 thumb.png");
    // ruleid: 8200.php.shell-command-dynamic
    $out = shell_exec('tar -czf backup.tgz ' . $dir);
    // ruleid: 8200.php.shell-command-dynamic
    system("rm -rf /tmp/cache/" . $dir);
    // ok: 8200.php.shell-command-dynamic
    exec("convert " . escapeshellarg($file) . " -resize 200x200 thumb.png");
    // ok: 8200.php.shell-command-dynamic
    $out = shell_exec('df -h');
    // ok: 8200.php.shell-command-dynamic
    system("uptime");
}

function eval_cases($code, $payload) {
    // ruleid: 8200.php.eval-dynamic-code
    eval($code);
    // ruleid: 8200.php.eval-dynamic-code
    eval(base64_decode('ZWNobyAiZml4dHVyZSI7'));
    // ruleid: 8200.php.eval-dynamic-code
    eval("return " . $payload . ";");
    // ok: 8200.php.eval-dynamic-code
    eval('return 1 + 1;');
    // ok: 8200.php.eval-dynamic-code
    $v = json_decode($payload, true);
    // ok: 8200.php.eval-dynamic-code
    $result = $calculator->evaluate($code);
}

function preg_cases($text) {
    // ruleid: 8200.php.preg-replace-eval-modifier
    $a = preg_replace('/\[b\](.*?)\[\/b\]/e', 'strtoupper("$1")', $text);
    // ruleid: 8200.php.preg-replace-eval-modifier
    $b = preg_replace("#<name>(.*)</name>#ie", 'ucfirst("\\1")', $text);
    // ok: 8200.php.preg-replace-eval-modifier
    $c = preg_replace('/\s+/', ' ', $text);
    // ok: 8200.php.preg-replace-eval-modifier
    $d = preg_replace('/the/i', 'a', $text);
    // ok: 8200.php.preg-replace-eval-modifier
    $e = preg_replace_callback('/\d+/', function ($m) { return $m[0] * 2; }, $text);
    // ok: 8200.php.preg-replace-eval-modifier
    $f = preg_replace('/(one|three)/', 'x', $text);
}

function xml_cases($xml) {
    // ruleid: 8200.php.xxe-libxml-noent
    $a = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);
    $doc = new DOMDocument();
    // ruleid: 8200.php.xxe-libxml-noent
    $doc->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);
    // ruleid: 8200.php.xxe-libxml-noent
    libxml_disable_entity_loader(false);
    // ok: 8200.php.xxe-libxml-noent
    $b = simplexml_load_string($xml);
    // ok: 8200.php.xxe-libxml-noent
    $doc->loadXML($xml, LIBXML_NONET);
    // ok: 8200.php.xxe-libxml-noent
    libxml_disable_entity_loader(true);
}
