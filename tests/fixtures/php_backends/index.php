<?php
/* Synthetic application corpus. No production data, external network or database. */
$case = $_GET['case'] ?? 'inspect';
header('Content-Type: application/json');
function result($value) { echo json_encode($value, JSON_THROW_ON_ERROR); }
switch ($case) {
case 'profile':
    $modules = get_loaded_extensions(); sort($modules);
    $ini = [];
    foreach (['memory_limit', 'post_max_size', 'upload_max_filesize', 'max_execution_time',
              'output_buffering', 'variables_order', 'expose_php', 'register_argc_argv',
              'opcache.enable', 'opcache.memory_consumption', 'opcache.interned_strings_buffer',
              'opcache.validate_timestamps', 'opcache.jit', 'opcache.jit_buffer_size'] as $key) {
        $ini[$key] = ini_get($key);
    }
    result(['version' => PHP_VERSION, 'zend' => zend_version(), 'sapi' => PHP_SAPI, 'modules' => $modules,
            'ini' => $ini, 'opcache' => function_exists('opcache_get_status') && opcache_get_status() !== false,
            'apis' => ['getallheaders' => function_exists('getallheaders'),
                       'fastcgi_finish_request' => function_exists('fastcgi_finish_request')]]);
    break;
case 'inspect':
    // Editing $_SERVER must not mutate the authenticated request-header snapshot.
    $originalHost = $_SERVER['HTTP_HOST']; $_SERVER['HTTP_HOST'] = 'forged.invalid';
    $all = getallheaders(); $alias = apache_request_headers();
    $_SERVER['HTTP_HOST'] = $originalHost;
    $selectedHeaders = [];
    foreach (['Host', 'Content-Type', 'Content-Length', 'Cookie', 'Authorization',
              'X-Note', 'Proxy', 'X-Forwarded-For', 'X-Forwarded-Proto'] as $name) {
        $selectedHeaders[$name] = $all[$name] ?? null;
    }
    $server = [];
    foreach (['REQUEST_METHOD', 'REQUEST_URI', 'QUERY_STRING', 'SCRIPT_NAME', 'PHP_SELF',
              'SERVER_NAME', 'SERVER_PORT', 'SERVER_PROTOCOL', 'REMOTE_ADDR', 'HTTPS',
              'REQUEST_SCHEME', 'HTTP_HOST', 'HTTP_X_NOTE', 'HTTP_PROXY',
              'HTTP_AUTHORIZATION', 'PHP_AUTH_USER', 'PHP_AUTH_PW'] as $key) {
        $server[$key] = $_SERVER[$key] ?? null;
    }
    result(['server' => $server, 'headers' => $selectedHeaders, 'headers_alias' => $all === $alias,
            'get' => $_GET, 'post' => $_POST, 'cookies' => $_COOKIE,
            'raw' => bin2hex(file_get_contents('php://input'))]);
    break;
case 'session':
    session_start(); $_SESSION['visits'] = ($_SESSION['visits'] ?? 0) + 1;
    result(['visits' => $_SESSION['visits']]); session_write_close();
    break;
case 'upload':
    $file = $_FILES['document'];
    result(['error' => $file['error'], 'size' => $file['size'], 'name' => $file['name'],
            'uploaded' => is_uploaded_file($file['tmp_name']),
            'sha256' => hash_file('sha256', $file['tmp_name']), 'label' => $_POST['label']]);
    break;
case 'redirect': header('Location: /next?x=1', true, 303); break;
case 'cookies':
    setcookie('first', 'one', ['httponly' => true, 'samesite' => 'Lax']);
    setcookie('second', 'two', ['httponly' => true, 'samesite' => 'Strict']);
    result(['ok' => true]); break;
case 'empty': http_response_code(204); break;
case 'head': header('Content-Length: 7'); echo 'payload'; break;
case 'mutate':
    ini_set('precision', '5'); chdir('/'); putenv('ZUBIO_CORPUS_LEAK=yes');
    $GLOBALS['zubio_corpus_leak'] = true; define('ZUBIO_CORPUS_LEAK', true);
    header('X-Corpus-Leak: yes'); result(['mutated' => true]); break;
case 'clean':
    result(['precision' => ini_get('precision'), 'cwd' => getcwd() === __DIR__,
            'environment' => getenv('ZUBIO_CORPUS_LEAK') ?: null,
            'global' => isset($GLOBALS['zubio_corpus_leak']),
            'constant' => defined('ZUBIO_CORPUS_LEAK')]); break;
case 'failure': throw new RuntimeException('synthetic failure, never return this detail');
case 'trivial': header('Content-Type: text/plain'); echo 'zubio-php-comparison'; break;
case 'warm': usleep(50000); result(['pid' => getmypid()]); break;
case 'compute':
    $value = 'zubio-php-comparison';
    for ($i = 0; $i < 500; $i++) $value = hash('sha256', $value);
    result(['digest' => $value]); break;
default: http_response_code(404); result(['error' => 'unknown case']);
}
