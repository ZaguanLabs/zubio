<?php
declare(strict_types=1);

// Original disposable application fixture; no production files or credentials.
header('Content-Type: application/json');
setcookie('fixture_one', '1', ['path' => '/', 'httponly' => true]);
setcookie('fixture_two', '2', ['path' => '/', 'secure' => true]);

$case = $_GET['case'] ?? 'inspect';
if ($case === 'configuration') {
    echo json_encode([
        'version' => PHP_VERSION,
        'sapi' => PHP_SAPI,
        'fix_pathinfo' => (int)ini_get('cgi.fix_pathinfo'),
    ], JSON_THROW_ON_ERROR);
    exit;
}
if ($case === 'metadata') {
    $metadata = [];
    foreach (['DOCUMENT_ROOT', 'DOCUMENT_URI', 'SCRIPT_FILENAME', 'SCRIPT_NAME',
              'REQUEST_URI', 'REMOTE_ADDR', 'REMOTE_PORT', 'SERVER_ADDR',
              'SERVER_PORT', 'SERVER_NAME', 'SERVER_PROTOCOL', 'HTTPS',
              'HTTP_HOST', 'HTTP_PROXY', 'HTTP_AUTHORIZATION'] as $name) {
        $metadata[$name] = $_SERVER[$name] ?? null;
    }
    echo json_encode($metadata, JSON_THROW_ON_ERROR);
    exit;
}
if ($case === 'redirect') {
    header('Location: /index.php?case=inspect', true, 303);
    exit;
}
if ($case === 'session') {
    session_start();
    $_SESSION['visits'] = ($_SESSION['visits'] ?? 0) + 1;
    echo json_encode(['visits' => $_SESSION['visits']], JSON_THROW_ON_ERROR);
    exit;
}
if ($case === 'upload') {
    $file = $_FILES['document'] ?? null;
    echo json_encode([
        'error' => $file['error'] ?? null,
        'content_length' => $_SERVER['CONTENT_LENGTH'] ?? null,
        'content_type' => $_SERVER['CONTENT_TYPE'] ?? null,
        'size' => $file['size'] ?? null,
        'uploaded' => $file !== null && is_uploaded_file($file['tmp_name']),
        'sha256' => $file !== null && $file['error'] === UPLOAD_ERR_OK
            ? hash_file('sha256', $file['tmp_name']) : null,
    ], JSON_THROW_ON_ERROR);
    exit;
}
if ($case === 'warning') {
    trigger_error('fixture-private-diagnostic', E_USER_WARNING);
}
echo json_encode([
    'method' => $_SERVER['REQUEST_METHOD'],
    'script' => $_SERVER['SCRIPT_NAME'],
    'php_self' => $_SERVER['PHP_SELF'],
    'path_info' => $_SERVER['PATH_INFO'] ?? '',
    'query' => $_SERVER['QUERY_STRING'],
    'https' => $_SERVER['HTTPS'],
    'remote' => $_SERVER['REMOTE_ADDR'],
    'host' => $_SERVER['HTTP_HOST'],
    'authorization' => $_SERVER['HTTP_AUTHORIZATION'] ?? null,
    'http_proxy' => getenv('HTTP_PROXY') === false ? null : getenv('HTTP_PROXY'),
    'post' => $_POST,
    'raw' => file_get_contents('php://input'),
], JSON_THROW_ON_ERROR);
