<?php
// ruleid: cors-misconfiguration
header('Access-Control-Allow-Origin: *');
// ruleid: cors-misconfiguration
header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
// ruleid: cors-misconfiguration
header('Access-Control-Allow-Origin: ' . get_http_origin());
// ruleid: cors-misconfiguration
$response->header('Access-Control-Allow-Origin', '*');
// ruleid: cors-misconfiguration
$response->headers->set('Access-Control-Allow-Origin', $request->header('Origin'));
// ruleid: cors-misconfiguration
return [
    'paths' => ['api/*'],
    'allowed_origins' => ['*'],
    'supports_credentials' => true,
];
if (in_array($origin, $allowed, true)) {
    // ok: cors-misconfiguration
    header('Access-Control-Allow-Origin: ' . $origin);
}
if (preg_match('#^https://([a-z0-9-]+\.)?example\.nl$#', $origin)) {
    // ok: cors-misconfiguration
    header('Access-Control-Allow-Origin: ' . $origin);
}
if (is_allowed_http_origin($origin)) {
    // ok: cors-misconfiguration
    header('Access-Control-Allow-Origin: ' . $origin);
}
// ok: cors-misconfiguration
header('Access-Control-Allow-Origin: https://www.example.nl');
// ok: cors-misconfiguration
$response->headers->set('Access-Control-Allow-Origin', config('app.frontend_url'));
