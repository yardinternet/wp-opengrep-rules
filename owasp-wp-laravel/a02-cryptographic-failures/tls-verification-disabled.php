<?php
// ruleid: tls-verification-disabled
wp_remote_get($url, ['timeout' => 10, 'sslverify' => false]);
// ruleid: tls-verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
// ruleid: tls-verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
curl_setopt_array($ch, [
    CURLOPT_URL => $url,
    // ruleid: tls-verification-disabled
    CURLOPT_SSL_VERIFYPEER => false,
]);
add_filter('http_request_args', function ($args) {
    // ruleid: tls-verification-disabled
    $args['sslverify'] = false;
    return $args;
});
// ruleid: tls-verification-disabled
add_filter('https_ssl_verify', '__return_false');
// ruleid: tls-verification-disabled
$client = new Client(['verify' => false]);
// ruleid: tls-verification-disabled
Http::withoutVerifying()->get($url);
// ok: tls-verification-disabled
wp_remote_get($url, ['sslverify' => true]);
// ok: tls-verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
function devContext() {
    if (($_ENV['APP_ENV'] ?? '') !== 'development') {
        return null;
    }
    // ok: tls-verification-disabled
    return stream_context_create(['ssl' => ['verify_peer' => false]]);
}
function devContext2() {
    if (false === plugin_env_is_dev()) { return null; }
    // ok: tls-verification-disabled
    return stream_context_create(['ssl' => ['verify_peer_name' => false]]);
}
function notProduction() {
    if ('production' === ($_ENV['APP_ENV'] ?? 'production')) { return; }
    add_filter('http_request_args', function ($args) {
        // ruleid: tls-verification-disabled
        $args['sslverify'] = false;
        return $args;
    });
}
function inverted() {
    if (($_ENV['APP_ENV'] ?? '') === 'development') { return; }
    // ruleid: tls-verification-disabled
    wp_remote_get($url, ['sslverify' => false]);
}
$ctx = stream_context_create(['ssl' => [
    // ruleid: tls-verification-disabled
    'allow_self_signed' => true,
]]);
// ruleid: tls-verification-disabled
add_filter('https_local_ssl_verify', fn ($verify) => false);
// ruleid: tls-verification-disabled
add_filter('https_ssl_verify', function () { return false; }, 10, 2);
class ZaakClient {
    public function fetch(string $url) {
        // ruleid: tls-verification-disabled
        return $this->http->withoutVerifying()->get($url);
    }
}
if (wp_get_environment_type() === 'local') {
    // ok: tls-verification-disabled
    add_filter('https_local_ssl_verify', '__return_false');
}
// ok: tls-verification-disabled
add_filter('https_ssl_verify', '__return_true');
// ok: tls-verification-disabled
$client = new Client(['verify' => $caBundlePath]);
// ok: tls-verification-disabled
stream_context_create(['ssl' => ['allow_self_signed' => false, 'cafile' => $ca]]);
