<?php
// ruleid: insecure-random-for-security
$token = md5(uniqid(mt_rand(), true));
// ruleid: insecure-random-for-security
$this->reset_token = substr(str_shuffle('abcdefghijklmnop0123456789'), 0, 12);
// ruleid: insecure-random-for-security
$args = ['state' => uniqid(), 'client_id' => $id];
function generate_uuid() {
    // ruleid: insecure-random-for-security
    return sprintf('%04x%04x-%04x-%04x-%04x-%04x%04x%04x', mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0x0fff) | 0x4000, mt_rand(0, 0x3fff) | 0x8000, mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff));
}
// ok: insecure-random-for-security
$token = bin2hex(random_bytes(32));
// ruleid: insecure-random-for-security
$password = substr(md5(microtime()), 0, 10);
// ruleid: insecure-random-for-security
$body = [
    'otp_code' => mt_rand(100000, 999999),
];
function make_reset_token() {
    // ruleid: insecure-random-for-security
    return md5(rand() . time());
}
// ok: insecure-random-for-security
$cache_id = uniqid('block-');
// ok: insecure-random-for-security
$otp = random_int(100000, 999999);
// ok: insecure-random-for-security
$args = ['state' => wp_generate_password(32, false), 'nonce' => Str::random(40)];
// ok: insecure-random-for-security
$color = $colors[array_rand($colors)];
function render_block_id() {
    // ok: insecure-random-for-security
    return 'block-' . uniqid();
}
