<?php
function claims($id_token) {
    $parts = explode('.', $id_token);
    // ruleid: jwt-decoded-without-signature-verification
    return json_decode(base64_decode($parts[1]), true);
}
function claims2($jwt) {
    // ruleid: jwt-decoded-without-signature-verification
    return json_decode(base64_decode(explode('.', $jwt)[1]));
}
function verified($jwt, $keys) {
    $decoded = JWT::decode($jwt, $keys);
    $parts = explode('.', $jwt);
    // ok: jwt-decoded-without-signature-verification
    $header = json_decode(base64_decode($parts[0]));
}
function claims3($token) {
    [$header, $payload] = explode('.', $token);
    // ruleid: jwt-decoded-without-signature-verification
    return json_decode(base64url_decode($payload), true);
}
function claims4($token) {
    list($h, $payload, $sig) = explode('.', $token);
    // ruleid: jwt-decoded-without-signature-verification
    $claims = json_decode(base64_decode(strtr($payload, '-_', '+/')), true);
    return $claims['bsn'];
}
function verifiedManually($token, $pub) {
    [$h, $p, $s] = explode('.', $token);
    if (openssl_verify("$h.$p", base64url_decode($s), $pub, OPENSSL_ALGO_SHA256) !== 1) {
        throw new Exception('Invalid signature');
    }
    // ok: jwt-decoded-without-signature-verification
    return json_decode(base64url_decode($p), true);
}
function verifiedHelper($token) {
    $this->validateSignature($token);
    $parts = explode('.', $token);
    // ok: jwt-decoded-without-signature-verification
    return json_decode(base64_decode($parts[1]), true);
}
function dataUri($uri) {
    [$meta, $data] = explode(',', $uri);
    // ok: jwt-decoded-without-signature-verification
    return base64_decode($data);
}
