<?php
// ruleid: jwt-without-expiry
$jwt = JWT::encode(['iss' => $client, 'iat' => time(), 'client_id' => $client], $secret, 'HS256');
// ok: jwt-without-expiry
$jwt = JWT::encode(['iss' => $client, 'iat' => time(), 'exp' => time() + 300], $secret, 'HS256');
// ruleid: jwt-without-expiry
$jwt = \Firebase\JWT\JWT::encode(['sub' => $userId], $key, 'RS256');
// ok: jwt-without-expiry
$jwt = JWT::encode(['exp' => $expires, 'sub' => $userId, 'aud' => 'api'], $key, 'RS256');
function issue_token($userId, $key) {
    $payload = ['sub' => $userId, 'iat' => time()];
    // ruleid: jwt-without-expiry
    return JWT::encode($payload, $key, 'HS256');
}
function issue_token2($userId, $key) {
    $claims = array('sub' => $userId);
    // ruleid: jwt-without-expiry
    return \Firebase\JWT\JWT::encode($claims, $key, 'HS256');
}
function issue_token3($userId, $key) {
    $payload = ['sub' => $userId, 'exp' => time() + 600];
    // ok: jwt-without-expiry
    return JWT::encode($payload, $key, 'HS256');
}
function issue_token4($userId, $key) {
    $payload = ['sub' => $userId];
    $payload['exp'] = time() + 600;
    // ok: jwt-without-expiry
    return JWT::encode($payload, $key, 'HS256');
}
function issue_token5($payload, $key) {
    // ok: jwt-without-expiry
    return JWT::encode($payload, $key, 'HS256');
}
// ok: jwt-without-expiry
$decoded = JWT::decode($jwt, new Key($key, 'HS256'));
