<?php
// ruleid: openssl-verify-result-misuse
if (openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256)) { accept(); }
// ruleid: openssl-verify-result-misuse
if (!openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256)) { wp_die('Bad signature'); }
// ruleid: openssl-verify-result-misuse
$valid = openssl_verify($xml, $sig, $cert, 'sha256WithRSAEncryption');
if ($valid) { login(); }
// ruleid: openssl-verify-result-misuse
return openssl_verify($data, $sig, $pub) != 0;
// ruleid: openssl-verify-result-misuse
$ok = (bool) openssl_verify($data, $sig, $pub);
// ok: openssl-verify-result-misuse
if (openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256) === 1) { accept(); }
// ok: openssl-verify-result-misuse
$result = openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256);
if ($result !== 1) { throw new RuntimeException('Invalid signature'); }
// ok: openssl-verify-result-misuse
if (openssl_verify($data, $sig, $pub) == 1) { accept(); }
