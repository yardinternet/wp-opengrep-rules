<?php
// ruleid: timing-unsafe-secret-comparison
if ($_GET['token'] === get_option('import_token')) { run(); }
// ruleid: timing-unsafe-secret-comparison
if ($signature != $expected) { die(); }
// ok: timing-unsafe-secret-comparison
if (hash_equals($expected, $signature)) { run(); }
// ok: timing-unsafe-secret-comparison
if ($token === '') { return; }
// ok: timing-unsafe-secret-comparison
if ($api_key === null) { return; }
// ruleid: timing-unsafe-secret-comparison
if (strcmp($request->header('X-Signature'), $computed) !== 0) { abort(403); }
// ruleid: timing-unsafe-secret-comparison
if ($hmac !== hash_hmac('sha256', $body, $secret)) { wp_die('Invalid'); }
// ruleid: timing-unsafe-secret-comparison
if (strcasecmp($provided, $this->apiKey) === 0) { return true; }
// ok: timing-unsafe-secret-comparison
if ($cache && $hash === $cache['hash']) { return; }
// ok: timing-unsafe-secret-comparison
if (strlen($token) !== 64) { return; }
// ok: timing-unsafe-secret-comparison
if (is_string($signature) === false) { return; }
// ok: timing-unsafe-secret-comparison
if ($token->type === $type) { return; }
// ok: timing-unsafe-secret-comparison
if ($status === $expected) { run(); }
// ok: timing-unsafe-secret-comparison
if ($token_type === $expected_type) { return; }
// ok: timing-unsafe-secret-comparison
if ($this->tokenName !== $name) { return; }
// ok: timing-unsafe-secret-comparison
if ($nonce['expires'] < time() || $nonce['expires'] == $now) { return; }
// ok: timing-unsafe-secret-comparison
if ($signature_algo !== 'RS256' && $signatureAlgo != $alg) { return; }
// ok: timing-unsafe-secret-comparison
if ($api_key_id === $row->id) { return; }
// ruleid: timing-unsafe-secret-comparison
if ($request_token === $stored_token) { return; }
// ruleid: timing-unsafe-secret-comparison
if ($this->getApiKey() == $key) { return; }
