<?php
// ruleid: weak-hash-for-secret
$stored = md5($password);
// ruleid: weak-hash-for-secret
$t = sha1($user->ID . $secret . time());
// ruleid: weak-hash-for-secret
$h = hash('md5', $api_key);
// ok: weak-hash-for-secret
$cache_key = md5(serialize($args));
// ruleid: weak-hash-for-secret
$check = crc32($reset_token);
// ruleid: weak-hash-for-secret
$h = hash('sha1', $_POST['password']);
// ruleid: weak-hash-for-secret
update_user_meta($id, 'pin_hash', md5($pin, true));
// ok: weak-hash-for-secret
$h = hash_hmac('sha256', $token, AUTH_KEY);
// ok: weak-hash-for-secret
$stored = wp_hash_password($password);
// ok: weak-hash-for-secret
$h = hash('sha256', $api_key);
// ok: weak-hash-for-secret
$etag = sha1($post->post_content);
// ok: weak-hash-for-secret
$v = md5(get_option('token_cache_version'));
// ok: weak-hash-for-secret
$key = 'oauth_' . md5('token_' . $user_id);
// ok: weak-hash-for-secret
$cache_key = md5($access_token);
// ok: weak-hash-for-secret
$data = get_transient('api_' . md5($api_key . $endpoint));
// ok: weak-hash-for-secret
$value = Cache::remember('sso_' . sha1($this->token), 300, $callback);
// ok: weak-hash-for-secret
$h = md5($secret_name . $token_type . $tokenExpiry);
// ruleid: weak-hash-for-secret
$h = md5($user->resetToken);
// ruleid: weak-hash-for-secret
$h = sha1($settings['client_secret']);
