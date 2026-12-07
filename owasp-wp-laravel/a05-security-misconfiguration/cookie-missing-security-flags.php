<?php
// ruleid: cookie-missing-security-flags
setcookie('owc_resume', $token, time() + 3600, '/');
// ruleid: cookie-missing-security-flags
setcookie('owc_lang', $lang);
// ruleid: cookie-missing-security-flags
setcookie('owc_sso', $token, time() + 3600, COOKIEPATH, COOKIE_DOMAIN, false, true);
// ruleid: cookie-missing-security-flags
setcookie('owc_sso', $token, time() + 3600, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), false);
// ruleid: cookie-missing-security-flags
setcookie('owc_state', $state, ['expires' => time() + 600, 'path' => '/', 'secure' => true, 'httponly' => true]);
// ruleid: cookie-missing-security-flags
setcookie('owc_state', $state, ['expires' => time() + 600, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
// ruleid: cookie-missing-security-flags
setrawcookie('owc_state', $state, ['expires' => time() + 600, 'secure' => true, 'samesite' => 'Lax']);
// ruleid: cookie-missing-security-flags
session_set_cookie_params(['lifetime' => 0, 'secure' => true, 'httponly' => true]);
// ruleid: cookie-missing-security-flags
ini_set('session.cookie_httponly', '0');
// ok: cookie-missing-security-flags
setcookie('owc_state', $state, ['expires' => time() + 600, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
// ok: cookie-missing-security-flags
setcookie('owc_state', $state, ['expires' => 0, 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Strict']);
// ok: cookie-missing-security-flags
setcookie('owc_sso', $token, time() + 3600, COOKIEPATH, COOKIE_DOMAIN, true, true);
// ok: cookie-missing-security-flags
session_set_cookie_params(['lifetime' => 0, 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
// ok: cookie-missing-security-flags
ini_set('session.cookie_secure', '1');
// ok: cookie-missing-security-flags
setcookie('owc_state', '', time() - 3600, '/');
// ok: cookie-missing-security-flags
setcookie('owc_state', null);
