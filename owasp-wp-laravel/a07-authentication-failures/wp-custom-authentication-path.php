<?php
// ruleid: wp-custom-authentication-path
add_filter('authenticate', [$this, 'sso_login'], 30, 3);
// ruleid: wp-custom-authentication-path
wp_set_auth_cookie($user->ID, false);
// ok: wp-custom-authentication-path
add_filter('login_message', 'msg');
function import() {
    $restore = get_current_user_id();
    // ruleid: wp-custom-authentication-path
    wp_set_current_user($cronUser);
    // ok: wp-custom-authentication-path
    wp_set_current_user($restore);
}
// ruleid: wp-custom-authentication-path
add_filter('determine_current_user', 'owc_token_user', 20);
// ok: wp-custom-authentication-path
add_action('wp_login', 'owc_log_login', 10, 2);
class SamlController {
    public function acs() {
        // ruleid: wp-custom-authentication-path
        Auth::login($user, true);
        // ruleid: wp-custom-authentication-path
        Auth::loginUsingId($userId);
        // ok: wp-custom-authentication-path
        Auth::logout();
    }
}
