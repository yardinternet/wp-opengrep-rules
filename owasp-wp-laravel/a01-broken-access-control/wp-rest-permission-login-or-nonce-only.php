<?php
// ruleid: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/x', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => 'is_user_logged_in',
]);
// ruleid: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/translate', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => function ($r) { return wp_verify_nonce($r->get_header('X-WP-Nonce'), 'wp_rest'); },
]);
// ok: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/x', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => function () { return is_user_logged_in() && current_user_can('edit_posts'); },
]);
class InternalField {
    // ruleid: wp-rest-permission-login-or-nonce-only
    protected function condition(): callable
    {
        return function () {
            return \is_user_logged_in();
        };
    }
    // ruleid: wp-rest-permission-login-or-nonce-only
    public function update_item_permissions_check($request) { return is_user_logged_in(); }
    // ok: wp-rest-permission-login-or-nonce-only
    public function show_account_menu() { return is_user_logged_in(); }
}
// ruleid: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/profile', [
    'methods' => 'GET', 'callback' => 'x', 'permission_callback' => fn () => current_user_can('read'),
]);
// ok: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/settings', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => function ($r) { return wp_verify_nonce($r->get_header('X-WP-Nonce'), 'wp_rest') && current_user_can('manage_options'); },
]);
// ok: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/settings', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => fn () => current_user_can('manage_options'),
]);
// ruleid: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/favorites', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => fn () => is_user_logged_in(),
]);
