<?php
function guard() {
    if (! current_user_can('manage_options')) {
        // ruleid: wp-redirect-without-exit
        wp_redirect(home_url());
    }
    render_admin_report();
}
function guard_ok() {
    if (! is_user_logged_in()) {
        // ok: wp-redirect-without-exit
        wp_safe_redirect(wp_login_url());
        exit;
    }
    if (! current_user_can('edit_posts')) {
        // ok: wp-redirect-without-exit
        wp_safe_redirect(home_url()) && exit;
    }
    if (! wp_verify_nonce($_GET['_wpnonce'], 'export')) {
        // ok: wp-redirect-without-exit
        wp_redirect(admin_url());
        die();
    }
    if (! $this->owns($post)) {
        // ok: wp-redirect-without-exit
        wp_redirect(home_url());
        exit(0);
    }
}
function template_gate() {
    if (is_user_logged_in()) {
        return;
    } else {
        // ruleid: wp-redirect-without-exit
        wp_safe_redirect(wp_login_url(get_permalink()));
    }
}
function member_page() {
    if (! is_user_logged_in()) {
        // ruleid: wp-redirect-without-exit
        wp_redirect(wp_login_url());
        return;
    }
    the_member_content();
}
function after_save() {
    update_option('x', 1);
    // ok: wp-redirect-without-exit
    wp_safe_redirect(admin_url('options-general.php?page=x&updated=1'));
}
