<?php
function a() {
    // ruleid: wp-nonce-or-capability-check-ineffective
    wp_verify_nonce($_POST['_wpnonce'], 'save');
    // ruleid: wp-nonce-or-capability-check-ineffective
    check_ajax_referer('save', 'nonce', false);
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (isset($_POST['_wpnonce']) && ! wp_verify_nonce($_POST['_wpnonce'], 'save')) {
        wp_die('nope');
    }
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (! wp_verify_nonce($n, 'x') && ! current_user_can('manage_options')) {
        return;
    }
    // ok: wp-nonce-or-capability-check-ineffective
    if (! isset($_POST['_wpnonce']) || ! wp_verify_nonce($_POST['_wpnonce'], 'save')) {
        wp_die('nope');
    }
    // ok: wp-nonce-or-capability-check-ineffective
    if (! check_ajax_referer('save', 'nonce', false)) { wp_send_json_error(); }
    // ruleid: wp-nonce-or-capability-check-ineffective
    current_user_can('manage_options');
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (! empty($_REQUEST['nonce']) && ! wp_verify_nonce($_REQUEST['nonce'], 'save')) {
        wp_die('nope');
    }
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (isset($_POST['_wpnonce'])) {
        if (! wp_verify_nonce($_POST['_wpnonce'], 'save')) { wp_die('nope'); }
    }
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (! current_user_can('edit_posts') && ! wp_verify_nonce($n, 'x')) {
        return;
    }
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (is_user_logged_in() || wp_verify_nonce($n, 'x')) { update_option('x', 1); }
    // ok: wp-nonce-or-capability-check-ineffective
    if (! wp_verify_nonce($n, 'x') || ! current_user_can('manage_options')) { wp_die(); }
    // ok: wp-nonce-or-capability-check-ineffective
    $valid = wp_verify_nonce($n, 'x');
    // ok: wp-nonce-or-capability-check-ineffective
    check_ajax_referer('save', 'nonce');
    // ok: wp-nonce-or-capability-check-ineffective
    if (wp_verify_nonce($n, 'x') && current_user_can('edit_posts')) { update_option('x', 1); }
    // ok: wp-nonce-or-capability-check-ineffective
    return current_user_can('edit_posts');
}
function permission() {
    // ruleid: wp-nonce-or-capability-check-ineffective
    return wp_verify_nonce($_SERVER['HTTP_NONCE'] ?? '', 'rest') || is_user_logged_in();
}
