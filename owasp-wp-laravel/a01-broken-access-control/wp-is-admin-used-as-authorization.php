<?php
function handle() {
    // ruleid: wp-is-admin-used-as-authorization
    if (is_admin()) {
        update_option('x', $_POST['x']);
    }
}
function assets() {
    // ok: wp-is-admin-used-as-authorization
    if (is_admin()) { wp_enqueue_script('x'); }
}
function render() {
    // ok: wp-is-admin-used-as-authorization
    if (is_admin() || defined('REST_REQUEST')) { return ''; }
    update_option('x', 1);
}
function handle2() {
    // ok: wp-is-admin-used-as-authorization
    if (is_admin() && current_user_can('manage_options')) { update_option('x', 1); }
}
function handle3() {
    // ruleid: wp-is-admin-used-as-authorization
    if (is_admin() && isset($_POST['reset'])) {
        \delete_option('x');
    }
}
function count_view($post_id) {
    // ok: wp-is-admin-used-as-authorization
    if (! is_admin()) {
        update_post_meta($post_id, 'views', (int) get_post_meta($post_id, 'views', true) + 1);
    }
}
