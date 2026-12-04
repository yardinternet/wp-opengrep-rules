<?php
add_filter('map_meta_cap', function ($caps, $cap) {
    if ($cap === 'unfiltered_html') {
        // ruleid: wp-security-hardening-weakened
        return ['unfiltered_html'];
    }
    return $caps;
}, 10, 2);
add_filter('user_has_cap', function ($allcaps) {
    // ruleid: wp-security-hardening-weakened
    $allcaps['unfiltered_upload'] = true;
    // ok: wp-security-hardening-weakened
    $allcaps['unfiltered_html'] = false;
    return $allcaps;
});
// ruleid: wp-security-hardening-weakened
get_role('editor')->add_cap('unfiltered_html');
// ruleid: wp-security-hardening-weakened
$role->add_cap('promote_users');
// ruleid: wp-security-hardening-weakened
define('DISALLOW_FILE_EDIT', false);
// ruleid: wp-security-hardening-weakened
define('FORCE_SSL_ADMIN', 0);
// ruleid: wp-security-hardening-weakened
kses_remove_filters();
// ruleid: wp-security-hardening-weakened
remove_filter('content_save_pre', 'wp_filter_post_kses');
// ok: wp-security-hardening-weakened
define('DISALLOW_FILE_EDIT', true);
// ok: wp-security-hardening-weakened
get_role('editor')->add_cap('edit_others_posts');
// ok: wp-security-hardening-weakened
get_role('administrator')->add_cap('unfiltered_upload');
// ok: wp-security-hardening-weakened
remove_filter('the_content', 'wpautop');
