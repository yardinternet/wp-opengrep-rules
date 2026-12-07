<?php
// ruleid: wp-access-filter-forced-true
add_filter('facetwp_api_can_access', '__return_true');
// ok: wp-access-filter-forced-true
add_filter('facetwp_api_can_access', function () { return current_user_can('manage_options'); });
// ok: wp-access-filter-forced-true
add_filter('show_admin_bar', '__return_true');
// ruleid: wp-access-filter-forced-true
add_filter('rest_authentication_errors', fn ($result) => true);
// ruleid: wp-access-filter-forced-true
add_filter('mailpoet_api_permissions_check', function ($allowed) { return true; }, 10, 1);
// ok: wp-access-filter-forced-true
add_filter('facetwp_api_can_access', '__return_false');
// ok: wp-access-filter-forced-true
add_filter('myplugin_api_can_access', function ($ok, $route) { return $route === '/public' ? true : $ok; }, 10, 2);
// ruleid: wp-access-filter-forced-true
add_filter('wpforms_file_download_allowed', '__return_true');
// ok: wp-access-filter-forced-true
add_filter('myplugin_allowed_blocks', '__return_true');
