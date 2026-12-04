<?php
add_filter('upload_mimes', function ($mimes) {
    // ruleid: wp-upload-mimes-dangerous-types
    $mimes['svg'] = 'image/svg+xml';
    // ok: wp-upload-mimes-dangerous-types
    $mimes['webp'] = 'image/webp';
    // ok: wp-upload-mimes-dangerous-types
    unset($mimes['svg']);
    return $mimes;
});
function allow_extra_mimes($mimes) {
    return array_merge($mimes, [
        // ruleid: wp-upload-mimes-dangerous-types
        'svg|svgz' => 'image/svg+xml',
        // ruleid: wp-upload-mimes-dangerous-types
        'html' => 'text/html',
        // ok: wp-upload-mimes-dangerous-types
        'ics' => 'text/calendar',
    ]);
}
