<?php
// ruleid: wp-upload-type-check-disabled
$moved = wp_handle_upload($_FILES['file'], ['test_form' => false, 'test_type' => false]);
// ok: wp-upload-type-check-disabled
$moved = wp_handle_upload($_FILES['file'], ['test_form' => false, 'mimes' => ['pdf' => 'application/pdf']]);
// ok: wp-upload-type-check-disabled
$moved = wp_handle_sideload($file, ['test_form' => false, 'test_type' => true]);
// ruleid: wp-upload-type-check-disabled
$overrides = array('test_form' => false, 'test_type' => 0);
// ruleid: wp-upload-type-check-disabled
$upload_overrides['test_type'] = false;
// ok: wp-upload-type-check-disabled
$args = ['test_form' => false, 'test_type' => false];
// ruleid: wp-upload-type-check-disabled
$id = media_handle_upload('file', 0, [], array('test_form' => false, 'test_type' => false));
function sideload_it($tmp) {
    // ruleid: wp-upload-type-check-disabled
    $opts = ['test_form' => false, 'test_type' => false];
    return wp_handle_sideload($tmp, $opts);
}
// ok: wp-upload-type-check-disabled
$validator = ['field' => 'email', 'test_type' => false];
// ok: wp-upload-type-check-disabled
register_setting('x', 'y', ['test_type' => false]);
// ruleid: wp-upload-type-check-disabled
define('ALLOW_UNFILTERED_UPLOADS', true);
// ok: wp-upload-type-check-disabled
define('ALLOW_UNFILTERED_UPLOADS', false);
