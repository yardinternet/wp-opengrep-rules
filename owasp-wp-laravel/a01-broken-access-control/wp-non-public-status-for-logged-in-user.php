<?php
function getPostStatus() {
    if (is_user_logged_in()) {
        // ruleid: wp-non-public-status-for-logged-in-user
        return ['publish', 'draft', 'future'];
    }
    return ['publish'];
}
function ok() {
    if (is_user_logged_in() && current_user_can('edit_posts')) {
        // ok: wp-non-public-status-for-logged-in-user
        return ['publish', 'draft'];
    }
}
function query_args() {
    return [
        'post_type' => 'event',
        // ruleid: wp-non-public-status-for-logged-in-user
        'post_status' => is_user_logged_in() ? 'any' : 'publish',
    ];
}
function nested() {
    if (is_user_logged_in()) {
        if (current_user_can('read_private_posts')) {
            // ok: wp-non-public-status-for-logged-in-user
            $statuses[] = 'private';
        }
        // ok: wp-non-public-status-for-logged-in-user
        $label = 'Draft saved';
    }
}
