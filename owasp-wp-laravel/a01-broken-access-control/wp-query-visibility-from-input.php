<?php
function items(WP_REST_Request $request) {
    return new WP_Query([
        // ruleid: wp-query-visibility-from-input
        'post_type' => $request->get_param('type'),
        // ok: wp-query-visibility-from-input
        's' => $request->get_param('s'),
    ]);
}
function render($attributes) {
    $args = ['posts_per_page' => 5];
    // ruleid: wp-query-visibility-from-input
    $args['post_type'] = $attributes['postType'];
    return get_posts($args);
}
function archive_query(WP_Query $query) {
    if ($query->is_main_query() && isset($_GET['status'])) {
        // ruleid: wp-query-visibility-from-input
        $query->set('post_status', $_GET['status']);
    }
}
function list_shortcode($atts) {
    $atts = shortcode_atts(['type' => 'post', 'status' => 'publish'], $atts);
    return get_posts([
        // ruleid: wp-query-visibility-from-input
        'post_type' => sanitize_key($atts['type']),
        // ok: wp-query-visibility-from-input
        'post_status' => 'publish',
        // ok: wp-query-visibility-from-input
        'posts_per_page' => $atts['count'],
    ]);
}
function search(WP_REST_Request $request) {
    $type = $request->get_param('type');
    return get_posts([
        // ok: wp-query-visibility-from-input
        'post_type' => in_array($type, get_post_types(['public' => true]), true) ? $type : 'post',
    ]);
}
