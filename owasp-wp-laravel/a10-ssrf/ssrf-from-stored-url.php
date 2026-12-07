<?php
function live_layer($post_id) {
    $url = get_post_meta($post_id, 'datalayer_url', true);
    // ruleid: ssrf-from-stored-url
    $res = wp_remote_get($url);
    $doc = rgar($entry, '12');
    // ruleid: ssrf-from-stored-url
    $content = file_get_contents($doc);
    // ruleid: ssrf-from-stored-url
    $tmp = download_url($entry['5']);
    // ruleid: ssrf-from-stored-url
    $ch = curl_init(get_field('feed_url', $post_id));
    // ok: ssrf-from-stored-url
    $res = wp_safe_remote_get($url);
    $file = get_attached_file(get_post_meta($post_id, 'datalayer_file_id', true));
    // ok: ssrf-from-stored-url
    $data = file_get_contents($file);
    // ok: ssrf-from-stored-url
    $res = wp_remote_get('https://api.example.nl/layers/' . absint(get_post_meta($post_id, 'layer_id', true)));
    // ok: ssrf-from-stored-url
    $res = wp_remote_get(get_option('owc_api_base_url'));
}
