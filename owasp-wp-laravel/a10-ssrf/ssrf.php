<?php
function test_connection() {
    // ruleid: ssrf
    $response = wp_remote_get($_POST['api_url'] . '/lists');
}
function render_list_posts($attributes) {
    $url = trailingslashit($attributes['baseUrl']) . 'wp-json/wp/v2/posts';
    // ruleid: ssrf
    $response = wp_remote_get($url);
    // ok: ssrf
    $response = wp_safe_remote_get($url);
}
function feed_shortcode($atts) {
    $atts = shortcode_atts(['feed' => ''], $atts);
    // ruleid: ssrf
    $ch = curl_init($atts['feed']);
}
function rest_preview(WP_REST_Request $request) {
    $ch = curl_init();
    // ruleid: ssrf
    curl_setopt($ch, CURLOPT_URL, $request->get_param('url'));
    // ok: ssrf
    $res = wp_remote_get('https://api.example.nl/items/' . absint($request->get_param('id')));
    $url = wp_http_validate_url($request->get_param('url'));
    // ok: ssrf
    $res = wp_remote_get($url);
}
class Proxy {
    public function fetch(Request $request) {
        // ruleid: ssrf
        return $this->client->get($request->input('url'));
    }
    public function webhook(Request $request) {
        // ruleid: ssrf
        return Http::withToken($this->token)->post($request->input('callback'), ['ok' => true]);
    }
    public function guzzle(Request $request) {
        // ruleid: ssrf
        return $this->httpClient->request('GET', $request->query('target'));
    }
    public function fixed(Request $request) {
        // ok: ssrf
        return Http::get('https://api.example.nl/zaken', ['q' => $request->query('q')]);
    }
}
