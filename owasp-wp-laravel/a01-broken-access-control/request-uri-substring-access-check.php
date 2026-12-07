<?php
function shroud() {
    // ruleid: request-uri-substring-access-check
    if (strpos($_SERVER['REQUEST_URI'], '/wp-admin') !== false) {
        return;
    }
    $path = wp_parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
    // ok: request-uri-substring-access-check
    if (strpos($path, '/wp-admin') === 0) { return; }
}
function is_api_request() {
    // ruleid: request-uri-substring-access-check
    return str_contains($_SERVER['REQUEST_URI'], '/wp-json/');
}
function maintenance() {
    $uri = $_SERVER['REQUEST_URI'];
    // ruleid: request-uri-substring-access-check
    $is_login = preg_match('#wp-login\.php#', $uri);
    // ruleid: request-uri-substring-access-check
    if (stripos($uri, 'preview=true') !== false) { return; }
    $clean = strtok($_SERVER['REQUEST_URI'], '?');
    // ok: request-uri-substring-access-check
    if (str_ends_with($clean, '/feed/')) { return; }
    // ok: request-uri-substring-access-check
    if (stripos($_SERVER['HTTP_USER_AGENT'], 'bot') !== false) { return; }
}
class Shroud {
    private function uri() {
        return $_SERVER['REQUEST_URI'];
    }
    public function isExcluded() {
        // ruleid: request-uri-substring-access-check
        return str_contains($this->uri(), '/wp-json/');
    }
    public function isExcludedPath() {
        // ok: request-uri-substring-access-check
        return str_starts_with(wp_parse_url($this->uri(), PHP_URL_PATH), '/wp-json/');
    }
}
