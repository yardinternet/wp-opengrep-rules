<?php
// ruleid: wp-rest-route-public-read
register_rest_route('ns/v1', '/items', [
    'methods' => 'GET', 'callback' => 'items', 'permission_callback' => '__return_true',
]);
// ruleid: wp-rest-route-public-read
register_rest_route('ns/v1', '/x', ['callback' => 'x', 'permission_callback' => '__return_true']);
class C extends WP_REST_Posts_Controller {
    // ruleid: wp-rest-route-public-read
    public function get_items_permissions_check($request) { return true; }
}
// ruleid: wp-rest-route-public-read
register_rest_route('ns/v1', '/events', [
    'methods' => WP_REST_Server::READABLE, 'callback' => [$this, 'events'], 'permission_callback' => fn () => true,
]);
// ok: wp-rest-route-public-read
register_rest_route('ns/v1', '/items', [
    'methods' => 'GET', 'callback' => 'items', 'permission_callback' => [$this, 'can_read'],
]);
// ok: wp-rest-route-public-read
register_rest_route('ns/v1', '/save', [
    'methods' => 'POST', 'callback' => 'save', 'permission_callback' => '__return_true',
]);
class D extends WP_REST_Controller {
    // ok: wp-rest-route-public-read
    public function get_item_permissions_check($request) { return current_user_can('read_post', $request['id']); }
    // ok: wp-rest-route-public-read
    public function is_enabled() { return true; }
}
