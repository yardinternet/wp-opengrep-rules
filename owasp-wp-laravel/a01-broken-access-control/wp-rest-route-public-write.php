<?php
// ruleid: wp-rest-route-public-write
register_rest_route('yard/blocks/v1', '/toggle', [
    'methods' => WP_REST_Server::EDITABLE, 'callback' => [$this, 'toggle'], 'permission_callback' => '__return_true',
]);
// ruleid: wp-rest-route-public-write
register_rest_route('ns/v1', '/save', [
    'methods' => 'POST', 'callback' => 'save', 'permission_callback' => function () { return true; },
]);
// ok: wp-rest-route-public-write
register_rest_route('ns/v1', '/list', [
    'methods' => 'GET', 'callback' => 'items', 'permission_callback' => '__return_true',
]);
// ok: wp-rest-route-public-write
register_rest_route('ns/v1', '/save', [
    'methods' => 'POST', 'callback' => 'save', 'permission_callback' => fn () => current_user_can('manage_options'),
]);
// ruleid: wp-rest-route-public-write
register_rest_route('ns/v1', '/items/(?P<id>\d+)', [
    'permission_callback' => static fn () => true, 'methods' => 'DELETE', 'callback' => [$this, 'delete'],
]);
// ruleid: wp-rest-route-public-write
register_rest_route('ns/v1', '/vote', [
    'methods' => ['GET', 'POST'], 'callback' => [$this, 'vote'], 'permission_callback' => '__return_true',
]);
// ok: wp-rest-route-public-write
register_rest_route('ns/v1', '/list', [
    'methods' => WP_REST_Server::READABLE, 'callback' => 'items', 'permission_callback' => fn () => true,
]);
// ok: wp-rest-route-public-write
register_rest_route('ns/v1', '/save', [
    'methods' => 'POST', 'callback' => 'save', 'permission_callback' => '__return_false',
]);
