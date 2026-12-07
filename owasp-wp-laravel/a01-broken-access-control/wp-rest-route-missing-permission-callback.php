<?php
// ruleid: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', ['methods' => 'GET', 'callback' => 'cb']);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', ['methods' => 'GET', 'callback' => 'cb', 'permission_callback' => 'can']);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', [['methods' => 'GET', 'callback' => 'cb', 'permission_callback' => 'can']]);
// ruleid: wp-rest-route-missing-permission-callback
\register_rest_route('ns/v1', '/items/(?P<id>\d+)', [
    'methods' => 'GET',
    'callback' => [$this, 'item'],
    'args' => ['id' => ['required' => true, 'validate_callback' => 'is_numeric']],
]);
// ruleid: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', [
    ['methods' => WP_REST_Server::READABLE, 'callback' => [$this, 'list']],
    ['methods' => WP_REST_Server::CREATABLE, 'callback' => [$this, 'create']],
]);
// ruleid: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things', [
    ['methods' => 'GET', 'callback' => [$this, 'list'], 'permission_callback' => '__return_true'],
    ['methods' => 'POST', 'callback' => [$this, 'create']],
]);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things', [
    ['methods' => 'GET', 'callback' => [$this, 'list'], 'permission_callback' => '__return_true'],
    ['methods' => 'POST', 'callback' => [$this, 'create'], 'permission_callback' => [$this, 'can_edit']],
    'schema' => [$this, 'get_schema'],
]);
// ruleid: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things', array(
    array('methods' => 'GET', 'callback' => [$this, 'list'], 'permission_callback' => '__return_true'),
    array('methods' => 'POST', 'callback' => [$this, 'create']),
));
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things', [
    'args' => ['id' => ['callback' => 'unrelated']],
    ['methods' => 'GET', 'callback' => [$this, 'get'], 'permission_callback' => '__return_true'],
]);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things/(?P<id>\d+)', [
    'args' => ['id' => ['validate_callback' => 'is_numeric']],
    ['methods' => 'GET', 'callback' => [$this, 'get'], 'permission_callback' => '__return_true'],
]);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', array('methods' => 'GET', 'callback' => 'cb', 'permission_callback' => [$this, 'can_read']));
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', $this->routeArgs());
