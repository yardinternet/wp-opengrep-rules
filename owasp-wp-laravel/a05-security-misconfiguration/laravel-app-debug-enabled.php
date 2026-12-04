<?php
return [
    // ruleid: laravel-app-debug-enabled
    'debug' => env('APP_DEBUG', true),
    'name' => env('APP_NAME', 'Laravel'),
];
return [
    // ruleid: laravel-app-debug-enabled
    'debug' => true,
];
function debug_config() {
    return [
        // ok: laravel-app-debug-enabled
        'debug' => true,
    ];
}
function safe_config() {
    return [
        // ok: laravel-app-debug-enabled
        'debug' => env('APP_DEBUG', false),
        // ok: laravel-app-debug-enabled
        'trace' => (bool) env('APP_DEBUG'),
    ];
}
function http_options() {
    // ok: laravel-app-debug-enabled
    $options = ['debug' => true];
    return $options;
}
class GuzzleClient {
    protected function requestOptions(): array {
        return [
            'timeout' => 10,
            // ok: laravel-app-debug-enabled
            'debug' => true,
        ];
    }
}
