<?php
function import() {
    // ruleid: debug-output-left-in-code
    var_dump($response);
    // ruleid: debug-output-left-in-code
    print_r($vacancies);
    // ruleid: debug-output-left-in-code
    var_export($settings);
    // ruleid: debug-output-left-in-code
    \dd($request->all());
    // ruleid: debug-output-left-in-code
    phpinfo();
    // ruleid: debug-output-left-in-code
    ini_set('display_errors', '1');
    if (defined('WP_DEBUG') && WP_DEBUG) {
        // ok: debug-output-left-in-code
        var_dump($response);
    }
    if (defined('WP_CLI') && WP_CLI) {
        // ok: debug-output-left-in-code
        print_r($result);
    }
    if ('local' === wp_get_environment_type()) {
        // ok: debug-output-left-in-code
        var_dump($payload);
    }
    if (app()->environment('local')) {
        // ok: debug-output-left-in-code
        dump($query);
    }
    if (App::environment(['local', 'testing'])) {
        // ok: debug-output-left-in-code
        dump($query);
    }
    if (app()->isLocal()) {
        // ok: debug-output-left-in-code
        dd($payload);
    }
    if (\Illuminate\Support\Facades\App::isLocal()) {
        // ok: debug-output-left-in-code
        var_dump($payload);
    }
    if (app()->runningUnitTests()) {
        // ok: debug-output-left-in-code
        print_r($rows);
    }
    if (config('app.debug')) {
        // ok: debug-output-left-in-code
        dump($sql);
    }
    if (wp_get_environment_type() !== 'production') {
        // ok: debug-output-left-in-code
        var_dump($payload);
    }
    if (config('app.name')) {
        // ruleid: debug-output-left-in-code
        dump($sql);
    }
    // ok: debug-output-left-in-code
    error_log(print_r($x, true));
    // ok: debug-output-left-in-code
    $export = var_export($config, true);
    // ok: debug-output-left-in-code
    ini_set('display_errors', '0');
}
function dd($x) {
    // ok: debug-output-left-in-code
    var_dump($x);
    die;
}
