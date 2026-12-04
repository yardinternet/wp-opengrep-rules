<?php
// ruleid: log-file-in-web-root
$handler = new StreamHandler(dirname(ABSPATH) . '/owc-http-messages.json', Logger::DEBUG);
// ruleid: log-file-in-web-root
file_put_contents(WP_CONTENT_DIR . '/digid-debug.log', $line, FILE_APPEND);
// ruleid: log-file-in-web-root
$handler = (new \Monolog\Handler\RotatingFileHandler(
    filename: sprintf('%s/gfdigid-log.json', dirname(ABSPATH)),
    maxFiles: 7,
));
// ruleid: log-file-in-web-root
error_log($message . PHP_EOL, 3, plugin_dir_path(__FILE__) . 'logs/error.log');
// ruleid: log-file-in-web-root
ini_set('error_log', WP_CONTENT_DIR . '/php-errors.log');
// ruleid: log-file-in-web-root
$fh = fopen(wp_upload_dir()['basedir'] . '/import.log', 'a');
// ok: log-file-in-web-root
$handler = new StreamHandler('php://stderr', Logger::DEBUG);
// ok: log-file-in-web-root
error_log($message, 3, '/var/log/owc/error.log');
// ok: log-file-in-web-root
error_log($message);
// ok: log-file-in-web-root
file_put_contents(wp_upload_dir()['basedir'] . '/export.csv', $row, FILE_APPEND);
// ok: log-file-in-web-root
file_put_contents(WP_CONTENT_DIR . '/cache/debug.json', $json);
// ok: log-file-in-web-root
$fh = fopen(__DIR__ . '/data/municipalities.csv', 'r');
