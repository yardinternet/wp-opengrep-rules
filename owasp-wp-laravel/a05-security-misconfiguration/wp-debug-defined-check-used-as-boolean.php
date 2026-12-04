<?php
// ruleid: wp-debug-defined-check-used-as-boolean
if (defined('WP_DEBUG')) { return; }
// ruleid: wp-debug-defined-check-used-as-boolean
if (!defined('WP_DEBUG')) { add_action('wp_footer', 'render_tracking'); }
// ruleid: wp-debug-defined-check-used-as-boolean
$suffix = defined('WP_DEBUG') ? '' : '.min';
// ok: wp-debug-defined-check-used-as-boolean
if (defined('WP_DEBUG') && WP_DEBUG) { return; }
// ok: wp-debug-defined-check-used-as-boolean
if (!defined('WP_DEBUG')) { define('WP_DEBUG', false); }
// ok: wp-debug-defined-check-used-as-boolean
$suffix = defined('SCRIPT_DEBUG') && SCRIPT_DEBUG ? '' : '.min';
