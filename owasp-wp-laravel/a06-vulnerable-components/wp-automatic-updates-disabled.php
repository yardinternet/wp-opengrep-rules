<?php
// ruleid: wp-automatic-updates-disabled
add_filter('automatic_updater_disabled', '__return_true');
// ok: wp-automatic-updates-disabled
add_filter('auto_update_plugin', '__return_true');
// ruleid: wp-automatic-updates-disabled
add_filter('allow_minor_auto_core_updates', '__return_false');
// ruleid: wp-automatic-updates-disabled
add_filter('auto_update_plugin', '__return_false', 20);
// ruleid: wp-automatic-updates-disabled
define('AUTOMATIC_UPDATER_DISABLED', true);
// ok: wp-automatic-updates-disabled
define('AUTOMATIC_UPDATER_DISABLED', false);
// ruleid: wp-automatic-updates-disabled
define('WP_AUTO_UPDATE_CORE', false);
// ok: wp-automatic-updates-disabled
define('WP_AUTO_UPDATE_CORE', 'minor');
// ok: wp-automatic-updates-disabled
add_filter('auto_update_theme', '__return_false_for_child');
