<?php
// ruleid: wp-ajax-nopriv-endpoint
add_action('wp_ajax_nopriv_laposta_unsubscribe', 'laposta_unsubscribe');
// ruleid: wp-ajax-nopriv-endpoint
add_action('admin_post_nopriv_' . 'x', [$this, 'x']);
// ruleid: wp-ajax-nopriv-endpoint
add_action("wp_ajax_nopriv_{$this->action}", [$this, 'handle']);
// ok: wp-ajax-nopriv-endpoint
add_action('wp_ajax_laposta_unsubscribe', 'laposta_unsubscribe');
// ok: wp-ajax-nopriv-endpoint
add_action('admin_post_export_entries', [$this, 'export']);
