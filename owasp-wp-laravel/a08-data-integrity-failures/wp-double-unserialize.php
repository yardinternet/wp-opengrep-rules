<?php
// ruleid: wp-double-unserialize
$items = maybe_unserialize(get_post_meta($post->ID, 'woo_bijlagen', true));
// ok: wp-double-unserialize
$all = array_map('maybe_unserialize', get_post_meta($post->ID));
// ruleid: wp-double-unserialize
$config = unserialize(get_option('owc_form_config'));
// ruleid: wp-double-unserialize
$prefs = \maybe_unserialize(get_user_meta($user_id, 'owc_preferences', true));
// ruleid: wp-double-unserialize
$cache = maybe_unserialize(get_transient('owc_vacancies'));
// ok: wp-double-unserialize
$config = get_option('owc_form_config');
// ok: wp-double-unserialize
$value = maybe_unserialize($wpdb->get_var($wpdb->prepare("SELECT meta_value FROM {$wpdb->postmeta} WHERE meta_id = %d", $id)));
