<?php
global $wpdb;
// ruleid: wpdb-query-string-interpolation
$wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_type = '$type'");
// ruleid: wpdb-query-string-interpolation
$wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE ID = %d AND post_status = '" . $status . "'", $id);
// ok: wpdb-query-string-interpolation
$wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_type = 'page'");
// ok: wpdb-query-string-interpolation
$wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->postmeta} WHERE meta_key = %s", $key));
// ok: wpdb-query-string-interpolation
$wpdb->get_results($sql);
// ok: wpdb-query-string-interpolation
$this->wpdb->get_col("SELECT user_email FROM {$this->wpdb->users}");
// ok: wpdb-query-string-interpolation
$this->wpdb->prepare("SELECT ID FROM {$this->wpdb->posts} WHERE post_type IN ($placeholders)", ...$types);
// ruleid: wpdb-query-string-interpolation
$wpdb->query("DELETE FROM {$wpdb->prefix}log WHERE created < " . $cutoff);
// ruleid: wpdb-query-string-interpolation
$GLOBALS['wpdb']->get_row($where . " LIMIT 1");
// ruleid: wpdb-query-string-interpolation
$this->wpdb->get_var("SELECT COUNT(*) FROM {$this->table} WHERE status = '{$args['status']}'");
// ok: wpdb-query-string-interpolation
$this->wpdb->get_var("SELECT COUNT(*) FROM {$this->table} WHERE status = 'open'");
// ok: wpdb-query-string-interpolation
$wpdb->query("TRUNCATE TABLE " . $wpdb->prefix . "owc_log");
// ok: wpdb-query-string-interpolation
$wpdb->get_results('SELECT * FROM table_with_$_literal_dollar');
// ok: wpdb-query-string-interpolation
$repo->query("SELECT * FROM t WHERE a = '$a'");
