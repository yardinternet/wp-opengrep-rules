<?php
function search() {
    global $wpdb;
    // ruleid: wp-sql-injection-in-prepare
    $wpdb->get_var($wpdb->prepare("SELECT ID FROM x WHERE a = %s ORDER BY " . $_GET['orderby'], $id));
    // ok: wp-sql-injection-in-prepare
    $wpdb->get_var($wpdb->prepare("SELECT ID FROM x WHERE a = %s", $_GET['a']));
    // ok: wp-sql-injection-in-prepare
    $wpdb->get_results($wpdb->prepare("SELECT ID FROM x WHERE a = %s ORDER BY %i", $id, $_GET['orderby']));
    // ok: wp-sql-injection-in-prepare
    $wpdb->get_results($wpdb->prepare("SELECT ID FROM x WHERE a = %s ORDER BY " . sanitize_sql_orderby($_GET['orderby']), $id));
    // ok: wp-sql-injection-in-prepare
    $wpdb->get_results($wpdb->prepare("SELECT ID FROM x WHERE a = %s LIMIT " . absint($_GET['per_page']), $id));
}
class Archive {
    public function items(WP_REST_Request $request) {
        $status = $request->get_param('status');
        $sql = "SELECT ID FROM {$this->wpdb->posts} WHERE post_status = '$status' AND post_author = %d";
        // ruleid: wp-sql-injection-in-prepare
        return $this->wpdb->get_col($this->wpdb->prepare($sql, get_current_user_id()));
    }
}
function block_query($attributes) {
    global $wpdb;
    // ruleid: wp-sql-injection-in-prepare
    return $wpdb->get_results($wpdb->prepare("SELECT * FROM t WHERE type = %s AND {$attributes['column']} = 1", 'x'));
}
