<?php
function search(WP_REST_Request $request) {
    global $wpdb;
    $id = $request->get_param('id');
    // ruleid: wp-sql-injection
    $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_author = $id");
    // ruleid: wp-sql-injection
    $wpdb->query("DELETE FROM {$wpdb->prefix}log WHERE ref = '" . $_GET['ref'] . "'");
    // ok: wp-sql-injection
    $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE post_author = %d", $id));
    // ok: wp-sql-injection
    $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_author = " . absint($id));
    // ok: wp-sql-injection
    $wpdb->get_var("SELECT post_title FROM {$wpdb->posts} WHERE ID = " . (int) $_POST['post_id']);
    // ok: wp-sql-injection
    $wpdb->query("DELETE FROM {$wpdb->prefix}log WHERE ref = '" . esc_sql($_GET['ref']) . "'");
    // ok: wp-sql-injection
    $wpdb->insert($wpdb->prefix . 'log', ['ref' => $_GET['ref']]);
    // ok: wp-sql-injection
    $wpdb->get_col("SELECT ID FROM {$wpdb->posts} WHERE post_status = 'publish'");
}
class VacancyRepository {
    public function bySlug($request) {
        // ruleid: wp-sql-injection
        return $this->wpdb->get_row("SELECT * FROM {$this->wpdb->posts} WHERE post_name = '" . $request->input('slug') . "'");
    }
}
function render_vacancy_count($attributes) {
    global $wpdb;
    $cat = $attributes['category'];
    // ruleid: wp-sql-injection
    return $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->term_relationships} WHERE term_taxonomy_id = $cat");
}
function legacy_lookup($conn, $pdo) {
    // ruleid: wp-sql-injection
    $res = mysqli_query($conn, "SELECT * FROM users WHERE email = '" . $_POST['email'] . "'");
    // ruleid: wp-sql-injection
    $rows = $pdo->query("SELECT * FROM users WHERE name = '" . $_COOKIE['name'] . "'");
    // ok: wp-sql-injection
    $rows = $pdo->query("SELECT * FROM users WHERE name = " . $pdo->quote($_COOKIE['name']));
    $stmt = $pdo->prepare('SELECT * FROM users WHERE name = ?');
    // ok: wp-sql-injection
    $stmt->execute([$_COOKIE['name']]);
}
class Repository {
    public function handle(WP_REST_Request $request) {
        $this->bySlug($request->get_param('slug'));
        $this->byId((int) $request->get_param('id'));
    }
    private function bySlug($slug) {
        global $wpdb;
        // ruleid: wp-sql-injection
        return $wpdb->get_row("SELECT * FROM {$wpdb->posts} WHERE post_name = '$slug'");
    }
    private function byId($id) {
        global $wpdb;
        // ok: wp-sql-injection
        return $wpdb->get_row("SELECT * FROM {$wpdb->posts} WHERE ID = $id");
    }
}
