<?php
class Admin {
    public function render() {
        $tab = isset($_GET['tab']) ? $_GET['tab'] : 'general';
        // ruleid: xss-reflected
        echo '<a class="nav-tab" href="?page=ats&tab=' . $tab . '">';
        // ok: xss-reflected
        echo '<a class="nav-tab" href="?page=ats&tab=' . esc_attr($tab) . '">';
        // ok: xss-reflected
        echo absint($_GET['paged']);
        // ruleid: xss-reflected
        printf('<p>Results for %s</p>', $_REQUEST['s']);
        // ok: xss-reflected
        printf('<p>Results for %s</p>', esc_html($_REQUEST['s']));
        // ruleid: xss-reflected
        wp_die('Unknown form: ' . filter_input(INPUT_GET, 'form'));
        // ok: xss-reflected
        wp_die('Unknown form: ' . filter_input(INPUT_GET, 'form', FILTER_SANITIZE_NUMBER_INT));
        $tab = $_GET['tab'] ?? 'general';
        $tab = in_array($tab, ['general', 'mail'], true) ? $tab : 'general';
        // ok: xss-reflected
        echo '<input type="hidden" name="tab" value="' . $tab . '">';
        // ok: xss-reflected
        echo get_the_title();
    }
}
class SearchController {
    public function show(Request $request) {
        // ruleid: xss-reflected
        return response('<h1>' . $request->query('q') . '</h1>');
    }
    public function html(Request $request) {
        // ruleid: xss-reflected
        return new HtmlString('<p>' . $request->input('message') . '</p>');
    }
    public function safe(Request $request) {
        // ok: xss-reflected
        return response('<h1>' . e($request->query('q')) . '</h1>');
    }
    public function view(Request $request) {
        // ok: xss-reflected
        return response(view('search', ['q' => $request->query('q')]));
    }
}
?>
<!-- ruleid: xss-reflected -->
<input value="<?= $_GET['s'] ?>">
<!-- ruleid: xss-reflected -->
<form action="<?php echo $_SERVER['PHP_SELF']; ?>">
