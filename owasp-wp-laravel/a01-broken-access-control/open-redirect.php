<?php
function r() {
    // ruleid: open-redirect
    wp_redirect($_GET['redirect_to']);
    $to = $_REQUEST['return'];
    // ruleid: open-redirect
    header('Location: ' . $to);
    // ok: open-redirect
    wp_safe_redirect($_GET['redirect_to']);
    // ok: open-redirect
    wp_redirect(wp_validate_redirect($_GET['redirect_to'], home_url()));
    // ok: open-redirect
    wp_redirect(home_url('/' . $_GET['p']));
}
class Search {
    public function handle() {
        $request = Request::capture();
        $url = $request->url() . '/?' . http_build_query(['q' => $request->get('s')]);
        // ok: open-redirect
        wp_redirect($url);
    }
}
class C {
    public function cb(Request $request) {
        // ruleid: open-redirect
        return redirect()->away($request->input('next'));
    }
    public function back(Request $request) {
        // ruleid: open-redirect
        return redirect($request->query('back'));
    }
    public function legacy(Request $request) {
        // ruleid: open-redirect
        return Redirect::to($request->input('url'));
    }
    public function symfony(Request $request) {
        // ruleid: open-redirect
        return new RedirectResponse($request->get('target'));
    }
    public function home(Request $request) {
        // ok: open-redirect
        return redirect()->route('dashboard', ['tab' => $request->query('tab')]);
    }
}
function rest_cb(WP_REST_Request $request) {
    // ruleid: open-redirect
    wp_redirect($request->get_param('to'), 302);
    // ok: open-redirect
    wp_redirect(add_query_arg('msg', $_GET['m'], admin_url('options-general.php')));
    // ruleid: open-redirect
    wp_redirect(add_query_arg('updated', 1, $_POST['_wp_http_referer']));
    // ok: open-redirect
    header('Content-Disposition: attachment; filename=' . $_GET['f']);
    exit;
}
class ReturnUrl {
    private function target() {
        return $_GET['return_to'] ?? home_url();
    }
    public function go() {
        // ruleid: open-redirect
        wp_redirect($this->target());
        exit;
    }
    public function go_safe() {
        // ok: open-redirect
        wp_redirect($this->validated($this->target()));
        exit;
    }
    private function validated($url) {
        return wp_validate_redirect($url, home_url());
    }
}
