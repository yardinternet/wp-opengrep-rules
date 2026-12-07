<?php
// ruleid: extract-user-input
extract($_POST);
// ok: extract-user-input
extract(['a' => 1]);
function handle(WP_REST_Request $request) {
    $params = $request->get_params();
    // ruleid: extract-user-input
    extract($params);
}
class FormController {
    public function store(Request $request) {
        // ruleid: extract-user-input
        extract($request->all(), EXTR_SKIP);
        // ruleid: extract-user-input
        extract(array_map('sanitize_text_field', $_GET));
    }
}
function view_partial($file, $data) {
    // ok: extract-user-input
    extract($data);
    // ok: extract-user-input
    extract(compact('file'));
    include $file;
}
class Shortcode {
    private function input() {
        return $_GET;
    }
    public function render() {
        // ruleid: extract-user-input
        extract($this->input());
    }
}
