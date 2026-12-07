<?php
function dl() {
    $name = get_query_var('document_name');
    // ruleid: path-traversal
    readfile(WP_CONTENT_DIR . '/docs/' . $name);
    // ruleid: path-traversal
    include plugin_dir_path(__FILE__) . 'views/' . $_GET['view'] . '.php';
    // ruleid: path-traversal
    file_put_contents(ABSPATH . $_POST['filename'], $data);
    // ok: path-traversal
    readfile(WP_CONTENT_DIR . '/docs/' . basename($name));
    // ok: path-traversal
    readfile(WP_CONTENT_DIR . '/docs/' . absint($_GET['id']) . '.pdf');
    global $wp_filesystem;
    // ruleid: path-traversal
    $css = $wp_filesystem->get_contents(get_stylesheet_directory() . '/' . $_GET['file']);
    // ruleid: path-traversal
    copy(__DIR__ . '/template.json', WP_CONTENT_DIR . '/exports/' . $_POST['name']);
    // ok: path-traversal
    move_uploaded_file($_FILES['f']['tmp_name'], $dir . sanitize_file_name($_FILES['f']['name']));
    // ok: path-traversal
    copy($_FILES['f']['tmp_name'], $dir . 'upload.tmp');
    // ok: path-traversal
    $raw = file_get_contents($_FILES['import']['tmp_name']);
    // ruleid: path-traversal
    copy($_FILES['f']['tmp_name'], $dir . $_FILES['f']['name']);
    // ruleid: path-traversal
    move_uploaded_file($_FILES['f']['tmp_name'], $dir . $_FILES['f']['name']);
    // ok: path-traversal
    move_uploaded_file($_FILES["files"]["tmp_name"][$i], $dir . 'upload-' . $i);
    $upload = $_FILES['f'];
    // todook: path-traversal
    copy($upload['tmp_name'], $dir . 'upload.tmp');
    // ok: path-traversal
    $tpl = file_get_contents(__DIR__ . '/tpl/' . pathinfo($_GET['t'], PATHINFO_FILENAME) . '.html');
}
function render_shortcode($atts) {
    $atts = shortcode_atts(['template' => 'list'], $atts);
    // ruleid: path-traversal
    require __DIR__ . '/templates/' . $atts['template'] . '.php';
}
class DownloadController {
    public function show(Request $request) {
        // ruleid: path-traversal
        return Storage::disk('local')->download('reports/' . $request->input('file'));
    }
    public function attachment(Request $request) {
        // ruleid: path-traversal
        return response()->download(storage_path('app/' . $request->query('path')));
    }
    public function slug(Request $request) {
        // ok: path-traversal
        return Storage::get('pages/' . Str::slug($request->input('page')) . '.md');
    }
}
class ZaakDownload {
    public function handle() {
        $file = get_query_var('zaak_download_identification');
        $this->send($file);
        $this->send(basename($file));
    }
    private function send($file) {
        // ruleid: path-traversal
        readfile($file);
        // ruleid: path-traversal
        unlink($file);
    }
    private function cachePath() {
        return WP_CONTENT_DIR . '/cache/' . $_GET['name'];
    }
    public function cached() {
        // ruleid: path-traversal
        return file_get_contents($this->cachePath());
    }
}
class SubmitController {
    public function submit_item(WP_REST_Request $request) {
        $data = json_decode($request->get_body(), true);
        $this->save_file($data['thumbnail'], $data['title']);
    }
    private function save_file($base64_file, $title) {
        $decoded = base64_decode($base64_file);
        $extension = explode('/', finfo_buffer(finfo_open(), $decoded, FILEINFO_EXTENSION))[0];
        $filename = md5(microtime()) . '_' . sanitize_title($title) . '.' . $extension;
        global $wp_filesystem;
        // ok: path-traversal
        $wp_filesystem->put_contents(wp_upload_dir()['path'] . '/' . $filename, $decoded);
    }
}
