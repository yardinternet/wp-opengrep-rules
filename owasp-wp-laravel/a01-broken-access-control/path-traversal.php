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
