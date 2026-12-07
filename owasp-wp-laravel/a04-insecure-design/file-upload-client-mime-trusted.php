<?php
$file = $_FILES['cv'];
// ruleid: file-upload-client-mime-trusted
if (! in_array($file['type'], ['application/pdf', 'image/png'], true)) { return; }
// ok: file-upload-client-mime-trusted
$check = wp_check_filetype_and_ext($file['tmp_name'], $file['name']);
// ruleid: file-upload-client-mime-trusted
$isImage = 0 === strpos($_FILES['avatar']['type'], 'image/');
// ok: file-upload-client-mime-trusted
$type = $post['type'];

function rest_upload(WP_REST_Request $request) {
    $files = $request->get_file_params();
    // ruleid: file-upload-client-mime-trusted
    if ('application/pdf' !== $files['document']['type']) { return new WP_Error('type'); }
}

class DocumentController {
    public function store(Request $request) {
        $upload = $request->file('attachment');
        // ruleid: file-upload-client-mime-trusted
        if (! in_array($upload->getClientOriginalExtension(), ['pdf', 'docx'], true)) { abort(422); }
        // ruleid: file-upload-client-mime-trusted
        $mime = $request->file('attachment')->getClientMimeType();
        // ok: file-upload-client-mime-trusted
        $real = $upload->getMimeType();
        // ok: file-upload-client-mime-trusted
        $ext = $upload->extension();
    }
}
class Upload {
    public function handle() {
        $this->validate($_FILES['document']);
    }
    private function validate(array $file) {
        // ruleid: file-upload-client-mime-trusted
        if ($file['type'] !== 'application/pdf') {
            wp_die('PDF only');
        }
    }
}
