<?php
function save_file($upload, $data) {
    $decoded = base64_decode($data);
    // ruleid: file-write-without-type-validation
    file_put_contents($upload['path'] . '/' . $name, base64_decode($data));
}
function save_checked($upload, $data, $name) {
    $type = wp_check_filetype_and_ext($tmp, $name);
    // ok: file-write-without-type-validation
    file_put_contents($upload['path'] . '/' . $name, base64_decode($data));
}
function handle_cv() {
    $target = wp_upload_dir()['basedir'] . '/cv/' . $_FILES['cv']['name'];
    // ruleid: file-write-without-type-validation
    move_uploaded_file($_FILES['cv']['tmp_name'], $target);
}
function handle_cv_checked() {
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    if (finfo_file($finfo, $_FILES['cv']['tmp_name']) !== 'application/pdf') { return; }
    // ok: file-write-without-type-validation
    move_uploaded_file($_FILES['cv']['tmp_name'], $target);
}
function save_signature($request) {
    // ruleid: file-write-without-type-validation
    $image = base64_decode($request['signature']);
    file_put_contents($dir . '/signature.png', $image);
}
function save_via_filesystem($data) {
    global $wp_filesystem;
    // ruleid: file-write-without-type-validation
    $wp_filesystem->put_contents($path, base64_decode($data), FS_CHMOD_FILE);
}
class SignatureUpload {
    public function store($data) {
        if (! $this->checkMimeType($data)) { return; }
        // ok: file-write-without-type-validation
        $this->filesystem->put_contents($this->path, base64_decode($data));
    }
}
function write_cache($items) {
    // ok: file-write-without-type-validation
    file_put_contents($cacheFile, wp_json_encode($items));
}
