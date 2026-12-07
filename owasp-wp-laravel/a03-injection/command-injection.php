<?php
// ruleid: command-injection
shell_exec('wp elasticpress sync --post-id=' . $_POST['post_id'] . ' > /dev/null &');
// ok: command-injection
shell_exec('wp elasticpress sync --post-id=' . absint($_POST['post_id']) . ' > /dev/null &');
// ok: command-injection
exec('convert ' . escapeshellarg($_GET['f']));
function export_pdf(WP_REST_Request $request) {
    $file = $request->get_param('file');
    // ruleid: command-injection
    system("pdftotext /uploads/$file -");
    // ruleid: command-injection
    $p = proc_open('wkhtmltopdf ' . $file . ' out.pdf', $spec, $pipes);
    // ok: command-injection
    $p = proc_open(['wkhtmltopdf', $file, 'out.pdf'], $spec, $pipes);
    // ruleid: command-injection
    \exec('gs -sOutputFile=' . $file);
    // ok: command-injection
    system('pdftotext /uploads/' . escapeshellarg($file) . ' -');
    // ok: command-injection
    exec('wp cron event run --due-now');
}
function notify($atts) {
    // ruleid: command-injection
    mail($to, 'Subject', $body, '', '-f' . $atts['from']);
    // ok: command-injection
    mail($atts['to'], 'Subject', $body);
}
class ConvertController {
    public function store(Request $request) {
        // ruleid: command-injection
        Process::run('ffmpeg -i ' . $request->input('src') . ' out.mp4');
        // ruleid: command-injection
        $p = Process::fromShellCommandline('git log ' . $request->query('ref'));
        // ruleid: command-injection
        $p = new Process('convert ' . $request->input('name'));
        // ok: command-injection
        $p = new Process(['convert', $request->input('name'), 'out.png']);
    }
}
class Thumbnailer {
    public function handle() {
        $this->convert($_POST['file']);
        $this->convert(escapeshellarg($_POST['file']));
    }
    private function convert($file) {
        // ruleid: command-injection
        exec('convert ' . $file . ' thumb.png');
    }
}
