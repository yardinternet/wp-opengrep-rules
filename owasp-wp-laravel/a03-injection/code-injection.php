<?php
class FactoryFilter {
    public function make(WP_REST_Request $request) {
        $class = 'OWC\\OpenWOO\\Filters\\' . ucfirst($request->get_param('filter'));
        // ruleid: code-injection
        return new $class();
    }
    public function call() {
        // ruleid: code-injection
        call_user_func($_GET['cb'], 1);
        // ok: code-injection
        call_user_func([$this, 'known'], $_GET['cb']);
        // ok: code-injection
        $v = $this->request->get_param('x');
        // ok: code-injection
        add_filter('template_include', function ($t) { echo $this->call($this->request->path()); return $t; });
    }
    public function dispatch(WP_REST_Request $request) {
        $action = $request->get_param('action');
        // ruleid: code-injection
        return $this->$action($request);
    }
    public function sort(array $rows) {
        // ruleid: code-injection
        usort($rows, $_GET['compare']);
        // ok: code-injection
        usort($rows, fn ($a, $b) => strcmp($a[$_GET['key']], $b[$_GET['key']]));
        // ruleid: code-injection
        $rows = array_map($_POST['format'], $rows);
        // ok: code-injection
        $rows = array_map('intval', $_POST['ids']);
        // ruleid: code-injection
        add_action('init', $_REQUEST['hook_cb']);
        return $rows;
    }
    public function legacy() {
        // ruleid: code-injection
        eval('$value = ' . $_POST['expr'] . ';');
        // ruleid: code-injection
        $out = preg_replace($_GET['pattern'], $_GET['replace'], $subject);
        // ok: code-injection
        $out = preg_replace('/[^a-z0-9-]/', '', $_GET['slug']);
        $formatter = $_GET['formatter'];
        // ruleid: code-injection
        echo $formatter($subject);
        $known = 'strtoupper';
        // ok: code-injection
        echo $known($_GET['slug']);
        $remote = json_decode(wp_remote_retrieve_body($response), true);
        // ruleid: code-injection
        $handler = $remote['handler']::fromArray($remote);
    }
}
class PreviewController {
    public function show(Request $request) {
        // ruleid: code-injection
        return Blade::render($request->input('template'), ['user' => $request->user()]);
    }
    public function make(Request $request) {
        $type = $request->input('type');
        // ruleid: code-injection
        return $type::query()->get();
    }
    public function instance(Request $request) {
        $obj = $request->input('type');
        // ok: code-injection
        $model = News::class;
        // ok: code-injection
        $r = $model::find($request->input('id'));
        // ok: code-injection
        $t = $request->input('y') . $model::baz();
        // ok: code-injection
        return static::query($request->input('z'));
    }
    public function safe(Request $request) {
        $map = ['news' => News::class, 'event' => Event::class];
        $class = $map[$request->input('type')] ?? News::class;
        // ok: code-injection
        return Blade::render('<x-list :items="$items" />', ['items' => News::all()]);
    }
    public function filtered(Request $request) {
        $model = News::class;
        // ok: code-injection
        return $model::query()->where('type', $request->input('type'))->get();
    }
}
