<?php
foreach ($_POST as $key => $value) {
    // ruleid: variable-variables-or-parse-str
    $$key = $value;
}
// ruleid: variable-variables-or-parse-str
extract($_GET);
function render_view($file, $data) {
    // ok: variable-variables-or-parse-str
    extract($data);
    foreach ($data as $key => $value) {
        // ok: variable-variables-or-parse-str
        ${$key} = $value;
    }
}
// ruleid: variable-variables-or-parse-str
parse_str($query);
// ok: variable-variables-or-parse-str
parse_str($query, $args);
class Settings {
    public function save(Request $request) {
        // ruleid: variable-variables-or-parse-str
        extract($request->all());
        foreach ($request->input('fields') as $name => $val) {
            // ruleid: variable-variables-or-parse-str
            $$name = $val;
        }
    }
}
$field = $_POST['field'];
// ruleid: variable-variables-or-parse-str
$$field = $_REQUEST['value'];
$name = 'setting_' . $key;
// ok: variable-variables-or-parse-str
$$name = get_option($name);
// ok: variable-variables-or-parse-str
parse_str(wp_parse_url($url, PHP_URL_QUERY), $query_args);
