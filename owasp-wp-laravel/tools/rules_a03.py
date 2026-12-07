from common import *

RULES, add = collector()
CAT = "a03-injection"

# --------------------------------------------------------------------------- #
# SQL injection
# --------------------------------------------------------------------------- #
SAN_SQL = SAN_NUM + [
    P("$DB->prepare(...)"),
    FN("esc_sql", "sanitize_sql_orderby", "sanitize_title", "mysqli_real_escape_string"),
    P("$C->real_escape_string(...)"),
    P("$C->quote(...)"),
    P("DB::getPdo()->quote(...)"),
    # Allow-listed column/direction: in_array($sort, ['title', 'date'], true) ? $sort : 'date'
    P("in_array($X, $L, true) ? $X : $D"),
]
WPDB = r"^\$(wpdb|this->wpdb|this->db|GLOBALS\[['\"]wpdb['\"]\])$"

add(CAT, "wp-sql-injection", "ERROR",
    "User input reaches the SQL string of a $wpdb/mysqli/PDO query. Use $wpdb->prepare() with %d/%s/%i "
    "placeholders for every value and identifier, or cast to int. esc_sql() only protects values inside "
    "quotes.",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_WEB + SRC_ATTRIBUTES,
     "pattern-sanitizers": SAN_SQL,
     "pattern-sinks": [
         PS(P("$DB->$M($Q, ...)"), R("$DB", WPDB), R("$M", r"^(query|get_results|get_row|get_var|get_col)$"), {"focus-metavariable": "$Q"}),
         PS(P("$FN($C, $Q, ...)"), R("$FN", r"^\\?(mysqli_query|mysqli_multi_query|mysqli_prepare|mysqli_real_query)$"), {"focus-metavariable": "$Q"}),
         PS(P("$C->$M($Q, ...)"), R("$C", r"(?i)^\$[\w>\-]*(pdo|mysqli|dbh|conn|connection)$"), R("$M", r"^(query|exec|prepare|multi_query|real_query)$"), {"focus-metavariable": "$Q"}),
     ]},
    "A03", "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    """<?php
function search(WP_REST_Request $request) {
    global $wpdb;
    $id = $request->get_param('id');
    // ruleid: wp-sql-injection
    $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_author = $id");
    // ruleid: wp-sql-injection
    $wpdb->query("DELETE FROM {$wpdb->prefix}log WHERE ref = '" . $_GET['ref'] . "'");
    // ok: wp-sql-injection
    $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE post_author = %d", $id));
    // ok: wp-sql-injection
    $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_author = " . absint($id));
    // ok: wp-sql-injection
    $wpdb->get_var("SELECT post_title FROM {$wpdb->posts} WHERE ID = " . (int) $_POST['post_id']);
    // ok: wp-sql-injection
    $wpdb->query("DELETE FROM {$wpdb->prefix}log WHERE ref = '" . esc_sql($_GET['ref']) . "'");
    // ok: wp-sql-injection
    $wpdb->insert($wpdb->prefix . 'log', ['ref' => $_GET['ref']]);
    // ok: wp-sql-injection
    $wpdb->get_col("SELECT ID FROM {$wpdb->posts} WHERE post_status = 'publish'");
}
class VacancyRepository {
    public function bySlug($request) {
        // ruleid: wp-sql-injection
        return $this->wpdb->get_row("SELECT * FROM {$this->wpdb->posts} WHERE post_name = '" . $request->input('slug') . "'");
    }
}
function render_vacancy_count($attributes) {
    global $wpdb;
    $cat = $attributes['category'];
    // ruleid: wp-sql-injection
    return $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->term_relationships} WHERE term_taxonomy_id = $cat");
}
function legacy_lookup($conn, $pdo) {
    // ruleid: wp-sql-injection
    $res = mysqli_query($conn, "SELECT * FROM users WHERE email = '" . $_POST['email'] . "'");
    // ruleid: wp-sql-injection
    $rows = $pdo->query("SELECT * FROM users WHERE name = '" . $_COOKIE['name'] . "'");
    // ok: wp-sql-injection
    $rows = $pdo->query("SELECT * FROM users WHERE name = " . $pdo->quote($_COOKIE['name']));
    $stmt = $pdo->prepare('SELECT * FROM users WHERE name = ?');
    // ok: wp-sql-injection
    $stmt->execute([$_COOKIE['name']]);
}
class Repository {
    public function handle(WP_REST_Request $request) {
        $this->bySlug($request->get_param('slug'));
        $this->byId((int) $request->get_param('id'));
    }
    private function bySlug($slug) {
        global $wpdb;
        // ruleid: wp-sql-injection
        return $wpdb->get_row("SELECT * FROM {$wpdb->posts} WHERE post_name = '$slug'");
    }
    private function byId($id) {
        global $wpdb;
        // ok: wp-sql-injection
        return $wpdb->get_row("SELECT * FROM {$wpdb->posts} WHERE ID = $id");
    }
}
""", conf="HIGH", impact="HIGH",
    refs=["https://developer.wordpress.org/reference/classes/wpdb/prepare/"])

# --------------------------------------------------------------------------- #
add(CAT, "wp-sql-injection-in-prepare", "ERROR",
    "User input is concatenated/interpolated into the query string passed to $wpdb->prepare(). prepare() "
    "only escapes the placeholder arguments; whatever is already in the format string goes to MySQL as "
    "is. Pass the value as a %s/%d/%i placeholder argument, or map ORDER BY columns onto an allow-list.",
    {"mode": "taint",
     "options": TAINT_OPTIONS,
     "pattern-sources": SRC_WEB + SRC_ATTRIBUTES,
     "pattern-sanitizers": [x for x in SAN_SQL if x != P("$DB->prepare(...)")],
     "pattern-sinks": [PS(P("$DB->prepare($Q, ...)"), R("$DB", WPDB), {"focus-metavariable": "$Q"})]},
    "A03", "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    """<?php
function search() {
    global $wpdb;
    // ruleid: wp-sql-injection-in-prepare
    $wpdb->get_var($wpdb->prepare("SELECT ID FROM x WHERE a = %s ORDER BY " . $_GET['orderby'], $id));
    // ok: wp-sql-injection-in-prepare
    $wpdb->get_var($wpdb->prepare("SELECT ID FROM x WHERE a = %s", $_GET['a']));
    // ok: wp-sql-injection-in-prepare
    $wpdb->get_results($wpdb->prepare("SELECT ID FROM x WHERE a = %s ORDER BY %i", $id, $_GET['orderby']));
    // ok: wp-sql-injection-in-prepare
    $wpdb->get_results($wpdb->prepare("SELECT ID FROM x WHERE a = %s ORDER BY " . sanitize_sql_orderby($_GET['orderby']), $id));
    // ok: wp-sql-injection-in-prepare
    $wpdb->get_results($wpdb->prepare("SELECT ID FROM x WHERE a = %s LIMIT " . absint($_GET['per_page']), $id));
}
class Archive {
    public function items(WP_REST_Request $request) {
        $status = $request->get_param('status');
        $sql = "SELECT ID FROM {$this->wpdb->posts} WHERE post_status = '$status' AND post_author = %d";
        // ruleid: wp-sql-injection-in-prepare
        return $this->wpdb->get_col($this->wpdb->prepare($sql, get_current_user_id()));
    }
}
function block_query($attributes) {
    global $wpdb;
    // ruleid: wp-sql-injection-in-prepare
    return $wpdb->get_results($wpdb->prepare("SELECT * FROM t WHERE type = %s AND {$attributes['column']} = 1", 'x'));
}
""", conf="HIGH", impact="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "wpdb-query-string-interpolation", "WARNING",
    "SQL is built by interpolating/concatenating PHP variables into the query string, inside "
    "$wpdb->prepare() or a query method. Even when today's variable is safe this pattern regularly turns "
    "into SQL injection; in prepare() it also defeats the placeholders. Pass every value through a "
    "placeholder (%d, %s, %f, %i for identifiers).",
    {"patterns": [
        P("$DB->$M($Q, ...)"),
        R("$DB", WPDB),
        R("$M", r"^(query|get_results|get_row|get_var|get_col|prepare)$"),
        R("$Q", r"""(?s)^(".*\$(?!(this->)?wpdb->(prefix|base_prefix|posts|postmeta|options|users|usermeta|terms|termmeta|term_taxonomy|term_relationships|comments|commentmeta|links|blogs|blogmeta|site|sitemeta|signups|registration_log)\b)(?!this->(table|table_name)\b)(?!\{?\$?(placeholders?|in_placeholders|format|formats|ids_placeholders)\b)[a-zA-Z_{].*|.*\.\s*\$(?!(this->)?wpdb->)\w.*|.*\$(?!(this->)?wpdb->)\w+(->\w+)?(\[[^\]]*\])?\s*\..*)$"""),
        {"pattern-not": "$DB->$M($DB->prepare(...), ...)"},
        R("$Q", r"""(?s)^(?!\s*\$\w+\s*$).*"""),
    ]},
    "A03", "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    """<?php
global $wpdb;
// ruleid: wpdb-query-string-interpolation
$wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_type = '$type'");
// ruleid: wpdb-query-string-interpolation
$wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE ID = %d AND post_status = '" . $status . "'", $id);
// ok: wpdb-query-string-interpolation
$wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_type = 'page'");
// ok: wpdb-query-string-interpolation
$wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->postmeta} WHERE meta_key = %s", $key));
// ok: wpdb-query-string-interpolation
$wpdb->get_results($sql);
// ok: wpdb-query-string-interpolation
$this->wpdb->get_col("SELECT user_email FROM {$this->wpdb->users}");
// ok: wpdb-query-string-interpolation
$this->wpdb->prepare("SELECT ID FROM {$this->wpdb->posts} WHERE post_type IN ($placeholders)", ...$types);
// ruleid: wpdb-query-string-interpolation
$wpdb->query("DELETE FROM {$wpdb->prefix}log WHERE created < " . $cutoff);
// ruleid: wpdb-query-string-interpolation
$GLOBALS['wpdb']->get_row($where . " LIMIT 1");
// ruleid: wpdb-query-string-interpolation
$this->wpdb->get_var("SELECT COUNT(*) FROM {$this->table} WHERE status = '{$args['status']}'");
// ok: wpdb-query-string-interpolation
$this->wpdb->get_var("SELECT COUNT(*) FROM {$this->table} WHERE status = 'open'");
// ok: wpdb-query-string-interpolation
$wpdb->query("TRUNCATE TABLE " . $wpdb->prefix . "owc_log");
// ok: wpdb-query-string-interpolation
$wpdb->get_results('SELECT * FROM table_with_$_literal_dollar');
// ok: wpdb-query-string-interpolation
$repo->query("SELECT * FROM t WHERE a = '$a'");
""", sub="audit", conf="MEDIUM")

# --------------------------------------------------------------------------- #
INT_ONLY_CONCAT = (
    r"""(?s)^(?!'[^'$]*'(\s*\.\s*((\(int\)\s*|\\?(intval|absint)\()\$[\w>\[\]'-]*\)?|\$[\w>-]*(ID|Id|_id|Count)\(\))"""
    r"""\s*\.\s*'[^'$]*')+$).*"""
)
WHERE_METHODS = (
    r"^(where|orWhere)(Not|In|NotIn|Null|NotNull|Between|NotBetween|Date|Month|Day|Year|Time|Column|Like|"
    r"NotLike|JsonContains|JsonDoesntContain|JsonLength|FullText)?$|^(having|orHaving)(Null|NotNull|Between)?$|"
    r"^firstWhere$"
)
NOT_CLOSURE = r"(?s)^(?!\s*(static\s+)?(function|fn)\b).*"
RAW_METHODS = r"^(whereRaw|orWhereRaw|havingRaw|orHavingRaw|orderByRaw|selectRaw|groupByRaw|fromRaw|joinRaw)$"
add(CAT, "laravel-sql-injection", "ERROR",
    "User input reaches a raw SQL fragment (DB::raw/select/statement/*Raw) or is used as a column name "
    "(orderBy/groupBy/where column). Use bindings (whereRaw('a = ?', [$v])) and map column names onto an "
    "allow-list.",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_WEB,
     "pattern-sanitizers": SAN_SQL,
     "pattern-sinks": [
         PS(P("DB::$M($Q, ...)"), R("$M", r"^(raw|select|selectOne|insert|update|delete|statement|unprepared|scalar|cursor)$"), {"focus-metavariable": "$Q"}),
         PS(P("$B->$M($Q, ...)"), R("$M", RAW_METHODS), {"focus-metavariable": "$Q"}),
         PS(P("$B::$M($Q, ...)"), R("$M", RAW_METHODS), {"focus-metavariable": "$Q"}),
         PS(P("$B->$M($COL, ...)"), R("$M", r"^(orderBy|orderByDesc|groupBy|latest|oldest|pluck)$"), {"focus-metavariable": "$COL"}),
         # Column name (first argument) of the where family; the value arguments are bound.
         PS(EITHER("$B->$M($COL, ...)", "$B::$M($COL, ...)"), R("$M", WHERE_METHODS),
            {"pattern-not": "$B->$M([...], ...)"}, {"pattern-not": "$B::$M([...], ...)"},
            R("$COL", NOT_CLOSURE), {"focus-metavariable": "$COL"}),
     ]},
    "A03", "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    """<?php
class SearchController {
    public function index(Request $request) {
        $q = $request->input('q');
        // ruleid: laravel-sql-injection
        $rows = DB::select("select * from vacancies where title like '%$q%'");
        // ruleid: laravel-sql-injection
        Vacancy::query()->whereRaw("city = '" . request()->query('city') . "'")->get();
        // ruleid: laravel-sql-injection
        Vacancy::query()->orderBy($request->input('sort'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->whereRaw('city = ?', [$request->input('city')])->get();
        // ruleid: laravel-sql-injection
        DB::statement('UPDATE vacancies SET views = views + 1 WHERE slug = "' . $request->route('slug') . '"');
        // ruleid: laravel-sql-injection
        $count = DB::table('vacancies')->select(DB::raw('count(*) as total, ' . $request->query('group')))->get();
        // ruleid: laravel-sql-injection
        Vacancy::query()->groupBy(request('group'))->get();
        // ruleid: laravel-sql-injection
        Vacancy::selectRaw("count(*) as n, {$request->input('field')}")->get();
        // ruleid: laravel-sql-injection
        Vacancy::orderBy($request->input('sort'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->havingRaw('count(*) > ' . (int) $request->input('min'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->orderBy('published_at', $request->input('dir') === 'asc' ? 'asc' : 'desc')->get();
        // ok: laravel-sql-injection
        Vacancy::query()->where('city', $request->input('city'))->get();
        $sort = in_array($request->input('sort'), ['title', 'published_at'], true) ? $request->input('sort') : 'published_at';
        // ok: laravel-sql-injection
        Vacancy::query()->orderBy($sort)->get();
        // ruleid: laravel-sql-injection
        Vacancy::query()->where($request->input('column'), 'open')->get();
        $col = $request->query('filter');
        // ruleid: laravel-sql-injection
        Vacancy::query()->orWhereIn($col, [1, 2])->get();
        // ruleid: laravel-sql-injection
        Vacancy::whereNull($request->input('field'))->get();
        // ruleid: laravel-sql-injection
        DB::table('vacancies')->whereColumn($request->input('a'), 'updated_at')->get();
        // ok: laravel-sql-injection
        Vacancy::query()->where('status', '=', $request->input('status'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->whereIn('id', $request->input('ids'))->orWhere('city', 'like', $request->input('q'))->get();
        // ok: laravel-sql-injection
        Vacancy::query()->where(['city' => $request->input('city')])->get();
        // ok: laravel-sql-injection
        Vacancy::query()->where(function ($q) use ($request) { $q->where('a', $request->input('a')); })->get();
    }
}
class ReportController {
    public function index(Request $request) {
        return $this->sorted($request->input('sort'));
    }
    private function sorted($column) {
        // ruleid: laravel-sql-injection
        return DB::select("SELECT * FROM reports ORDER BY $column");
    }
}
""", conf="HIGH", impact="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "laravel-raw-query-interpolation", "WARNING",
    "A raw Laravel SQL fragment is built with string interpolation/concatenation. Use ? bindings instead.",
    {"pattern-either": [
        PS(P("DB::$M($Q, ...)"), R("$M", r"^(raw|select|selectOne|statement|unprepared|scalar)$"),
           R("$Q", r"""(?s)^(".*\$[a-zA-Z_{].*|.*\.\s*\$\w.*|.*\$\w+(->\w+)?\s*\..*)$"""),
           R("$Q", INT_ONLY_CONCAT)),
        PS(P("$B->$M($Q, ...)"), R("$M", RAW_METHODS),
           R("$Q", r"""(?s)^(".*\$[a-zA-Z_{].*|.*\.\s*\$\w.*|.*\$\w+(->\w+)?\s*\..*)$"""),
           # Only a number is concatenated: (int)/intval()/absint() or an *ID()/*Id()/*Count() getter.
           R("$Q", INT_ONLY_CONCAT)),
    ]},
    "A03", "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    """<?php
// ruleid: laravel-raw-query-interpolation
$q->whereRaw("status = '$status'");
// ok: laravel-raw-query-interpolation
$q->whereRaw('status = ?', [$status]);
// ok: laravel-raw-query-interpolation
$query->orderByRaw('FIELD(ID, ' . $this->attributes->stickyPostID() . ') DESC');
// ok: laravel-raw-query-interpolation
$query->orderByRaw('FIELD(ID, ' . (int) $id . ') DESC');
// ruleid: laravel-raw-query-interpolation
$rows = DB::select("SELECT * FROM vacancies WHERE city = '{$city}'");
// ruleid: laravel-raw-query-interpolation
$q->select(DB::raw('count(*) as total, ' . $column));
// ruleid: laravel-raw-query-interpolation
$q->selectRaw($column . ' as label');
// ruleid: laravel-raw-query-interpolation
$rows = Vacancy::whereRaw("status = '$status'")->get();
// ok: laravel-raw-query-interpolation
$rows = DB::select('SELECT * FROM vacancies WHERE city = ?', [$city]);
// ok: laravel-raw-query-interpolation
$q->select(DB::raw('count(*) as total'));
// ok: laravel-raw-query-interpolation
$q->where('status', "$status");
// ok: laravel-raw-query-interpolation
$q->select(DB::raw('FIELD(ID, ' . intval($id) . ') AS pos'));
// ok: laravel-raw-query-interpolation
DB::statement('UPDATE vacancies SET views = views + 1 WHERE id = ' . (int) $id . '');
// ok: laravel-raw-query-interpolation
$rows = DB::select('SELECT * FROM vacancies WHERE id = ' . $vacancy->getID() . ' LIMIT 1');
// ruleid: laravel-raw-query-interpolation
DB::statement('UPDATE vacancies SET views = views + 1 WHERE slug = ' . $slug . '');
""", sub="audit")

# --------------------------------------------------------------------------- #
# Cross-site scripting
# --------------------------------------------------------------------------- #
XSS_SINKS = [
    P("echo ...;"),
    P("print($X)"),
    P("printf(...)"),
    P("vprintf(...)"),
    P("die($X)"),
    P("exit($X)"),
    P("wp_die(...)"),
    FOCUS("response($X, ...)", "$X"),
    FOCUS("Response::make($X, ...)", "$X"),
    FOCUS("new HtmlString($X)", "$X"),
]
add(CAT, "xss-reflected", "ERROR",
    "Request input is written to the HTML response without escaping (reflected XSS). Escape late, for "
    "the context: esc_html(), esc_attr(), esc_url(), wp_kses_post(), or e()/{{ }} in Laravel.",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_WEB,
     "pattern-sanitizers": SAN_XSS,
     "pattern-sinks": XSS_SINKS},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """<?php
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
class SettingsPage {
    private $active_tab;
    public function __construct() {
        $this->active_tab = $_REQUEST['tab'] ?? 'general';
    }
    public function screen() {
        $this->form($this->active_tab);
        $this->form_escaped($this->active_tab);
    }
    private function form(string $current_tab) {
        // ruleid: xss-reflected
        echo '<input type="hidden" name="tab" value="' . $current_tab . '">';
    }
    private function form_escaped(string $current_tab) {
        // ok: xss-reflected
        echo '<input type="hidden" name="tab" value="' . esc_attr($current_tab) . '">';
    }
    private function term() {
        return $_GET['s'] ?? '';
    }
    private function clean($value) {
        return esc_html($value);
    }
    public function results() {
        // ruleid: xss-reflected
        echo '<h2>' . $this->term() . '</h2>';
        // ok: xss-reflected
        echo '<h2>' . $this->clean($this->term()) . '</h2>';
    }
}
?>
<!-- ruleid: xss-reflected -->
<input value="<?= $_GET['s'] ?>">
<!-- ruleid: xss-reflected -->
<form action="<?php echo $_SERVER['PHP_SELF']; ?>">
""", conf="HIGH", impact="HIGH")

# --------------------------------------------------------------------------- #
RETURN_HTML = EITHER(
    PS(P("return $X;"), R("$X", r"(?s).*<[a-zA-Z/!].*"), {"focus-metavariable": "$X"}),
    # Not $result: API clients and parsers return their data as $result.
    PS(P("return $X;"), R("$X", r"(?i)^\$(html|output|markup|out|block_content)$"), {"focus-metavariable": "$X"}),
)
add(CAT, "xss-block-or-shortcode-attributes", "WARNING",
    "Block or shortcode attributes are output without escaping. Contributors (who lack unfiltered_html) "
    "control these attributes, and kses does not filter block attributes, so this is stored XSS that "
    "fires for editors and admins. Escape every attribute with esc_html/esc_attr/esc_url when rendering.",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_ATTRIBUTES,
     "pattern-sanitizers": SAN_XSS,
     "pattern-sinks": [P("echo ...;"), P("printf(...)"), P("print($X)"), RETURN_HTML]},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """<?php
function render_block_personal_data($attributes, $content) {
    $tag = $attributes['htmlElement'] ?? 'p';
    // ruleid: xss-block-or-shortcode-attributes
    return '<' . $tag . ' class="label">' . $attributes['label'] . '</' . $tag . '>';
}
function button_shortcode($atts) {
    $a = shortcode_atts(['label' => 'Apply', 'url' => '#'], $atts);
    // ruleid: xss-block-or-shortcode-attributes
    echo sprintf('<a href="%s">%s</a>', $a['url'], $a['label']);
    // ok: xss-block-or-shortcode-attributes
    echo sprintf('<a href="%s">%s</a>', esc_url($a['url']), esc_html($a['label']));
}
function align($attributes) {
    // ok: xss-block-or-shortcode-attributes
    return $attributes['align'] ?? 'none';
}
function render_card($attributes, $content, $block) {
    $html = '<div class="card">';
    $html .= '<h3>' . $block->attributes['title'] . '</h3>';
    $html .= '</div>';
    // ruleid: xss-block-or-shortcode-attributes
    return $html;
}
function render_heading($attributes) {
    $level = in_array($attributes['level'], ['h2', 'h3', 'h4'], true) ? $attributes['level'] : 'h2';
    $tag = Render::headingTag($attributes['tag'] ?? null);
    // ok: xss-block-or-shortcode-attributes
    printf('<%1$s class="%2$s">%3$s</%1$s>', $level, esc_attr($attributes['className'] ?? ''), esc_html($attributes['text']));
    // ok: xss-block-or-shortcode-attributes
    echo '<' . $tag . ' data-columns="' . absint($attributes['columns']) . '"></' . $tag . '>';
    // ruleid: xss-block-or-shortcode-attributes
    print('<p class="' . $attributes['className'] . '">');
}
function wrapper($attributes, $content) {
    // ok: xss-block-or-shortcode-attributes
    return '<div ' . get_block_wrapper_attributes() . '>' . $content . '</div>';
}
function render_teaser($attributes) {
    return teaser_title($attributes['title']) . teaser_label($attributes['label']);
}
function teaser_title($title) {
    // ruleid: xss-block-or-shortcode-attributes
    return '<h3>' . $title . '</h3>';
}
function teaser_label($label) {
    // ok: xss-block-or-shortcode-attributes
    return '<span>' . esc_html($label) . '</span>';
}
""")

# --------------------------------------------------------------------------- #
add(CAT, "xss-remote-api-data", "WARNING",
    "Data from a remote API response is written to the page without escaping. A compromised or "
    "misbehaving upstream (case system, ATS feed, agenda, Regicare, ...) becomes stored XSS on this site. "
    "Escape remote data like user input; use wp_kses_post() only for intended rich text.",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_REMOTE,
     "pattern-sanitizers": SAN_XSS,
     "pattern-sinks": [P("echo ...;"), P("printf(...)"), P("print($X)"), RETURN_HTML]},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """<?php
function show_zaak($url) {
    $zaak = json_decode(wp_remote_retrieve_body(wp_remote_get($url)));
    // ruleid: xss-remote-api-data
    echo '<h2>' . $zaak->omschrijving . '</h2>';
    // ok: xss-remote-api-data
    echo '<h2>' . esc_html($zaak->omschrijving) . '</h2>';
    // ok: xss-remote-api-data
    echo '<div class="toelichting">' . wp_kses_post($zaak->toelichting) . '</div>';
    // ok: xss-remote-api-data
    echo '<span>' . count($zaak->documenten) . '</span>';
}
class AgendaBlock {
    public function render() {
        $response = Http::get($this->endpoint);
        $items = $response->json();
        $out = '<ul>';
        foreach ($items as $item) {
            $out .= '<li>' . $item['title'] . '</li>';
        }
        // ruleid: xss-remote-api-data
        return $out . '</ul>';
    }
    public function legacy($ch) {
        $body = curl_exec($ch);
        // ruleid: xss-remote-api-data
        printf('<div class="feed">%s</div>', $body);
    }
    public function local() {
        $title = get_option('agenda_title');
        // ok: xss-remote-api-data
        echo '<h2>' . $title . '</h2>';
    }
}
class ApiClient {
    public function fetch($url) {
        $result = json_decode(wp_remote_retrieve_body(wp_remote_get($url)), true);
        // ok: xss-remote-api-data
        return $result;
    }
    private function parseHeaders($raw) {
        $result = [];
        foreach (explode("\\n", $raw) as $line) {
            $result[] = trim($line);
        }
        // ok: xss-remote-api-data
        return $result;
    }
    public function headers($ch) {
        return $this->parseHeaders(curl_exec($ch));
    }
    public function renderTitle($url) {
        $this->title($this->fetch($url));
    }
    private function title($item) {
        // ruleid: xss-remote-api-data
        echo '<h2>' . $item['title'] . '</h2>';
    }
}
""", conf="MEDIUM")

# --------------------------------------------------------------------------- #
add(CAT, "wp-add-query-arg-xss", "WARNING",
    "add_query_arg()/remove_query_arg() without an explicit URL builds on the current REQUEST_URI and do "
    "not escape it. Echoing the result unescaped is a well-known reflected XSS. Wrap it in esc_url().",
    {"mode": "taint",
     "options": INTRAFILE,
     "pattern-sources": [
         PS(P("add_query_arg($K, $V)"), {"pattern-not": "add_query_arg([...], $V)"}),
         P("add_query_arg([...])"),
         P("remove_query_arg($K)"),
     ],
     "pattern-sanitizers": SAN_XSS,
     "pattern-sinks": [P("echo ...;"), P("printf(...)"), P("print($X)")]},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """<?php
// ruleid: wp-add-query-arg-xss
echo '<a href="' . add_query_arg('paged', 2) . '">Next</a>';
$url = remove_query_arg('filter');
// ruleid: wp-add-query-arg-xss
echo "<a href='$url'>Reset</a>";
// ok: wp-add-query-arg-xss
echo '<a href="' . esc_url(add_query_arg('paged', 2)) . '">Next</a>';
// ruleid: wp-add-query-arg-xss
printf('<form action="%s" method="post">', add_query_arg(['action' => 'export']));
// ok: wp-add-query-arg-xss
echo '<a href="' . add_query_arg('paged', 2, get_permalink()) . '">Next</a>';
// ok: wp-add-query-arg-xss
echo '<a href="' . add_query_arg(['tab' => 'mail'], admin_url('options-general.php')) . '">Mail</a>';
// ok: wp-add-query-arg-xss
echo '<a href="' . remove_query_arg('filter', home_url('/vacatures/')) . '">Reset</a>';
$redirect = add_query_arg('updated', 1);
// ok: wp-add-query-arg-xss
wp_safe_redirect($redirect);
function pagination_url() {
    return add_query_arg('paged', 2);
}
function pagination() {
    // ruleid: wp-add-query-arg-xss
    echo '<a href="' . pagination_url() . '">Next</a>';
    // ok: wp-add-query-arg-xss
    echo '<a href="' . esc_url(pagination_url()) . '">Next</a>';
}
""", conf="HIGH", refs=["https://make.wordpress.org/plugins/2015/04/20/fixing-add_query_arg-and-remove_query_arg-usage/"])

# --------------------------------------------------------------------------- #
add(CAT, "wp-add-query-arg-unencoded-input", "WARNING",
    "User input is passed as a value to add_query_arg() (or to a query-filter builder such as "
    "ZakenFilter::add()), which does NOT URL-encode values. '&', '#' and "
    "'=' in the input inject extra parameters or cut off the rest of the URL. When the URL goes to a "
    "backend API (e.g. a ZGW/case API filtered on BSN), the attacker can override or drop ownership "
    "filters. sanitize_text_field() does not help. Encode with rawurlencode()/urlencode_deep(), or "
    "validate against a strict pattern.",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_WEB + SRC_ATTRIBUTES,
     "pattern-sanitizers": SAN_NUM + [FN("urlencode", "rawurlencode", "urlencode_deep", "rawurlencode_deep",
                                         "sanitize_title", "sanitize_key", "http_build_query", "sanitize_email",
                                         "preg_replace", "wp_generate_uuid4")],
     "pattern-sinks": [
         PS(P("add_query_arg($A, ...)"), {"metavariable-pattern": {"metavariable": "$A", "pattern": "[...]"}}, {"focus-metavariable": "$A"}),
         PS(P("add_query_arg($K, $V, ...)"), R("$K", r"""^['"]"""), {"focus-metavariable": "$V"}),
         PS(P("add_query_arg($A, $U)"), R("$A", r"^\$"), {"focus-metavariable": "$A"}),
         PS(P("$F->$M($K, $V, ...)"), R("$F", r"(?i).*filter.*"), R("$M", r"^(add|set|where|addFilter|addParameter|param|with)$"),
            R("$K", r"""^['"]"""), {"focus-metavariable": "$V"}),
     ]},
    "A03", "CWE-88: Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')",
    """<?php
function zaak() {
    $identification = sanitize_text_field(get_query_var('zaak_identification'));
    // ruleid: wp-add-query-arg-unencoded-input
    $url = add_query_arg(['identificatie' => $identification, 'rol__betrokkeneIdentificatie__natuurlijkPersoon__inpBsn' => $bsn], $base);
    // ok: wp-add-query-arg-unencoded-input
    $url = add_query_arg(['identificatie' => rawurlencode($identification)], $base);
    // ruleid: wp-add-query-arg-unencoded-input
    $url = add_query_arg('zaaknummer', $_GET['zaaknummer'], $base);
    $filter = new ZakenFilter();
    // ruleid: wp-add-query-arg-unencoded-input
    $filter->add('identificatie', $this->decode(get_query_var('zaak_identification')));
    // ok: wp-add-query-arg-unencoded-input
    $filter->add('status', 'open');
    // ok: wp-add-query-arg-unencoded-input
    $url = add_query_arg('page', absint($_GET['page']), $base);
    // ok: wp-add-query-arg-unencoded-input
    $url = add_query_arg('zaaknummer', rawurlencode($_GET['zaaknummer']), $base);
    $args = ['q' => $_GET['q'], 'type' => 'vacancy'];
    // ruleid: wp-add-query-arg-unencoded-input
    $url = add_query_arg($args, $base);
    // ok: wp-add-query-arg-unencoded-input
    $url = add_query_arg(['type' => 'vacancy', 'lang' => get_locale()], $base);
}
function search_link($attributes) {
    // ruleid: wp-add-query-arg-unencoded-input
    return add_query_arg('category', $attributes['category'], home_url('/zoeken/'));
}
class ZaakController {
    public function handle() {
        $identification = get_query_var('zaak_identification');
        $this->validateZaak($identification);
        $this->validateZaak(rawurlencode($identification));
    }
    private function validateZaak($zaakIdentification) {
        $filter = new ZakenFilter();
        // ruleid: wp-add-query-arg-unencoded-input
        $filter->add('identificatie', $zaakIdentification);
        $filter->byBsn(resolve('digid.current_user_bsn'));
    }
    private function zaaktypeUrls(array $attributes) {
        return array_map(fn ($zaaktype) => $zaaktype->url, $this->client->zaaktypen()->all());
    }
    public function block(array $attributes) {
        $filter = new ZakenFilter();
        foreach ($this->zaaktypeUrls($attributes) as $zaaktype) {
            // ok: wp-add-query-arg-unencoded-input
            $filter->add('zaaktype', $zaaktype);
        }
    }
}
""", impact="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "strip-tags-allowlist-keeps-attributes", "INFO",
    "strip_tags() with allowed tags keeps every attribute of those tags, so '<p onmouseover=...>' or "
    "'<a href=\"javascript:...\">' survive. It is not an XSS filter for untrusted HTML (RSS/API content, "
    "form input). Use wp_kses()/wp_kses_post(), which also filters attributes and URL protocols.",
    {"patterns": [
        P("strip_tags($X, $ALLOWED)"),
        {"pattern-not": "strip_tags($X, '')"},
        {"pattern-not-inside": "wp_kses(...)"},
        {"pattern-not-inside": "wp_kses_post(...)"},
        {"pattern-not-inside": "esc_html(...)"},
        {"pattern-not-inside": "esc_attr(...)"},
    ]},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """<?php
function filter_feed($value) {
    // ruleid: strip-tags-allowlist-keeps-attributes
    return strip_tags($value, '<br><p><em><strong>');
}
// ok: strip-tags-allowlist-keeps-attributes
$plain = strip_tags($value);
// ok: strip-tags-allowlist-keeps-attributes
$safe = wp_kses(strip_tags($value, '<p><a>'), ['p' => [], 'a' => ['href' => []]]);
// ruleid: strip-tags-allowlist-keeps-attributes
$excerpt = strip_tags($item->get_description(), ['p', 'a', 'br']);
// ruleid: strip-tags-allowlist-keeps-attributes
echo '<div class="intro">' . strip_tags($_POST['intro'], $allowed_tags) . '</div>';
// ok: strip-tags-allowlist-keeps-attributes
$plain = strip_tags($value, '');
// ok: strip-tags-allowlist-keeps-attributes
echo esc_html(strip_tags($value, '<b>'));
// ok: strip-tags-allowlist-keeps-attributes
$body = wp_kses_post(strip_tags($feed_item, '<p><ul><li>'));
// ok: strip-tags-allowlist-keeps-attributes
$plain = wp_strip_all_tags($value);
""", sub="audit", conf="MEDIUM",
    refs=["https://www.php.net/manual/en/function.strip-tags.php",
          "https://github.com/Automattic/VIP-Coding-Standards/blob/develop/WordPressVIPMinimum/Sniffs/Functions/StripTagsSniff.php"])

# --------------------------------------------------------------------------- #
add(CAT, "wp-esc-attr-in-url-context", "WARNING",
    "esc_attr()/esc_html() is used for a URL attribute (href/src/action). They do not block javascript: "
    "or data: URLs. Use esc_url().",
    {"pattern-either": [
        {"pattern-regex": r"""(?i)\b(href|src|action|formaction|xlink:href|poster)\s*=\s*\\?["']\s*<\?(php\s+echo|=)\s*esc_(attr|html)\s*\("""},
        {"pattern-regex": r"""(?i)\b(href|src|action|formaction|xlink:href|poster)\s*=\s*\\?["']\s*['"]\s*\.\s*esc_(attr|html)\s*\("""},
    ]},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """<?php ?>
<!-- ruleid: wp-esc-attr-in-url-context -->
<a href="<?php echo esc_attr($url); ?>">x</a>
<?php
// ruleid: wp-esc-attr-in-url-context
echo '<a href="' . esc_attr($link) . '">';
?>
<!-- ok: wp-esc-attr-in-url-context -->
<a href="<?php echo esc_url($url); ?>" title="<?php echo esc_attr($t); ?>">x</a>
<!-- ruleid: wp-esc-attr-in-url-context -->
<img src="<?= esc_attr($logo) ?>" alt="">
<!-- ruleid: wp-esc-attr-in-url-context -->
<form action='<?php echo esc_html($action); ?>' method="post">
<?php
// ruleid: wp-esc-attr-in-url-context
$html = "<iframe src='" . esc_attr($embed) . "'></iframe>";
// ok: wp-esc-attr-in-url-context
echo '<a href="' . esc_url($link) . '" class="' . esc_attr($class) . '">';
?>
<!-- ok: wp-esc-attr-in-url-context -->
<div class="<?php echo esc_attr($class); ?>" data-id="<?php echo esc_attr($id); ?>"></div>
<!-- ok: wp-esc-attr-in-url-context -->
<a href="<?php echo esc_url(home_url('/')); ?>"><?php echo esc_html($label); ?></a>
""", conf="HIGH", impact="MEDIUM")

# --------------------------------------------------------------------------- #
# The echoed variable was assigned an escaped/safe value earlier in the same scope:
#   $id = esc_attr($attributes['id']);  ...  echo $id;
#   $tag = $ordered ? 'ol' : 'ul';      ...  echo $tag;
SAFE_ASSIGN_FUNCS = [
    "esc_html", "esc_attr", "esc_url", "esc_js", "esc_textarea", "esc_xml", "wp_kses", "wp_kses_post",
    "wp_kses_data", "absint", "intval", "sanitize_key", "sanitize_html_class", "tag_escape", "wp_json_encode",
    "get_block_wrapper_attributes", "acf_esc_attrs", "number_format_i18n", "htmlspecialchars", "e",
    # Output can't contain quotes or angle brackets.
    "urlencode", "rawurlencode", "number_format", "sanitize_title",
]
SAFE_ASSIGNMENT_NOT_INSIDE = (
    [{"pattern-not-inside": f"$X = {f}(...);\n...\n"} for f in SAFE_ASSIGN_FUNCS]
    + [{"pattern-not-inside": "$X = $C ? '...' : '...';\n...\n"},
       {"pattern-not-inside": "$X = $C ? \"...\" : \"...\";\n...\n"},
       {"pattern-not-inside": "$X = (int) $V;\n...\n"},
       {"pattern-not-inside": "$X = (float) $V;\n...\n"},
       # Plain string literal: $id = 'new_content_owner';
       {"pattern-not-inside": "$X = '...';\n...\n"}]
    # Ternary where both branches escape: $v = $c ? esc_attr($a) : esc_attr($b);
    + [{"pattern-not-inside": f"$X = $C ? {f}(...) : {f}(...);\n...\n"} for f in ("esc_attr", "esc_html", "esc_url")]
    # Allow-list helpers: $heading = Render::headingTag($attributes['level']);
    + [{"pattern-not-inside": f"$X = $C::{m}(...);\n...\n"} for m in ("headingTag", "tagName", "htmlTag", "allowedTag")]
)
add(CAT, "php-unescaped-echo-of-variable", "INFO",
    "A variable/property is echoed without an escaping function. Check where it comes from: post meta, "
    "remote API data, form entries and option values all need esc_html/esc_attr/esc_url/wp_kses_post at "
    "output time ('escape late').",
    {"patterns": [
        EITHER("echo $X;", "print $X;"),
        # Casts are dropped when the pattern binds $X, so exclude them explicitly.
        {"pattern-not": "echo (int) $V;"}, {"pattern-not": "echo (float) $V;"}, {"pattern-not": "echo (bool) $V;"},
        R("$X", r"""^\$[\w]+((->\w+(\(\))?)|(\[['"\w$]+\]))*$"""),
        R("$X", r"(?i)^(?!\$\w*(html|output|markup|content|svg|icon|script|nonce_field)\b).*$"),
        # Same names as the last property/getter: $this->html, $block->getOutput().
        # WP_Post fields (->post_content, ->post_excerpt) are raw, unfiltered HTML: keep reporting them.
        R("$X", r"(?i)^(?!.*->(?!post_)\w*(html|output|markup|content|svg|icon|script|nonce_field)(\(\))?$).*$"),
    ] + SAFE_ASSIGNMENT_NOT_INSIDE},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """<?php ?>
<!-- ruleid: php-unescaped-echo-of-variable -->
<input type="text" name="price" value="<?php echo $price; ?>">
<!-- ruleid: php-unescaped-echo-of-variable -->
<td><?= $document->bestandsnaam ?></td>
<!-- ok: php-unescaped-echo-of-variable -->
<td><?php echo esc_html($document->bestandsnaam); ?></td>
<!-- ok: php-unescaped-echo-of-variable -->
<?php echo $html; ?>
<?php $id = esc_attr($attributes['id'] ?? ''); $tag = $ordered ? 'ol' : 'ul'; ?>
<!-- ok: php-unescaped-echo-of-variable -->
<<?php echo $tag; ?> id="<?php echo $id; ?>">
<?php $heading = Render::headingTag($attributes['headingLevel'] ?? null); ?>
<!-- ok: php-unescaped-echo-of-variable -->
<opensearch:totalResults><?php echo (int) $this->total; ?></opensearch:totalResults>
<?php $key = get_option('k') ? esc_attr(get_option('k')) : esc_attr(env('K')); $redirect = urlencode($_SERVER['REQUEST_URI']); $fieldId = 'new_owner'; ?>
<!-- ok: php-unescaped-echo-of-variable -->
<input value="<?php echo $key; ?>">
<!-- ok: php-unescaped-echo-of-variable -->
<input name="_wp_http_referer" value="<?php echo $redirect; ?>">
<!-- ok: php-unescaped-echo-of-variable -->
<label for="<?php echo $fieldId; ?>">
<?php $title = get_the_title(); ?>
<!-- ruleid: php-unescaped-echo-of-variable -->
<h1><?php echo $title; ?></h1>
<!-- ok: php-unescaped-echo-of-variable -->
</<?php echo $heading; ?>>
<!-- ruleid: php-unescaped-echo-of-variable -->
<li><?php echo $item['title']; ?></li>
<!-- ruleid: php-unescaped-echo-of-variable -->
<span><?php print $this->label; ?></span>
<!-- ruleid: php-unescaped-echo-of-variable -->
<p><?php echo $vacancy->getLocation(); ?></p>
<?php $count = absint($_GET['n'] ?? 0); ?>
<!-- ok: php-unescaped-echo-of-variable -->
<span class="count"><?php echo $count; ?></span>
<!-- ok: php-unescaped-echo-of-variable -->
<?php // ruleid: php-unescaped-echo-of-variable
echo $post->post_content; ?>
<div><?php echo $block_content; ?></div>
<!-- ok: php-unescaped-echo-of-variable -->
<a href="<?php echo esc_url($item['url']); ?>"><?php echo esc_html($item['label']); ?></a>
<!-- ok: php-unescaped-echo-of-variable -->
<p><?php echo 'Geen resultaten'; ?></p>
<!-- ok: php-unescaped-echo-of-variable -->
<div><?php echo $this->html; ?></div>
<!-- ok: php-unescaped-echo-of-variable -->
<div><?php echo $block->output; ?></div>
<!-- ok: php-unescaped-echo-of-variable -->
<div><?php echo $this->view->renderedHtml; ?></div>
<!-- ruleid: php-unescaped-echo-of-variable -->
<div><?php echo $this->html->title; ?></div>
""", sub="audit", conf="LOW", impact="MEDIUM", likelihood="LOW")

# --------------------------------------------------------------------------- #
add(CAT, "diy-template-engine-without-escaping", "INFO",
    "A home-grown '{{ placeholder }}' template engine substitutes values with no escaping. Every value "
    "rendered through it is unescaped HTML. Escape inside the callback (esc_html) or use Blade/Twig with "
    "auto-escaping.",
    {"patterns": [
        P("preg_replace_callback($RX, $CB, ...)"),
        R("$RX", r"""(?s)^['"].*(\\\{\\\{|\{\{).*"""),
        R("$CB", r"(?s)^(?!.*(esc_html|esc_attr|htmlspecialchars|htmlentities|wp_kses|\be\()).*$"),
    ]},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """<?php
// ruleid: diy-template-engine-without-escaping
$out = preg_replace_callback('/\\{\\{\\s*(\\w+)\\s*\\}\\}/', function ($m) use ($b) { return $b[$m[1]] ?? ''; }, $tpl);
// ok: diy-template-engine-without-escaping
$out = preg_replace_callback('/\\{\\{\\s*(\\w+)\\s*\\}\\}/', function ($m) use ($b) { return esc_html($b[$m[1]] ?? ''); }, $tpl);
// ruleid: diy-template-engine-without-escaping
$mail = preg_replace_callback("/{{\\s*([a-z_]+)\\s*}}/", [$this, 'replacePlaceholder'], $template);
// ruleid: diy-template-engine-without-escaping
$html = preg_replace_callback('/\\{\\{(.+?)\\}\\}/', fn ($m) => $vars[trim($m[1])] ?? '', $html);
// ok: diy-template-engine-without-escaping
$html = preg_replace_callback('/\\{\\{(.+?)\\}\\}/', fn ($m) => htmlspecialchars($vars[trim($m[1])] ?? '', ENT_QUOTES), $html);
// ok: diy-template-engine-without-escaping
$out = preg_replace_callback('/\\[(\\w+)\\]/', function ($m) use ($b) { return $b[$m[1]] ?? ''; }, $tpl);
""", sub="audit")

# --------------------------------------------------------------------------- #
# Blade / templates (generic matcher)
# --------------------------------------------------------------------------- #
BLADE = {"include": ["*.blade.php"]}
# Code inside a Blade comment {{-- ... --}} is never compiled.
BLADE_NOT_COMMENT = {"pattern-not-inside": {"pattern-regex": r"(?s)\{\{--.*?--\}\}"}}
# {!! !!} that is not obviously safe. Safe: escaping/HTML-building WP functions, rendered inner content,
# the_content filter, do_blocks() of a literal, a ternary between two literals, and the
# '<' . '?xml ...' prolog trick.
BLADE_RAW_SAFE_FUNCS = (
    r"wp_kses\w*|esc_\w+|e|__|_x|wp_nonce_field|wp_json_encode|json_encode|do_shortcode|wp_nav_menu|"
    r"facetwp_display|the_content|wp_body_open|wp_head|wp_footer|get_the_password_form|get_the_post_thumbnail|"
    r"wp_get_attachment_image|get_avatar|get_edit_post_link|get_search_form|paginate_links|wp_login_form|"
    r"get_block_wrapper_attributes|acf_esc_attrs"
)
BLADE_RAW_UNSAFE = (
    r"""\{!!(?!\s*(""" + BLADE_RAW_SAFE_FUNCS + r""")\s*\()"""
    r"""(?!\s*\$(slot|attributes|innerBlocks|inner_blocks|content)\s*!!)"""
    r"""(?!\s*apply_filters\(\s*['"]the_content['"])"""
    r"""(?!\s*do_blocks\(\s*'[^'$]*'\s*\)\s*!!)"""
    r"""(?!\s*[^!?]*\?\s*('[^']*'|"[^"]*")\s*:\s*('[^']*'|"[^"]*")\s*!!)"""
    r"""(?!\s*'<'\s*\.\s*'\?xml)"""
    r"""(?!\s*@)[^\n]+?!!\}"""
)
add(CAT, "blade-unescaped-output", "INFO",
    "Blade {!! !!} outputs raw HTML. Confirm the value is trusted HTML (rendered inner blocks, "
    "wp_kses_post output); otherwise use {{ }}. Block attributes, post meta, remote API data and model "
    "getters filled from APIs are NOT trusted.",
    {"patterns": [{"pattern-regex": BLADE_RAW_UNSAFE}, BLADE_NOT_COMMENT]},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """// ruleid: blade-unescaped-output
<div class="excerpt">{!! $post->getExcerpt() !!}</div>
// ok: blade-unescaped-output
<div class="excerpt">{!! wp_kses_post($post->getExcerpt()) !!}</div>
// ok: blade-unescaped-output
<div>{!! $slot !!}</div>
// ok: blade-unescaped-output
<li {!! $loop->last ? 'aria-current="page"' : '' !!}>
// ok: blade-unescaped-output
{!! do_blocks('<!-- wp:acf/opening-hours /-->') !!}
// ok: blade-unescaped-output
{!! apply_filters('the_content', get_the_content(null, false, $postId)) !!}
// ok: blade-unescaped-output
{!! '<' . '?xml version="1.0" encoding="' . get_option('blog_charset') . '"?' . '>' !!}
// ruleid: blade-unescaped-output
<h2>{!! $content['internal_information_title'] !!}</h2>
// ok: blade-unescaped-output
{{-- {!! $title !!}--}}
// ruleid: blade-unescaped-output
<div class="intro">{!! get_field('intro') !!}</div>
// ruleid: blade-unescaped-output
<p>{!! $block->attributes['text'] ?? '' !!}</p>
// ruleid: blade-unescaped-output
<div {!! $attributes['class'] !!}></div>
// ok: blade-unescaped-output
<h1>{{ $post->title }}</h1>
// ok: blade-unescaped-output
<span>{!! esc_html($label) !!}</span>
// ok: blade-unescaped-output
<span>{!! __('Lees <strong>meer</strong>', 'owc') !!}</span>
// ok: blade-unescaped-output
<div {!! get_block_wrapper_attributes(['class' => 'card']) !!}>{!! $innerBlocks !!}</div>
// ok: blade-unescaped-output
<div>{!! $content !!}</div>
// ok: blade-unescaped-output
{{--
  {!! $legacyMarkup !!}
--}}
""", ext="blade.php", langs=("generic",), sub="audit", conf="LOW", paths={"include": ["*.blade.php"], "exclude": PATHS["exclude"]})

add(CAT, "blade-unescaped-in-script", "WARNING",
    "Raw {!! !!} output inside a <script> block. A '</script>' or quote in the value breaks out into "
    "HTML/JS (stored XSS when the value comes from block attributes or remote data). Use @json($value) / "
    "wp_json_encode($value, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP).",
    {"pattern-regex": r"""(?s)<script\b[^>]*>(?:(?!</script>).)*?\{!!(?!\s*(wp_json_encode|json_encode)\s*\([^!]*JSON_HEX_TAG)(?:(?!!!\}).)*!!\}"""},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """// ruleid: blade-unescaped-in-script
<script>
  var mapOptions = {!! $mapOptions !!};
</script>
// ok: blade-unescaped-in-script
<script>var mapOptions = @json($mapOptions);</script>
// ok: blade-unescaped-in-script
<script type="application/json">{!! wp_json_encode($markers, JSON_HEX_TAG | JSON_UNESCAPED_UNICODE) !!}</script>
// ruleid: blade-unescaped-in-script
<script type="application/ld+json">{!! json_encode($schema) !!}</script>
// ruleid: blade-unescaped-in-script
<script data-config="map">
  window.owcConfig = { endpoint: '{{ $endpoint }}', title: '{!! $block->attributes['title'] !!}' };
</script>
// ok: blade-unescaped-in-script
<script>window.owcEndpoint = '{{ $endpoint }}';</script>
// ok: blade-unescaped-in-script
<script src="{{ asset('js/map.js') }}"></script>
<div class="map-legend">{!! $legend !!}</div>
// ok: blade-unescaped-in-script
<noscript>{!! $fallback !!}</noscript>
""", ext="blade.php", langs=("generic",), paths={"include": ["*.blade.php"], "exclude": PATHS["exclude"]})

add(CAT, "unquoted-html-attribute-value", "WARNING",
    "An HTML attribute value is output without quotes (attr={{ $x }} / attr=<?= $x ?>). htmlspecialchars/"
    "esc_attr do not escape spaces, so 'x onmouseover=alert(1)' injects a new attribute. Always quote "
    "attribute values.",
    {"pattern-regex": r"""\s[a-zA-Z_:@.\-]+=(\{\{|\{!!|<\?(=|php\s+echo))"""
                      # value is a ternary between two literals without spaces, or a loop counter
                      r"""(?!\s*[^}?]*\?\s*'[\w-]*'\s*:\s*'[\w-]*'\s*(\}\}|!!\}))"""
                      r"""(?!\s*\$(index|i|key|loop->(index|iteration))\s*(\}\}|!!\}))"""},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """// ruleid: unquoted-html-attribute-value
<div id={{ $carouselId }} class="carousel"></div>
// ok: unquoted-html-attribute-value
<div id="{{ $carouselId }}" class="carousel"></div>
// ok: unquoted-html-attribute-value
<li data-slide-to={{ $index }} class={{ $index === 0 ? 'active' : '' }}>
// ruleid: unquoted-html-attribute-value
<a href={{$blockAttr['url']}} target="_blank">
// ruleid: unquoted-html-attribute-value
<input type="text" name="q" value=<?= $query ?>>
// ruleid: unquoted-html-attribute-value
<div data-options={!! $options !!}></div>
// ruleid: unquoted-html-attribute-value
<span class=<?php echo $class; ?>></span>
// ok: unquoted-html-attribute-value
<input type="text" name="q" value="<?= esc_attr($query) ?>">
// ok: unquoted-html-attribute-value
<li data-index={{ $loop->iteration }}>
// ok: unquoted-html-attribute-value
<div class='{{ $class }}'>{{ $label }}</div>
// ok: unquoted-html-attribute-value
<p>Total={{ $total }}</p>
""", ext="blade.php", langs=("generic",), paths={"include": ["*.php"], "exclude": PATHS["exclude"]}, conf="HIGH")

URL_SAFE_LOOKAHEAD = (
    r"""(?!\s*@?\\?(esc_url|url\(|route\(|asset\(|home_url|site_url|admin_url|get_permalink|get_the_permalink|"""
    r"""wp_get_attachment_url|wp_get_attachment_image_url|get_the_post_thumbnail_url|get_template_directory_uri|"""
    r"""get_stylesheet_directory_uri|mix\(|Vite::|wp_login_url|wp_logout_url|get_edit_post_link|get_term_link|"""
    r"""get_author_posts_url|plugins_url|content_url|rest_url|get_post_type_archive_link|"""
    r"""\$\w*(permalink|link)\b))"""
    # Post/term wrappers (Acorn/Sage/Brave ->url(), ->permalink()) return the WP permalink.
    r"""(?!\s*\$[\w>?()-]*->(url|permalink|getPermalink)\(\)\s*\}\})"""
)
add(CAT, "blade-url-attribute-unvalidated", "INFO",
    "A URL attribute is filled with {{ $value }}. Blade's htmlspecialchars does not stop javascript: or "
    "data: URLs, so a user-controlled link becomes XSS on click. Use {{ esc_url($value) }} or validate "
    "the scheme.",
    # javascript:/data: only execute in navigable attributes (href, action, formaction, xlink:href) and in
    # the src of frames. <img>/<video>/<audio>/<source> src never runs javascript: in current browsers.
    {"patterns": [{"pattern-either": [
        {"pattern-regex": r"""(?i)\s(href|action|formaction|xlink:href)\s*=\s*["']\s*\{\{""" + URL_SAFE_LOOKAHEAD},
        {"pattern-regex": r"""(?i)<(iframe|frame|embed)\b[^>]*\s(data-)?src\s*=\s*["']\s*\{\{""" + URL_SAFE_LOOKAHEAD},
    ]}, BLADE_NOT_COMMENT]},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """// ruleid: blade-url-attribute-unvalidated
<a href="{{ $attributes['url'] }}">Route</a>
// ok: blade-url-attribute-unvalidated
<a href="{{ esc_url($attributes['url']) }}">Route</a>
// ok: blade-url-attribute-unvalidated
<img src="{{ $image['url'] }}" alt="">
// ok: blade-url-attribute-unvalidated
<a href="{{ $postData->parent()->url() }}">Parent</a>
// ok: blade-url-attribute-unvalidated
<atom:link href="{{ @home_url(config('owc.rss.route')) }}" rel="self"/>
// ruleid: blade-url-attribute-unvalidated
<iframe class="player" data-src="{{ $embedUrl }}" title="Video"></iframe>
// ok: blade-url-attribute-unvalidated
{{-- <a class="card-link" href="{{ $url }}">--}}
// ruleid: blade-url-attribute-unvalidated
<form method="post" action="{{ $block['formAction'] }}">
// ruleid: blade-url-attribute-unvalidated
<button formaction='{{ $vacancy->applyUrl }}'>Solliciteer</button>
// ruleid: blade-url-attribute-unvalidated
<iframe src="{{ $attributes['embed'] }}" loading="lazy"></iframe>
// ok: blade-url-attribute-unvalidated
<a href="{{ route('vacancies.show', $vacancy) }}">Bekijk</a>
// ok: blade-url-attribute-unvalidated
<a href="{{ $permalink }}">Lees verder</a>
// ok: blade-url-attribute-unvalidated
<a href="{{ get_permalink($post) }}">{{ $post->post_title }}</a>
// ok: blade-url-attribute-unvalidated
<a href="#{{ $anchorId }}">Naar sectie</a>
// ok: blade-url-attribute-unvalidated
<a href="/vacatures/{{ $vacancy->slug }}">Bekijk</a>
// ok: blade-url-attribute-unvalidated
<video src="{{ $video['url'] }}" controls></video>
""", ext="blade.php", langs=("generic",), sub="audit", conf="LOW", paths={"include": ["*.blade.php"], "exclude": PATHS["exclude"]})

# --------------------------------------------------------------------------- #
JS_PATHS = {"exclude": ["**/vendor/**", "**/vendor-prefixed/**", "**/node_modules/**", "**/build/**",
                        "**/dist/**", "**/*.min.js", "**/Dependencies/**",
                        "**/plugin-update-checker/**", "**/jquery.*.js", "**/moxie*.js", "**/plupload*.js",
                        # wp-scripts / Mix / Vite output of WordPress plugins; review the sources instead.
                        "**/public/**/*.js",
                        # Vendored libraries committed next to the sources.
                        "**/htmx*.js",
                        "**/*.sarif", "**/tests/**", "**/__tests__/**", "**/*.test.*", "**/*.spec.*"]}
# Not constant: literals and UPPER_CASE constants joined with '+' are constant markup
# (ICON + '<span class="sr-only">...</span>'). Re-serialised DOM (el.outerHTML) is not attacker HTML.
NOT_LIT = (
    r"""(?s)^(?!(\s*('[^']*'|"[^"]*"|`[^`$]*`|\d+|[A-Z][A-Z0-9_]*)\s*(\+|$))+$)"""
    r"""(?![\w.$]+\.(outerHTML|innerHTML)$)"""
    r"""(?!\s*(DOMPurify\.sanitize|sanitize\w*|escape\w*|esc\w*|_\.escape|__|_x|_n)\s*\().*"""
)
add(CAT, "js-dom-xss", "WARNING",
    "A non-constant value is written as HTML (innerHTML, insertAdjacentHTML, document.write, jQuery "
    ".html()/.append() with markup, dangerouslySetInnerHTML, RawHTML, Leaflet popups). If any part comes "
    "from the URL, a fetch() response, block attributes or REST data this is DOM XSS. Use textContent / "
    "JSX children, or sanitize with DOMPurify.",
    {"pattern-either": [
        PS(EITHER("$E.innerHTML = $X", "$E.outerHTML = $X", "$E.innerHTML += $X"), R("$X", NOT_LIT)),
        PS(P("$E.insertAdjacentHTML($P, $X)"), R("$X", NOT_LIT)),
        PS(EITHER("document.write($X)", "document.writeln($X)"), R("$X", NOT_LIT)),
        PS(P("$J.html($X)"), R("$X", NOT_LIT)),
        PS(P("$J.$M($X)"), R("$M", r"^(append|prepend|after|before|replaceWith|wrap|wrapAll|wrapInner)$"),
           R("$X", r"""(?s).*(<[a-zA-Z]|['"`]\s*\+|\+\s*['"`]|\$\{).*"""), R("$X", NOT_LIT),
           # Element built from a bare tag literal: $('<li/>').text(item.title). A chained .html() is its own sink.
           R("$X", r"""(?s)^(?!(\$|jQuery)\(\s*['"]<\w+\s*/?>['"]\s*\)).*""")),
        PS(P("<$T dangerouslySetInnerHTML={{__html: $X}} />"), R("$X", NOT_LIT)),
        PS(P("<$T dangerouslySetInnerHTML={{__html: $X}}>...</$T>"), R("$X", NOT_LIT)),
        PS(P("<RawHTML>{$X}</RawHTML>"), R("$X", NOT_LIT)),
        PS(P("$L.$M($X, ...)"), R("$M", r"^(bindPopup|bindTooltip|setPopupContent|setTooltipContent)$"), R("$X", NOT_LIT)),
        PS(P("$L.divIcon({..., html: $X, ...})"), R("$X", NOT_LIT)),
    ]},
    "A03", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """// ruleid: js-dom-xss
el.innerHTML = data.footer;
// ruleid: js-dom-xss
$('.result').html(response.message);
// ruleid: js-dom-xss
$list.append('<li>' + item.title + '</li>');
// ruleid: js-dom-xss
marker.bindPopup(feature.properties.title);
// ruleid: js-dom-xss
const Modal = ({ info }) => (
  <div className="footer" dangerouslySetInnerHTML={{ __html: info.footer }} />
);
// ok: js-dom-xss
el.textContent = data.footer;
// ok: js-dom-xss
el.innerHTML = '';
// ok: js-dom-xss
$list.append(node);
// ok: js-dom-xss
el.innerHTML = DOMPurify.sanitize(data.footer);
// ok: js-dom-xss
btn.innerHTML = ICON + '<span class="sr-only">Adres wissen</span>';
// ok: js-dom-xss
parentElement.innerHTML = elementClone.outerHTML;
// ok: js-dom-xss
const pin = leaflet.divIcon({ className: 'pin', html: MARKER_ICON_HTML });
// ruleid: js-dom-xss
container.insertAdjacentHTML('beforeend', renderItem(item));
// ruleid: js-dom-xss
document.write(params.get('ref'));
// ruleid: js-dom-xss
list.innerHTML += `<li>${result.title}</li>`;
// ruleid: js-dom-xss
node.outerHTML = response.html;
// ruleid: js-dom-xss
$('#results').prepend(`<p class="notice">${data.message}</p>`);
// ruleid: js-dom-xss
popup.setPopupContent('<strong>' + location.name + '</strong>');
// ruleid: js-dom-xss
const icon = L.divIcon({ className: 'pin', html: `<span>${cluster.getChildCount()}</span>` });
// ruleid: js-dom-xss
const Excerpt = ({ attributes }) => <RawHTML>{attributes.excerpt}</RawHTML>;
// ruleid: js-dom-xss
const Body = ({ post }) => <section dangerouslySetInnerHTML={{ __html: post.content.rendered }}></section>;
// ok: js-dom-xss
container.insertAdjacentHTML('beforeend', '<div class="spinner"></div>');
// ok: js-dom-xss
$('#results').append(`<p class="notice">Geen resultaten</p>`);
// ok: js-dom-xss
el.innerHTML = __('Laden...', 'owc');
// ok: js-dom-xss
const current = $('.result').html();
// ok: js-dom-xss
$('#results').append($('<li/>').text(item.title));
// ruleid: js-dom-xss
$('#results').append($('<li>' + item.title + '</li>'));
// ok: js-dom-xss
marker.bindPopup(DOMPurify.sanitize(feature.properties.description));
""", ext="jsx", langs=("javascript", "typescript"), paths=JS_PATHS)

# --------------------------------------------------------------------------- #
# Command / code injection
# --------------------------------------------------------------------------- #
SHELL = r"^\\?(exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec)$"
add(CAT, "command-injection", "ERROR",
    "User input reaches a shell command (exec/system/shell_exec/proc_open/popen, mail()'s 5th argument or "
    "a Process command string): remote code execution. Avoid the shell, pass arguments as an array "
    "(Symfony Process), or wrap every argument in escapeshellarg().",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_WEB + SRC_ATTRIBUTES,
     "pattern-sanitizers": SAN_NUM + [FN("escapeshellarg", "escapeshellcmd")],
     "pattern-sinks": [
         # proc_open() with an argument array (PHP >= 7.4) does not go through the shell.
         PS(P("$F($X, ...)"), R("$F", SHELL), {"pattern-not": "$F([...], ...)"}, {"focus-metavariable": "$X"}),
         FOCUS("mail($A, $B, $C, $D, $X)", "$X"),
         PS(P("Process::$M($X, ...)"), R("$M", r"^(run|fromShellCommandline|start)$"), {"focus-metavariable": "$X"}),
         PS(P("new Process($X, ...)"), {"pattern-not": "new Process([...], ...)"}, {"focus-metavariable": "$X"}),
     ]},
    "A03", "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    """<?php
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
    \\exec('gs -sOutputFile=' . $file);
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
""", conf="HIGH", impact="HIGH")

add(CAT, "shell-command-audit", "INFO",
    "A shell command is built from a non-constant string. Even without direct user input, this runs "
    "synchronously on web requests (DoS) and is one refactor away from command injection. Prefer a "
    "queued job/WP-Cron, an argument array, and escapeshellarg().",
    {"patterns": [
        PS(P("$F($X, ...)"), R("$F", SHELL)),
        {"pattern-not": "$F([...], ...)"},
        R("$X", r"""(?s)^(?!['"][^'"$]*['"]$)(?!escapeshellarg).*"""),
    ]},
    "A03", "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    """<?php
// ruleid: shell-command-audit
shell_exec("wp elasticpress sync --include=$id > /dev/null 2>&1 &");
// ok: shell-command-audit
shell_exec('wp cache flush');
// ruleid: shell-command-audit
exec('convert ' . $path . ' -resize 800x ' . $target, $output, $code);
// ruleid: shell-command-audit
$h = popen($cmd, 'r');
// ruleid: shell-command-audit
\\passthru("zip -r $archive .");
// ok: shell-command-audit
system("git rev-parse --short HEAD");
// ok: shell-command-audit
$pdo->exec($sql);
// ok: shell-command-audit
$result = curl_exec($ch);
// ok: shell-command-audit
$proc = proc_open(['convert', $path, $target], $spec, $pipes);
""", sub="audit", conf="LOW", paths={"exclude": PATHS["exclude"] + ["**/configure.php"]})

add(CAT, "code-injection", "ERROR",
    "User/remote input decides which code runs: eval/assert/create_function, a dynamic function, method "
    "or class name, a callback (call_user_func, array_map, add_action), a regex pattern, or a Blade "
    "template string. Map the input onto an allow-list of known callables/classes.",
    {"mode": "taint",
     "options": TAINT_OPTIONS,
     "pattern-sources": SRC_WEB + SRC_ATTRIBUTES + SRC_REMOTE,
     "pattern-sanitizers": SAN_NUM,
     "pattern-sinks": [
         FOCUS("eval($X)", "$X"),
         FOCUS("assert($X, ...)", "$X"),
         P("create_function(...)"),
         FOCUS("preg_replace($X, ...)", "$X"),
         PS(P("$F($X, ...)"), R("$F", r"^\\?(call_user_func|call_user_func_array|array_map|forward_static_call|forward_static_call_array|is_callable)$"), R("$X", NOT_CLOSURE), {"focus-metavariable": "$X"}),
         PS(P("$F($A, $X, ...)"), R("$F", r"^\\?(usort|uasort|uksort|array_filter|array_walk|array_reduce|add_action|add_filter|register_shutdown_function)$"), R("$X", NOT_CLOSURE), {"focus-metavariable": "$X"}),
         FOCUS("$O->$M(...)", "$M"),
         FOCUS("$C::$M(...)", "$M"),
         # Tainted class in a static call ($type::query()). The engine also matches instance calls
         # with $C::$M(...), so the pattern-regex keeps only call sites that really contain `$var::name(`.
         PS(P("$C::$M(...)"), {"pattern-regex": r"""\$[\w\[\]'"]+::\w+\s*\("""}, {"focus-metavariable": "$C"}),
         FOCUS("new $C(...)", "$C"),
         # Variable function: $fn = $_GET['fn']; $fn($data);
         PS(P("$F(...)"), R("$F", r"^\$\w+$"), {"focus-metavariable": "$F"}),
         PS(P("Blade::$M($X, ...)"), R("$M", r"^(render|compileString)$"), {"focus-metavariable": "$X"}),
     ]},
    "A03", "CWE-94: Improper Control of Generation of Code ('Code Injection')",
    """<?php
class FactoryFilter {
    public function make(WP_REST_Request $request) {
        $class = 'OWC\\\\OpenWOO\\\\Filters\\\\' . ucfirst($request->get_param('filter'));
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
""", conf="MEDIUM", impact="HIGH")

# --------------------------------------------------------------------------- #
LIBXML_UNSAFE = r"(?s).*LIBXML_(NOENT|DTDLOAD|DTDATTR|DTDVALID).*"
add(CAT, "xxe-unsafe-xml-parsing", "ERROR",
    "XML is parsed with external-entity/DTD loading switched on (LIBXML_NOENT/DTDLOAD, "
    "libxml_disable_entity_loader(false), SUBST_ENTITIES). A crafted document (SAML response, remote "
    "feed, upload) can read local files or trigger SSRF. Parse without these flags (PHP >= 8 disables "
    "entity loading by default) and add LIBXML_NONET.",
    {"pattern-either": [
        PS(P("simplexml_load_string($X, $C, $O, ...)"), R("$O", LIBXML_UNSAFE)),
        PS(P("simplexml_load_file($X, $C, $O, ...)"), R("$O", LIBXML_UNSAFE)),
        PS(P("new SimpleXMLElement($X, $O, ...)"), R("$O", LIBXML_UNSAFE)),
        PS(P("$D->$M($X, $O)"), R("$M", r"^(loadXML|load|loadHTML|loadHTMLFile)$"), R("$O", LIBXML_UNSAFE)),
        P("libxml_disable_entity_loader(false)"),
        PS(P("$R->setParserProperty($P, true)"), R("$P", r"^XMLReader::(SUBST_ENTITIES|LOADDTD|VALIDATE|DEFAULTATTRS)$")),
        P("$D->substituteEntities = true"),
        P("$D->resolveExternals = true"),
    ]},
    "A03", "CWE-611: Improper Restriction of XML External Entity Reference",
    """<?php
// ruleid: xxe-unsafe-xml-parsing
$xml = simplexml_load_string($body, 'SimpleXMLElement', LIBXML_NOENT);
$doc = new DOMDocument();
// ruleid: xxe-unsafe-xml-parsing
$doc->loadXML($samlResponse, LIBXML_DTDLOAD | LIBXML_NOENT);
// ok: xxe-unsafe-xml-parsing
$doc->loadXML($samlResponse, LIBXML_NONET);
// ruleid: xxe-unsafe-xml-parsing
$feed = simplexml_load_file($url, null, LIBXML_NOCDATA | LIBXML_NOENT);
// ruleid: xxe-unsafe-xml-parsing
$el = new SimpleXMLElement($upload, LIBXML_DTDATTR);
// ruleid: xxe-unsafe-xml-parsing
$doc->load($path, LIBXML_DTDVALID);
// ruleid: xxe-unsafe-xml-parsing
libxml_disable_entity_loader(false);
$reader = new XMLReader();
// ruleid: xxe-unsafe-xml-parsing
$reader->setParserProperty(XMLReader::SUBST_ENTITIES, true);
// ruleid: xxe-unsafe-xml-parsing
$doc->substituteEntities = true;
// ruleid: xxe-unsafe-xml-parsing
$doc->resolveExternals = true;
// ok: xxe-unsafe-xml-parsing
$feed = simplexml_load_file($url, 'SimpleXMLElement', LIBXML_NOCDATA | LIBXML_NONET);
// ok: xxe-unsafe-xml-parsing
$xml = simplexml_load_string($body);
// ok: xxe-unsafe-xml-parsing
libxml_disable_entity_loader(true);
// ok: xxe-unsafe-xml-parsing
$reader->setParserProperty(XMLReader::SUBST_ENTITIES, false);
// ok: xxe-unsafe-xml-parsing
$doc->substituteEntities = false;
""", conf="HIGH", impact="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "extract-user-input", "ERROR",
    "extract() on request data lets the caller create or overwrite arbitrary local variables (e.g. "
    "$is_admin, $file, $sql). Read the specific keys you need instead.",
    {"mode": "taint",
     "options": INTRAFILE,
     "pattern-sources": SRC_WEB,
     "pattern-sinks": [FOCUS("extract($X, ...)", "$X")]},
    "A03", "CWE-621: Variable Extraction Error",
    """<?php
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
""", conf="HIGH")

REQUEST_ARRAY = (r"""(?i)^(\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b.*|\$request->(all|input|query|post|"""
                 r"""get_params|get_json_params|get_body_params|get_query_params)\(.*|request\(\).*)$""")
add(CAT, "variable-variables-or-parse-str", "INFO",
    "Variable variables ($$name = ...), single-argument parse_str() and extract() create variables named "
    "by data. When the data is attacker-influenced this overwrites arbitrary variables. Use an explicit "
    "array.",
    # extract()/$$name on arrays built in code (view helpers: extract($data)) can't be steered by an
    # attacker, so only request data is reported. One-argument parse_str() always writes local variables.
    {"pattern-either": [
        P("parse_str($X)"),
        PS(P("extract($X, ...)"), R("$X", REQUEST_ARRAY)),
        PS({"pattern-inside": "foreach ($X as $K => $V) { ... }"}, P("$$K = $V;"), R("$X", REQUEST_ARRAY)),
        PS(P("$$K = $X;"), R("$X", REQUEST_ARRAY)),
        PS(P("$$K = $V;"), R("$K", REQUEST_ARRAY)),
    ]},
    "A03", "CWE-914: Improper Control of Dynamically-Identified Variables",
    """<?php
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
""", sub="audit", conf="LOW")

# --------------------------------------------------------------------------- #
add(CAT, "mail-header-injection", "WARNING",
    "User input reaches the headers (or sendmail parameters) of wp_mail()/mail(). CR/LF in the value adds "
    "headers (Bcc spam relay), and the 5th mail() parameter allows sendmail option injection. Validate "
    "addresses with is_email()/sanitize_email() and build headers from fixed strings.",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_WEB,
     "pattern-sanitizers": SAN_NUM + [FN("sanitize_email", "sanitize_text_field", "is_email", "sanitize_title", "sanitize_key", "esc_html", "esc_attr"),
         # Validated address or a fallback: is_email($x) ? $x : ''
         P("is_email($X) ? $X : $D"),
         P("filter_var($X, FILTER_VALIDATE_EMAIL, ...) ? $X : $D"),
         P("\\filter_var($X, FILTER_VALIDATE_EMAIL, ...) ? $X : $D")],
     "pattern-sinks": [
         FOCUS("wp_mail($T, $S, $M, $H, ...)", "$H"),
         FOCUS("mail($T, $S, $M, $H, ...)", "$H"),
         FOCUS("mail($T, $S, $M, $H, $X)", "$X"),
         FOCUS("$PM->addCustomHeader($H, ...)", "$H"),
     ]},
    "A03", "CWE-93: Improper Neutralization of CRLF Sequences ('CRLF Injection')",
    """<?php
// ruleid: mail-header-injection
wp_mail($to, 'Bedankt', $body, ['Reply-To: ' . $_POST['email']]);
// ok: mail-header-injection
wp_mail($to, 'Bedankt', $body, ['Reply-To: ' . sanitize_email($_POST['email'])]);
$name = $_POST['name'];
// ruleid: mail-header-injection
mail($to, 'Contact', $message, "From: $name <noreply@example.org>");
// ruleid: mail-header-injection
mail($to, 'Contact', $message, 'From: noreply@example.org', '-f' . $_POST['email']);
// ok: mail-header-injection
mail($to, 'Contact', $message, 'From: ' . sanitize_text_field($name) . ' <noreply@example.org>');
// ok: mail-header-injection
wp_mail($_POST['email'], 'Bevestiging', 'Bedankt ' . $_POST['name'], ['Content-Type: text/html; charset=UTF-8']);
class ContactController {
    public function send(Request $request, PHPMailer $mailer) {
        // ruleid: mail-header-injection
        $mailer->addCustomHeader('X-Reference: ' . $request->input('ref'));
        // ruleid: mail-header-injection
        wp_mail($this->to, 'Contact', $request->input('message'), 'Reply-To: ' . $request->input('email'));
        // ok: mail-header-injection
        $mailer->addCustomHeader('X-Reference', (int) $request->input('ref'));
        $reply = is_email($request->input('email')) ? $request->input('email') : '';
        // ok: mail-header-injection
        wp_mail($this->to, 'Contact', 'x', 'Reply-To: ' . $reply);
        $from = $_POST['from'];
        // ok: mail-header-injection
        wp_mail($this->to, 'Contact', 'x', 'Reply-To: ' . (filter_var($from, FILTER_VALIDATE_EMAIL) ? $from : 'noreply@example.org'));
        // ruleid: mail-header-injection
        wp_mail($this->to, 'Contact', 'x', 'Reply-To: ' . (filter_var($from, FILTER_DEFAULT) ? $from : 'noreply@example.org'));
        // ruleid: mail-header-injection
        wp_mail($this->to, 'Contact', 'x', 'Reply-To: ' . (is_email($other) ? $from : ''));
    }
}
class Contact {
    public function submit() {
        $this->notify($_POST['email']);
        $this->notify(sanitize_email($_POST['email']));
    }
    private function notify($from) {
        // ruleid: mail-header-injection
        wp_mail(get_option('admin_email'), 'Contact', 'Hi', ['Reply-To: ' . $from]);
    }
}
""")

# --------------------------------------------------------------------------- #
add(CAT, "include-from-filter-or-option", "INFO",
    "include/require takes its path from a filter, option or meta value. Any plugin or user able to "
    "influence that value controls which PHP file executes, and a non-path value (e.g. a WP_Post) "
    "breaks. Restrict to known files under the plugin directory.",
    {"mode": "taint",
     "options": INTRAFILE,
     "pattern-sources": [
         PS(P("apply_filters($H, ...)"), R("$H", r"""^(?!['"]template_include['"]).*""")),
         FN("get_option", "get_post_meta", "get_user_meta", "get_theme_mod", "get_field", "get_term_meta"),
     ],
     "pattern-sanitizers": [FN("basename", "sanitize_file_name", "sanitize_key", "locate_template", "validate_file")],
     # apply_filters($hook, include($file)) passes the included file's return value to the filter;
     # the path itself does not come from the filter.
     "pattern-sinks": [PS(EITHER("include $X", "include_once $X", "require $X", "require_once $X"),
                          {"pattern-not-inside": "apply_filters(...)"})]},
    "A03", "CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')",
    """<?php
$template = apply_filters('owc_vacancy_template', $default);
// ruleid: include-from-filter-or-option
include $template;
// ok: include-from-filter-or-option
include __DIR__ . '/views/list.php';
foreach (glob(__DIR__ . '/config/*.php') as $file) {
    // ok: include-from-filter-or-option
    $values = apply_filters('plugin/config/' . basename($file), include($file));
}
$layout = get_option('owc_layout_file');
// ruleid: include-from-filter-or-option
require_once $layout;
// ruleid: include-from-filter-or-option
include_once get_post_meta($post->ID, '_template_path', true);
// ruleid: include-from-filter-or-option
require plugin_dir_path(__FILE__) . 'views/' . get_theme_mod('card_style') . '.php';
// ok: include-from-filter-or-option
require plugin_dir_path(__FILE__) . 'views/' . basename(get_theme_mod('card_style')) . '.php';
// ok: include-from-filter-or-option
include locate_template(apply_filters('owc_card_template', 'card.php'));
$resolved = apply_filters('template_include', get_page_template());
// ok: include-from-filter-or-option
include $resolved;
// ok: include-from-filter-or-option
require_once __DIR__ . '/vendor/autoload.php';
class Views {
    private function load($file) {
        // ruleid: include-from-filter-or-option
        include $file;
    }
    public function render() {
        $this->load(get_option('myplugin_template'));
        $this->load(__DIR__ . '/views/default.php');
    }
}
""", sub="audit", conf="LOW")
