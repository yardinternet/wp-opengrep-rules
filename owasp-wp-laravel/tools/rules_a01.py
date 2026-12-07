from common import *

RULES, add = collector()


CAT = "a01-broken-access-control"

PUBLIC_CB = (r"""(?s)^(['"]__return_true['"]|function\s*\([^)]*\)\s*(use\s*\([^)]*\)\s*)?\{\s*return\s+true\s*;\s*\}"""
             r"""|((static\s+)?fn\s*\([^)]*\)\s*)?=>\s*true)$""")
# opengrep binds an arrow function `fn () => true` to a metavariable as just "=> true", hence the optional prefix.
WRITE_METHODS = r"(?is).*(POST|PUT|PATCH|DELETE|CREATABLE|EDITABLE|DELETABLE|ALLMETHODS)"

# --------------------------------------------------------------------------- #
add(CAT, "wp-rest-route-missing-permission-callback", "WARNING",
    "register_rest_route() without a 'permission_callback'. WordPress then treats the route as public "
    "(and logs a _doing_it_wrong notice). Add an explicit permission_callback that checks "
    "current_user_can() for anything that is not public data.",
    {"pattern-either": [
        # Single endpoint (flat args) or a list in which no endpoint has a permission_callback.
        PS(
            P("register_rest_route($NS, $ROUTE, [...], ...)"),
            {"pattern-not": "register_rest_route($NS, $ROUTE, [..., 'permission_callback' => $P, ...], ...)"},
            {"pattern-not": "register_rest_route($NS, $ROUTE, [..., [..., 'permission_callback' => $P, ...], ...], ...)"},
        ),
        # A list of endpoints in which one endpoint array (has a 'callback') lacks permission_callback,
        # even when a sibling endpoint has one. The pattern-not-inside skips arrays nested under a key
        # (e.g. 'args' => ['id' => [...]]) so only direct endpoint arrays count.
        PS(
            P("register_rest_route($NS, $ROUTE, [..., $EP, ...], ...)"),
            {"metavariable-pattern": {"metavariable": "$EP", "patterns": [
                P("[..., 'callback' => $CB, ...]"),
                {"pattern-not": "[..., 'permission_callback' => $P, ...]"},
                {"pattern-not-inside": "[..., $K => [..., 'callback' => $CB2, ...], ...]"},
            ]}},
        ),
    ]},
    "A01", "CWE-862: Missing Authorization",
    """<?php
// ruleid: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', ['methods' => 'GET', 'callback' => 'cb']);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', ['methods' => 'GET', 'callback' => 'cb', 'permission_callback' => 'can']);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', [['methods' => 'GET', 'callback' => 'cb', 'permission_callback' => 'can']]);
// ruleid: wp-rest-route-missing-permission-callback
\\register_rest_route('ns/v1', '/items/(?P<id>\\d+)', [
    'methods' => 'GET',
    'callback' => [$this, 'item'],
    'args' => ['id' => ['required' => true, 'validate_callback' => 'is_numeric']],
]);
// ruleid: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', [
    ['methods' => WP_REST_Server::READABLE, 'callback' => [$this, 'list']],
    ['methods' => WP_REST_Server::CREATABLE, 'callback' => [$this, 'create']],
]);
// ruleid: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things', [
    ['methods' => 'GET', 'callback' => [$this, 'list'], 'permission_callback' => '__return_true'],
    ['methods' => 'POST', 'callback' => [$this, 'create']],
]);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things', [
    ['methods' => 'GET', 'callback' => [$this, 'list'], 'permission_callback' => '__return_true'],
    ['methods' => 'POST', 'callback' => [$this, 'create'], 'permission_callback' => [$this, 'can_edit']],
    'schema' => [$this, 'get_schema'],
]);
// ruleid: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things', array(
    array('methods' => 'GET', 'callback' => [$this, 'list'], 'permission_callback' => '__return_true'),
    array('methods' => 'POST', 'callback' => [$this, 'create']),
));
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things', [
    'args' => ['id' => ['callback' => 'unrelated']],
    ['methods' => 'GET', 'callback' => [$this, 'get'], 'permission_callback' => '__return_true'],
]);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/things/(?P<id>\\d+)', [
    'args' => ['id' => ['validate_callback' => 'is_numeric']],
    ['methods' => 'GET', 'callback' => [$this, 'get'], 'permission_callback' => '__return_true'],
]);
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', array('methods' => 'GET', 'callback' => 'cb', 'permission_callback' => [$this, 'can_read']));
// ok: wp-rest-route-missing-permission-callback
register_rest_route('ns/v1', '/items', $this->routeArgs());
""",
    refs=["https://developer.wordpress.org/rest-api/extending-the-rest-api/adding-custom-endpoints/#permissions-callback"])

# --------------------------------------------------------------------------- #
add(CAT, "wp-rest-route-public-write", "ERROR",
    "REST route that changes state (POST/PUT/PATCH/DELETE/EDITABLE/CREATABLE) is open to everyone: "
    "permission_callback always returns true. Unauthenticated visitors can call it. Check "
    "current_user_can() with the capability that the equivalent admin screen requires.",
    {"patterns": [
        EITHER("[..., 'methods' => $M, ..., 'permission_callback' => $PC, ...]",
               "[..., 'permission_callback' => $PC, ..., 'methods' => $M, ...]"),
        R("$PC", PUBLIC_CB),
        R("$M", WRITE_METHODS),
    ]},
    "A01", "CWE-862: Missing Authorization",
    """<?php
// ruleid: wp-rest-route-public-write
register_rest_route('yard/blocks/v1', '/toggle', [
    'methods' => WP_REST_Server::EDITABLE, 'callback' => [$this, 'toggle'], 'permission_callback' => '__return_true',
]);
// ruleid: wp-rest-route-public-write
register_rest_route('ns/v1', '/save', [
    'methods' => 'POST', 'callback' => 'save', 'permission_callback' => function () { return true; },
]);
// ok: wp-rest-route-public-write
register_rest_route('ns/v1', '/list', [
    'methods' => 'GET', 'callback' => 'items', 'permission_callback' => '__return_true',
]);
// ok: wp-rest-route-public-write
register_rest_route('ns/v1', '/save', [
    'methods' => 'POST', 'callback' => 'save', 'permission_callback' => fn () => current_user_can('manage_options'),
]);
// ruleid: wp-rest-route-public-write
register_rest_route('ns/v1', '/items/(?P<id>\\d+)', [
    'permission_callback' => static fn () => true, 'methods' => 'DELETE', 'callback' => [$this, 'delete'],
]);
// ruleid: wp-rest-route-public-write
register_rest_route('ns/v1', '/vote', [
    'methods' => ['GET', 'POST'], 'callback' => [$this, 'vote'], 'permission_callback' => '__return_true',
]);
// ok: wp-rest-route-public-write
register_rest_route('ns/v1', '/list', [
    'methods' => WP_REST_Server::READABLE, 'callback' => 'items', 'permission_callback' => fn () => true,
]);
// ok: wp-rest-route-public-write
register_rest_route('ns/v1', '/save', [
    'methods' => 'POST', 'callback' => 'save', 'permission_callback' => '__return_false',
]);
""", conf="HIGH", impact="HIGH", likelihood="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "wp-rest-route-public-read", "INFO",
    "Public REST endpoint (permission_callback always returns true). Review that the callback only "
    "returns public data: it must filter out draft/private/future/trashed posts, password-protected "
    "content, internal meta fields and other users' data itself.",
    {"pattern-either": [
        PS(EITHER("[..., 'permission_callback' => $PC, ...]"), R("$PC", PUBLIC_CB),
           {"pattern-not": "[..., 'methods' => $M, ..., 'permission_callback' => $PC, ...]"} ,
           ),
        PS(P("[..., 'methods' => $M, ..., 'permission_callback' => $PC, ...]"), R("$PC", PUBLIC_CB),
           R("$M", r"(?is)^(?!.*(POST|PUT|PATCH|DELETE|CREATABLE|EDITABLE|DELETABLE|ALLMETHODS)).*$")),
        PS(P("function $F(...) { return true; }"), R("$F", r"(?i)^\w*permissions?_check$")),
    ]},
    "A01", "CWE-285: Improper Authorization",
    """<?php
// ruleid: wp-rest-route-public-read
register_rest_route('ns/v1', '/items', [
    'methods' => 'GET', 'callback' => 'items', 'permission_callback' => '__return_true',
]);
// ruleid: wp-rest-route-public-read
register_rest_route('ns/v1', '/x', ['callback' => 'x', 'permission_callback' => '__return_true']);
class C extends WP_REST_Posts_Controller {
    // ruleid: wp-rest-route-public-read
    public function get_items_permissions_check($request) { return true; }
}
// ruleid: wp-rest-route-public-read
register_rest_route('ns/v1', '/events', [
    'methods' => WP_REST_Server::READABLE, 'callback' => [$this, 'events'], 'permission_callback' => fn () => true,
]);
// ok: wp-rest-route-public-read
register_rest_route('ns/v1', '/items', [
    'methods' => 'GET', 'callback' => 'items', 'permission_callback' => [$this, 'can_read'],
]);
// ok: wp-rest-route-public-read
register_rest_route('ns/v1', '/save', [
    'methods' => 'POST', 'callback' => 'save', 'permission_callback' => '__return_true',
]);
class D extends WP_REST_Controller {
    // ok: wp-rest-route-public-read
    public function get_item_permissions_check($request) { return current_user_can('read_post', $request['id']); }
    // ok: wp-rest-route-public-read
    public function is_enabled() { return true; }
}
""", sub="audit", conf="LOW", impact="MEDIUM", likelihood="LOW")

# --------------------------------------------------------------------------- #
add(CAT, "wp-rest-permission-login-or-nonce-only", "WARNING",
    "permission_callback only checks that someone is logged in (or only verifies a nonce, or the 'read' "
    "capability). Every subscriber passes this check, and a nonce proves intent, not authorization. Use "
    "current_user_can() with a capability that matches what the endpoint reads or changes.",
    {"pattern-either": [
      PS(P("function $F(...) { ... return function (...) { return is_user_logged_in(); }; }"),
         R("$F", r"(?i).*(permission|condition|can_|check|access|allowed|authori[sz]e).*")),
      PS(P("function $F(...) { return is_user_logged_in(); }"),
         R("$F", r"(?i).*(permission|condition|can_|check|access|allowed|authori[sz]e).*")),
      PS(
        P("[..., 'permission_callback' => $PC, ...]"),
        R("$PC", r"""(?s)^(['"]is_user_logged_in['"]|((static\s+)?(function|fn)\s*\(|=>).*?\b(is_user_logged_in\s*\(\s*\)|wp_verify_nonce\s*\(|current_user_can\s*\(\s*['"](read|exist|level_0)['"]\s*\)).*)$"""),
        {"pattern-not": "[..., 'permission_callback' => function (...) { ... current_user_can($CAP); ... }, ...]"},
        R("$PC", r"""(?s)^(?!.*current_user_can\s*\(\s*['"](?!read['"]|exist['"]|level_0['"])).*$"""),
      ),
    ]},
    "A01", "CWE-285: Improper Authorization",
    """<?php
// ruleid: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/x', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => 'is_user_logged_in',
]);
// ruleid: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/translate', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => function ($r) { return wp_verify_nonce($r->get_header('X-WP-Nonce'), 'wp_rest'); },
]);
// ok: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/x', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => function () { return is_user_logged_in() && current_user_can('edit_posts'); },
]);
class InternalField {
    // ruleid: wp-rest-permission-login-or-nonce-only
    protected function condition(): callable
    {
        return function () {
            return \\is_user_logged_in();
        };
    }
    // ruleid: wp-rest-permission-login-or-nonce-only
    public function update_item_permissions_check($request) { return is_user_logged_in(); }
    // ok: wp-rest-permission-login-or-nonce-only
    public function show_account_menu() { return is_user_logged_in(); }
}
// ruleid: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/profile', [
    'methods' => 'GET', 'callback' => 'x', 'permission_callback' => fn () => current_user_can('read'),
]);
// ok: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/settings', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => function ($r) { return wp_verify_nonce($r->get_header('X-WP-Nonce'), 'wp_rest') && current_user_can('manage_options'); },
]);
// ok: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/settings', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => fn () => current_user_can('manage_options'),
]);
// ruleid: wp-rest-permission-login-or-nonce-only
register_rest_route('ns/v1', '/favorites', [
    'methods' => 'POST', 'callback' => 'x', 'permission_callback' => fn () => is_user_logged_in(),
]);
""")

# --------------------------------------------------------------------------- #
add(CAT, "wp-ajax-nopriv-endpoint", "INFO",
    "Unauthenticated AJAX/admin-post endpoint. Anyone on the internet can call this handler. Verify a "
    "nonce (check_ajax_referer), validate every input, rate-limit abuse-prone actions (mail, remote API "
    "calls), and never expose or modify non-public data from it.",
    {"patterns": [
        P("add_action($HOOK, ...)"),
        R("$HOOK", r"""(?s)^['"](wp_ajax_nopriv_|admin_post_nopriv_).*"""),
    ]},
    "A01", "CWE-862: Missing Authorization",
    """<?php
// ruleid: wp-ajax-nopriv-endpoint
add_action('wp_ajax_nopriv_laposta_unsubscribe', 'laposta_unsubscribe');
// ruleid: wp-ajax-nopriv-endpoint
add_action('admin_post_nopriv_' . 'x', [$this, 'x']);
// ruleid: wp-ajax-nopriv-endpoint
add_action("wp_ajax_nopriv_{$this->action}", [$this, 'handle']);
// ok: wp-ajax-nopriv-endpoint
add_action('wp_ajax_laposta_unsubscribe', 'laposta_unsubscribe');
// ok: wp-ajax-nopriv-endpoint
add_action('admin_post_export_entries', [$this, 'export']);
""", sub="audit", conf="HIGH", impact="MEDIUM", likelihood="MEDIUM")

# --------------------------------------------------------------------------- #
STATE_FUNCS = [
    "update_option", "add_option", "delete_option", "update_site_option", "delete_site_option",
    "update_post_meta", "add_post_meta", "delete_post_meta", "update_user_meta", "add_user_meta",
    "delete_user_meta", "update_term_meta", "delete_term_meta", "update_metadata", "delete_metadata",
    "wp_insert_post", "wp_update_post", "wp_delete_post", "wp_trash_post", "wp_insert_user",
    "wp_update_user", "wp_delete_user", "wp_set_password", "wp_set_object_terms", "wp_insert_term",
    "wp_update_term", "wp_delete_term", "wp_delete_attachment", "set_theme_mod", "remove_theme_mod",
    "wp_mail", "set_transient", "delete_transient", "wp_insert_comment", "wp_delete_comment",
    "unlink", "file_put_contents", "wp_delete_file",
]
# Nonce *creation* helpers (wp_create_nonce, wp_nonce_field, wp_nonce_url, ...) verify nothing.
CHECK_RX = (r"(?i)^(?!.*((create|generate|new|make|get)_?nonce|nonce_(field|url|tick|ays)))"
            r".*(nonce|referer|current_user_can|user_can|is_super_admin|permission|authori[sz]|"
            r"capabilit|can_any|can_manage|verify_request|csrf)")


def state_change_sink():
    return EITHER(
        FN(*STATE_FUNCS),
        PS(P("$DB->$M(...)"), R("$DB", r"^\$(wpdb|this->wpdb|this->db)$"), R("$M", r"^(insert|update|delete|replace|query)$")),
        PS(P("GFAPI::$M(...)"), R("$M", r"^(update_\w+|delete_\w+|add_\w+|submit_form|send_notifications)$")),
    )


NOT_IN_CHECKED_FUNCTION = {"pattern-not-inside": {"patterns": [
    EITHER(
        {"pattern-inside": "function $F(...) { ... <... $CHK(...) ...>; ... }"},
        {"pattern-inside": "function $F(...) { ... <... $O->$CHK(...) ...>; ... }"},
        {"pattern-inside": "function $F(...) { ... <... $C::$CHK(...) ...>; ... }"},
    ),
    R("$CHK", CHECK_RX),
]}}

add(CAT, "wp-state-change-without-nonce-or-capability", "WARNING",
    "Request input reaches a state-changing call (option/meta/post/user/DB write, mail, file write) in a "
    "function that never checks a nonce or a capability. Hooked to wp_ajax_*, admin_post_*, admin_init, "
    "init or a Gravity Forms hook, this is CSRF and/or missing authorization (admin_init also runs for "
    "unauthenticated admin-ajax.php requests). Add check_ajax_referer()/check_admin_referer() and "
    "current_user_can().",
    {"mode": "taint",
     "pattern-sources": SRC_FORM,
     "pattern-sinks": [{"patterns": [
         state_change_sink(),
         {"pattern-inside": "function $F(...) { ... }"},
         NOT_IN_CHECKED_FUNCTION,
     ]}]},
    "A01", "CWE-352: Cross-Site Request Forgery (CSRF)",
    """<?php
class Settings {
    public function save() {
        // ruleid: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', sanitize_text_field($_POST['value']));
    }
    public function dismiss() {
        $key = $_POST['notice'];
        // ruleid: wp-state-change-without-nonce-or-capability
        update_user_meta(get_current_user_id(), 'dismissed', $key);
    }
    public function save_namespaced() {
        // ruleid: wp-state-change-without-nonce-or-capability
        \\update_option('yard_blocks', $_POST['value']);
    }
    public function save_checked() {
        check_ajax_referer('save');
        if (! current_user_can('manage_options')) { wp_die(); }
        // ok: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', sanitize_text_field($_POST['value']));
    }
    public function save_custom_check() {
        if (! $this->verify_request_nonce()) { return; }
        // ok: wp-state-change-without-nonce-or-capability
        update_option('x', $_POST['value']);
    }
    public function vote() {
        global $wpdb;
        // ruleid: wp-state-change-without-nonce-or-capability
        $wpdb->update($wpdb->prefix . 'votes', ['score' => $_REQUEST['score']], ['id' => 1]);
    }
    public function resend() {
        $entry = GFAPI::get_entry(rgget('entry_id'));
        // ruleid: wp-state-change-without-nonce-or-capability
        GFAPI::send_notifications(GFAPI::get_form($entry['form_id']), $entry);
    }
    public function contact() {
        // ruleid: wp-state-change-without-nonce-or-capability
        wp_mail(get_option('admin_email'), 'Contact', $_POST['message']);
    }
    public function save_cap_only() {
        if (! current_user_can('manage_options')) { wp_die(); }
        // ok: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', $_POST['value']);
    }
    public function save_static_check() {
        Security::authorizeRequest('save');
        // ok: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', $_POST['value']);
    }
    public function save_creates_nonce_only() {
        $nonce = wp_create_nonce('save');
        // ruleid: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', $_POST['value']);
        wp_nonce_field('save');
    }
    public function reset() {
        // ok: wp-state-change-without-nonce-or-capability
        delete_option('yard_blocks_cache');
    }
}
""", refs=["https://developer.wordpress.org/apis/security/nonces/",
           "https://www.wordfence.com/blog/2023/02/authorization-vs-intent-why-you-should-always-verify-both/"])

# --------------------------------------------------------------------------- #
# Expression positions in which the result of a check IS used.
IGNORED_CONTEXTS = (
    "return $X;", "$V = $X;", "$V[$K] = $X;", "$X && $B", "$A && $X", "$X || $B", "$A || $X", "!$X",
    "$F(..., $X, ...)", "$O->$M(..., $X, ...)", "$C::$M(..., $X, ...)", "[..., $X, ...]", "[..., $K => $X, ...]",
    "$X ? $B : $C", "fn (...) => $X", "$X === $B", "$X == $B", "$X !== $B", "$X != $B", "$A === $X", "$A == $X",
    "if ($X) { ... }", "if ($X) { ... } else { ... }", "while ($X) { ... }", "(bool) $X", "$X and $B", "$A and $X",
    "$X or $B", "$A or $X",
)

add(CAT, "wp-nonce-or-capability-check-ineffective", "ERROR",
    "This nonce/capability check does not protect anything: its result is ignored, it is skipped when "
    "the nonce is simply left out of the request, a valid nonce is OR-ed with another condition (front-end "
    "pages print nonces for logged-out visitors too), or nonce AND capability must both fail before the "
    "request is rejected. Reject the request whenever the nonce is missing or invalid, and require both "
    "a valid nonce and the capability.",
    {"pattern-either": [
        *[PS(P(call), *[{"pattern-not-inside": ctx.replace("$X", call)} for ctx in IGNORED_CONTEXTS])
          for call in ("wp_verify_nonce(...)", "current_user_can(...)", "user_can(...)", "check_ajax_referer($A, $B, false)")],
        P("wp_verify_nonce(...) || $X"),
        P("$X || wp_verify_nonce(...)"),
        P("if (isset($N) && !wp_verify_nonce(...)) { ... }"),
        P("if (!empty($N) && !wp_verify_nonce(...)) { ... }"),
        P("if (isset($N) && !check_ajax_referer(...)) { ... }"),
        P("if (isset($N)) { ... if (!wp_verify_nonce(...)) { ... } ... }"),
        P("if (!wp_verify_nonce(...) && !current_user_can(...)) { ... }"),
        P("if (!current_user_can(...) && !wp_verify_nonce(...)) { ... }"),
    ]},
    "A01", "CWE-352: Cross-Site Request Forgery (CSRF)",
    """<?php
function a() {
    // ruleid: wp-nonce-or-capability-check-ineffective
    wp_verify_nonce($_POST['_wpnonce'], 'save');
    // ruleid: wp-nonce-or-capability-check-ineffective
    check_ajax_referer('save', 'nonce', false);
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (isset($_POST['_wpnonce']) && ! wp_verify_nonce($_POST['_wpnonce'], 'save')) {
        wp_die('nope');
    }
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (! wp_verify_nonce($n, 'x') && ! current_user_can('manage_options')) {
        return;
    }
    // ok: wp-nonce-or-capability-check-ineffective
    if (! isset($_POST['_wpnonce']) || ! wp_verify_nonce($_POST['_wpnonce'], 'save')) {
        wp_die('nope');
    }
    // ok: wp-nonce-or-capability-check-ineffective
    if (! check_ajax_referer('save', 'nonce', false)) { wp_send_json_error(); }
    // ruleid: wp-nonce-or-capability-check-ineffective
    current_user_can('manage_options');
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (! empty($_REQUEST['nonce']) && ! wp_verify_nonce($_REQUEST['nonce'], 'save')) {
        wp_die('nope');
    }
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (isset($_POST['_wpnonce'])) {
        if (! wp_verify_nonce($_POST['_wpnonce'], 'save')) { wp_die('nope'); }
    }
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (! current_user_can('edit_posts') && ! wp_verify_nonce($n, 'x')) {
        return;
    }
    // ruleid: wp-nonce-or-capability-check-ineffective
    if (is_user_logged_in() || wp_verify_nonce($n, 'x')) { update_option('x', 1); }
    // ok: wp-nonce-or-capability-check-ineffective
    if (! wp_verify_nonce($n, 'x') || ! current_user_can('manage_options')) { wp_die(); }
    // ok: wp-nonce-or-capability-check-ineffective
    $valid = wp_verify_nonce($n, 'x');
    // ok: wp-nonce-or-capability-check-ineffective
    check_ajax_referer('save', 'nonce');
    // ok: wp-nonce-or-capability-check-ineffective
    if (wp_verify_nonce($n, 'x') && current_user_can('edit_posts')) { update_option('x', 1); }
    // ok: wp-nonce-or-capability-check-ineffective
    return current_user_can('edit_posts');
}
function permission() {
    // ruleid: wp-nonce-or-capability-check-ineffective
    return wp_verify_nonce($_SERVER['HTTP_NONCE'] ?? '', 'rest') || is_user_logged_in();
}
""", conf="HIGH", impact="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "wp-is-admin-used-as-authorization", "WARNING",
    "is_admin() only tells whether an admin screen is being rendered. It is also true for "
    "admin-ajax.php and admin-post.php requests from unauthenticated visitors. It is not an "
    "authorization check: this function changes state without current_user_can().",
    {"patterns": [
        P("is_admin()"),
        {"pattern-inside": {"patterns": [
            {"pattern-inside": "if (<... is_admin() ...>) { ... <... $SINK(...) ...>; ... }"},
            R("$SINK", r"^\\?(" + "|".join(STATE_FUNCS) + ")$"),
        ]}},
        {"pattern-not-inside": "function $F(...) { ... <... current_user_can(...) ...>; ... }"},
        # `if (! is_admin())` limits code to the front end; it is not used as an authorization check.
        {"pattern-not-inside": "! is_admin()"},
    ]},
    "A01", "CWE-863: Incorrect Authorization",
    """<?php
function handle() {
    // ruleid: wp-is-admin-used-as-authorization
    if (is_admin()) {
        update_option('x', $_POST['x']);
    }
}
function assets() {
    // ok: wp-is-admin-used-as-authorization
    if (is_admin()) { wp_enqueue_script('x'); }
}
function render() {
    // ok: wp-is-admin-used-as-authorization
    if (is_admin() || defined('REST_REQUEST')) { return ''; }
    update_option('x', 1);
}
function handle2() {
    // ok: wp-is-admin-used-as-authorization
    if (is_admin() && current_user_can('manage_options')) { update_option('x', 1); }
}
function handle3() {
    // ruleid: wp-is-admin-used-as-authorization
    if (is_admin() && isset($_POST['reset'])) {
        \\delete_option('x');
    }
}
function count_view($post_id) {
    // ok: wp-is-admin-used-as-authorization
    if (! is_admin()) {
        update_post_meta($post_id, 'views', (int) get_post_meta($post_id, 'views', true) + 1);
    }
}
""")

# --------------------------------------------------------------------------- #
SAN_REDIRECT = SAN_NUM + [
    FN("wp_validate_redirect", "home_url", "site_url", "admin_url", "get_home_url", "get_site_url",
       "get_admin_url", "network_home_url", "network_site_url", "network_admin_url", "get_permalink",
       "get_the_permalink", "wp_login_url", "wp_logout_url", "get_edit_post_link", "route", "action",
       "rest_url", "get_rest_url"),
    *[PS(P(form),
         R("$U", r"^\\?(home_url|site_url|admin_url|get_permalink|get_the_permalink|rest_url|get_home_url|wp_login_url|network_home_url)\s*\("))
      # add_query_arg($args, $url) and add_query_arg($key, $value, $url)
      for form in ("add_query_arg($A, $U)", "add_query_arg($K, $V, $U)")],
    # Anything appended to this site's own URL keeps the host: $request->url() . '/?' . http_build_query(...)
    PS(P("$P . $X"),
       R("$P", r"(?s)^(\$\w+->(url|fullUrl)\(\)|\$this->request->(url|fullUrl)\(\)|request\(\)->(url|fullUrl)\(\)|url\(\)->current\(\)|\\?(home_url|site_url|admin_url|get_permalink|get_the_permalink|rest_url)\s*\().*")),
]
add(CAT, "open-redirect", "WARNING",
    "User input controls a redirect target (wp_redirect / Location header / Laravel redirect). This is an "
    "open redirect that phishing can abuse, and it is worse in login and SSO flows. Use "
    "wp_safe_redirect() / wp_validate_redirect(), or check the host against an allow-list.",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_WEB,
     "pattern-sanitizers": SAN_REDIRECT,
     "pattern-sinks": [
         FOCUS("wp_redirect($U, ...)", "$U"),
         PS(P("header($H, ...)"), R("$H", r"(?is)^\W*location\s*:")),
         FOCUS("redirect($U, ...)", "$U"),
         PS(P("redirect()->$M($U, ...)"), R("$M", r"^(to|away)$"), {"focus-metavariable": "$U"}),
         PS(P("Redirect::$M($U, ...)"), R("$M", r"^(to|away)$"), {"focus-metavariable": "$U"}),
         FOCUS("new RedirectResponse($U, ...)", "$U"),
         FOCUS("$R->setTargetUrl($U)", "$U"),
     ]},
    "A01", "CWE-601: URL Redirection to Untrusted Site ('Open Redirect')",
    """<?php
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
""", refs=["https://developer.wordpress.org/reference/functions/wp_safe_redirect/"])

# --------------------------------------------------------------------------- #
SAN_PATH = SAN_NUM + [
    FN("basename", "wp_basename", "sanitize_file_name", "sanitize_title", "wp_unique_filename"),
    P("Str::slug(...)"),
    PS(P("pathinfo($X, $C)"), R("$C", r"^PATHINFO_(FILENAME|BASENAME|EXTENSION)$")),
    # libmagic's answer for the content (a MIME type or extension name), not text from the request.
    FN("finfo_buffer", "finfo_file", "mime_content_type"),
]
PATH_FUNCS_FIRST = ["file_get_contents", "fopen", "readfile", "file", "unlink", "wp_delete_file",
                    "file_put_contents", "rmdir", "mkdir", "wp_mkdir_p", "opendir", "scandir", "glob",
                    "parse_ini_file", "highlight_file", "show_source", "simplexml_load_file", "file_exists",
                    "filesize", "fpassthru", "copy", "rename", "touch", "chmod", "get_file_data", "is_readable"]
add(CAT, "path-traversal", "ERROR",
    "User input is used in a filesystem path (include/require, file read/write/delete). '../' sequences "
    "or absolute paths allow reading or overwriting arbitrary files (LFI/RCE via include). For "
    "file_get_contents/fopen a URL also gives SSRF. Reduce the input to a basename/ID, then check "
    "realpath() against an allowed directory.",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_WEB + SRC_ATTRIBUTES,
     # tmp_name is generated by PHP (upload_tmp_dir), not by the client; ['name'] stays tainted.
     "pattern-sanitizers": SAN_PATH + [P("$_FILES[$K]['tmp_name']"), P("$_FILES[$K]['tmp_name'][$I]")],
     "pattern-sinks": [
         P("include $X"), P("include_once $X"), P("require $X"), P("require_once $X"),
         PS(P("$FN($P, ...)"), R("$FN", r"^\\?(" + "|".join(PATH_FUNCS_FIRST) + ")$"), {"focus-metavariable": "$P"}),
         PS(P("$FN($A, $P, ...)"), R("$FN", r"^\\?(copy|rename|move_uploaded_file)$"), {"focus-metavariable": "$P"}),
         PS(P("$FS->$M($P, ...)"), R("$FS", r"(?i).*wp_filesystem$"),
            R("$M", r"^(get_contents|get_contents_array|put_contents|delete|copy|move|exists|mkdir|rmdir)$"),
            {"focus-metavariable": "$P"}),
         PS(P("Storage::$M($P, ...)"), R("$M", r"^(get|put|delete|download|path|exists|readStream|url|response)$"), {"focus-metavariable": "$P"}),
         PS(P("Storage::disk(...)->$M($P, ...)"), R("$M", r"^(get|put|delete|download|path|exists|readStream|url|response)$"), {"focus-metavariable": "$P"}),
         PS(P("response()->$M($P, ...)"), R("$M", r"^(download|file)$"), {"focus-metavariable": "$P"}),
         FOCUS("new SplFileObject($P, ...)", "$P"),
     ]},
    "A01", "CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    """<?php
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
""", impact="HIGH", refs=["https://owasp.org/www-community/attacks/Path_Traversal"])

# --------------------------------------------------------------------------- #
add(CAT, "wp-privilege-escalation-via-input", "ERROR",
    "Request input decides WHICH option/user-meta key is written, which role/capability is granted, or "
    "which user is logged in. An attacker can set e.g. users_can_register + default_role=administrator, "
    "write wp_capabilities, or log in as any user. Map input onto a fixed allow-list of keys/roles, and "
    "only log a user in after verifying a credential.",
    {"mode": "taint",
     "options": INTRAFILE,
     "pattern-sources": SRC_WEB,
     "pattern-sanitizers": [
         # A fixed prefix (literal or class constant) keeps the key inside the plugin's own namespace.
         PS(P("$A . $B"), R("$A", r"""^['"][A-Za-z0-9_\-]{3,}['"]$""")),
         PS(P("$A . $B"), R("$A", r"""^(self|static|\\?[A-Za-z_][\w\\]*)::[A-Z][A-Z0-9_]*\b""")),
         # A hashed key cannot name an existing option or meta key.
         FN("md5", "sha1", "hash", "hash_hmac", "wp_hash"),
     ],
     "pattern-sinks": [
         PS(P("$FN($K, ...)"), R("$FN", r"^\\?(update_option|add_option|delete_option|update_site_option|delete_site_option)$"), {"focus-metavariable": "$K"}),
         FOCUS("update_network_option($N, $K, ...)", "$K"),
         PS(P("$FN($U, $K, ...)"), R("$FN", r"^\\?(update_user_meta|add_user_meta|delete_user_meta|update_user_option)$"), {"focus-metavariable": "$K"}),
         FOCUS("update_metadata($T, $I, $K, ...)", "$K"),
         PS(P("update_option($K, $V, ...)"),
            R("$K", r"""^['"](default_role|users_can_register|siteurl|home|admin_email|active_plugins|template|stylesheet|\w*user_roles)['"]$"""),
            {"focus-metavariable": "$V"}),
         PS(P("$U->$M($X, ...)"), R("$M", r"^(set_role|add_role|add_cap)$"), {"focus-metavariable": "$X"}),
         PS(P("[..., 'role' => $X, ...]"), EITHER({"pattern-inside": "wp_update_user(...)"}, {"pattern-inside": "wp_insert_user(...)"}), {"focus-metavariable": "$X"}),
         PS(P("$FN($X, ...)"), R("$FN", r"^\\?(wp_set_current_user|wp_set_auth_cookie)$"), {"focus-metavariable": "$X"}),
         PS(P("Auth::$M($X, ...)"), R("$M", r"^(login|loginUsingId|onceUsingId)$"), {"focus-metavariable": "$X"}),
         PS(P("auth()->$M($X, ...)"), R("$M", r"^(login|loginUsingId|onceUsingId)$"), {"focus-metavariable": "$X"}),
     ]},
    "A01", "CWE-269: Improper Privilege Management",
    """<?php
function save() {
    // ruleid: wp-privilege-escalation-via-input
    update_option($_POST['option_name'], $_POST['option_value']);
    // ok: wp-privilege-escalation-via-input
    update_option('myplugin_' . sanitize_key($_POST['option_name']), $_POST['option_value']);
    // ruleid: wp-privilege-escalation-via-input
    update_user_meta(get_current_user_id(), $_POST['key'], $_POST['value']);
}
function sso() {
    $user = get_user_by('email', $_GET['email']);
    // ruleid: wp-privilege-escalation-via-input
    wp_set_auth_cookie($user->ID);
    // ok: wp-privilege-escalation-via-input
    wp_set_auth_cookie(get_current_user_id());
}
function settings() {
    // ruleid: wp-privilege-escalation-via-input
    update_option('default_role', sanitize_text_field($_POST['role']));
    // ok: wp-privilege-escalation-via-input
    update_option('myplugin_settings', $_POST['settings']);
    // ok: wp-privilege-escalation-via-input
    update_user_meta(get_current_user_id(), 'myplugin_newsletter', $_POST['newsletter']);
}
function register_member() {
    $user = new WP_User($user_id);
    // ruleid: wp-privilege-escalation-via-input
    $user->set_role($_POST['role']);
    // ok: wp-privilege-escalation-via-input
    $user->set_role('subscriber');
    wp_insert_user([
        'user_login' => $_POST['login'],
        // ruleid: wp-privilege-escalation-via-input
        'role' => $_POST['role'],
    ]);
    wp_insert_user([
        'user_login' => $_POST['login'],
        // ok: wp-privilege-escalation-via-input
        'role' => 'subscriber',
    ]);
}
class ApplicantSso {
    public function login() {
        $data = json_decode($this->decrypt($this->tokenFromUrl()), true);
        $user_id = email_exists($data['email']);
        // ruleid: wp-privilege-escalation-via-input
        wp_set_auth_cookie($user_id);
    }
    private function tokenFromUrl() {
        return $_GET['ats_token'] ?? '';
    }
}
class DismissableNotice {
    const STATE_OPTION = 'myplugin-notice';
    public static function dismiss() {
        check_ajax_referer('dismiss', 'nonce');
        self::remember(sanitize_text_field($_POST['option_name']), (int) $_POST['days']);
        self::rememberRaw($_POST['option_name']);
    }
    private static function remember($id, $timeout) {
        // ok: wp-privilege-escalation-via-input
        update_site_option(self::STATE_OPTION . '-' . md5($id), $timeout);
    }
    private static function rememberRaw($id) {
        // ruleid: wp-privilege-escalation-via-input
        update_site_option($id, time());
    }
}
class ImpersonateController {
    public function __invoke(Request $request) {
        // ruleid: wp-privilege-escalation-via-input
        Auth::loginUsingId($request->input('user_id'));
        // ruleid: wp-privilege-escalation-via-input
        auth()->login(User::findOrFail($request->route('user')));
    }
}
""", conf="MEDIUM", impact="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "wp-query-visibility-from-input", "WARNING",
    "Request input or block/shortcode attributes control post_status / post_type / perm / has_password "
    "in a query. WP_Query returns drafts, private posts and non-public post types when asked, without "
    "checking the caller's capabilities. Map the input onto an allow-list (e.g. get_post_types(['public' "
    "=> true]) and 'publish').",
    {"mode": "taint",
     "pattern-sources": SRC_WEB + SRC_ATTRIBUTES,
     # The allow-list the message recommends: in_array($t, get_post_types([...]), true) ? $t : 'post'
     "pattern-sanitizers": [P("get_post_types(...)"), P("in_array($X, $L, true) ? $X : $D")],
     "pattern-sinks": [
         PS(P("[..., $K => $X, ...]"), R("$K", r"""^['"](post_status|post_type|perm|has_password|post_password|suppress_filters)['"]$"""), {"focus-metavariable": "$X"}),
         PS(P("$A[$K] = $X"), R("$K", r"""^['"](post_status|post_type|perm|has_password|post_password|suppress_filters)['"]$"""), {"focus-metavariable": "$X"}),
         PS(P("$Q->set($K, $X)"), R("$K", r"""^['"](post_status|post_type|perm)['"]$"""), {"focus-metavariable": "$X"}),
     ]},
    "A01", "CWE-639: Authorization Bypass Through User-Controlled Key",
    """<?php
function items(WP_REST_Request $request) {
    return new WP_Query([
        // ruleid: wp-query-visibility-from-input
        'post_type' => $request->get_param('type'),
        // ok: wp-query-visibility-from-input
        's' => $request->get_param('s'),
    ]);
}
function render($attributes) {
    $args = ['posts_per_page' => 5];
    // ruleid: wp-query-visibility-from-input
    $args['post_type'] = $attributes['postType'];
    return get_posts($args);
}
function archive_query(WP_Query $query) {
    if ($query->is_main_query() && isset($_GET['status'])) {
        // ruleid: wp-query-visibility-from-input
        $query->set('post_status', $_GET['status']);
    }
}
function list_shortcode($atts) {
    $atts = shortcode_atts(['type' => 'post', 'status' => 'publish'], $atts);
    return get_posts([
        // ruleid: wp-query-visibility-from-input
        'post_type' => sanitize_key($atts['type']),
        // ok: wp-query-visibility-from-input
        'post_status' => 'publish',
        // ok: wp-query-visibility-from-input
        'posts_per_page' => $atts['count'],
    ]);
}
function search(WP_REST_Request $request) {
    $type = $request->get_param('type');
    return get_posts([
        // ok: wp-query-visibility-from-input
        'post_type' => in_array($type, get_post_types(['public' => true]), true) ? $type : 'post',
    ]);
}
""")

# --------------------------------------------------------------------------- #
add(CAT, "wp-non-public-status-for-logged-in-user", "WARNING",
    "Non-public post statuses (draft/future/private/pending) are allowed based only on "
    "is_user_logged_in(). Every subscriber is logged in. Use current_user_can('read_private_posts') / "
    "current_user_can('edit_post', $id) instead.",
    {"patterns": [
        EITHER("'draft'", "'future'", "'private'", "'pending'", "'any'", "'trash'"),
        EITHER({"pattern-inside": "if (<... is_user_logged_in() ...>) { ... }"},
               {"pattern-inside": "<... is_user_logged_in() ...> ? $A : $B"}),
        {"pattern-not-inside": "if (<... current_user_can(...) ...>) { ... }"},
    ]},
    "A01", "CWE-863: Incorrect Authorization",
    """<?php
function getPostStatus() {
    if (is_user_logged_in()) {
        // ruleid: wp-non-public-status-for-logged-in-user
        return ['publish', 'draft', 'future'];
    }
    return ['publish'];
}
function ok() {
    if (is_user_logged_in() && current_user_can('edit_posts')) {
        // ok: wp-non-public-status-for-logged-in-user
        return ['publish', 'draft'];
    }
}
function query_args() {
    return [
        'post_type' => 'event',
        // ruleid: wp-non-public-status-for-logged-in-user
        'post_status' => is_user_logged_in() ? 'any' : 'publish',
    ];
}
function nested() {
    if (is_user_logged_in()) {
        if (current_user_can('read_private_posts')) {
            // ok: wp-non-public-status-for-logged-in-user
            $statuses[] = 'private';
        }
        // ok: wp-non-public-status-for-logged-in-user
        $label = 'Draft saved';
    }
}
""", conf="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "wp-rest-exposes-post-content-without-password-check", "INFO",
    "post_content is returned from what looks like a REST/API transformer, and the function never "
    "checks post_password / post_password_required(). Password-protected posts are returned in full to "
    "anonymous callers.",
    {"patterns": [
        P("$P->post_content"),
        # An attachment's post_content is its media description, public via /wp/v2/media; attachments have no password.
        R("$P", r"(?i)^\$(?!(attachment|image|media|thumbnail|featured_image)\b).*$"),
        {"pattern-inside": "class $C { ... }"},
        R("$C", r"(?i).*(rest|controller|repository|transformer|resource|endpoint|api|field|model).*"),
        {"pattern-not-inside": "function $F(...) { ... <... $P->post_password ...>; ... }"},
        {"pattern-not-inside": "function $F(...) { ... <... post_password_required(...) ...>; ... }"},
        {"pattern-not-inside": "$P->post_content = $X"},
    ]},
    "A01", "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
    """<?php
class ItemRepository {
    public function transform(WP_Post $post) {
        return [
            // ruleid: wp-rest-exposes-post-content-without-password-check
            'content' => apply_filters('the_content', $post->post_content),
        ];
    }
    public function image(WP_Post $attachment) {
        // ok: wp-rest-exposes-post-content-without-password-check
        return ['description' => $attachment->post_content];
    }
    public function transform2(WP_Post $post) {
        return [
            // ok: wp-rest-exposes-post-content-without-password-check
            'content' => post_password_required($post) ? '' : $post->post_content,
        ];
    }
    public function transform3(WP_Post $post) {
        if ($post->post_password !== '') {
            return ['content' => ''];
        }
        // ok: wp-rest-exposes-post-content-without-password-check
        return ['content' => $post->post_content];
    }
    public function import(WP_Post $post, array $data) {
        // ok: wp-rest-exposes-post-content-without-password-check
        $post->post_content = wp_kses_post($data['content']);
    }
}
class EventResource {
    public function toArray($item) {
        // ruleid: wp-rest-exposes-post-content-without-password-check
        return ['id' => $item->ID, 'body' => wpautop($item->post_content)];
    }
}
class TemplateRenderer {
    public function body(WP_Post $post) {
        // ok: wp-rest-exposes-post-content-without-password-check
        return apply_filters('the_content', $post->post_content);
    }
}
""", sub="audit", conf="LOW")

# --------------------------------------------------------------------------- #
add(CAT, "wp-redirect-without-exit", "WARNING",
    "wp_redirect()/wp_safe_redirect() only sets a Location header; the request keeps running. When the "
    "redirect is an access gate (not logged in, no capability, wrong owner) the protected page or action "
    "still executes and its output is sent along with the redirect, visible to any client that does not "
    "follow it. Call exit; directly after the redirect.",
    {"patterns": [
        EITHER("wp_redirect(...);", "wp_safe_redirect(...);"),
        # Only redirects that are a decision: inside an if/else branch.
        EITHER({"pattern-inside": "if ($C) { ... }"}, {"pattern-inside": "if ($C) { ... } else { ... }"}),
    ] + [{"pattern-not-inside": t.replace("REDIRECT", f)}
         for f in ("wp_redirect", "wp_safe_redirect")
         for t in ("REDIRECT(...);\n...\nexit;", "REDIRECT(...);\n...\nexit(...);", "REDIRECT(...);\n...\ndie;",
                   "REDIRECT(...);\n...\ndie(...);", "REDIRECT(...);\n...\nwp_die(...);",
                   "REDIRECT(...);\n...\nthrow $E;", "REDIRECT(...) && exit;", "REDIRECT(...) and exit;",
                   "if (REDIRECT(...)) { ... }", "if (! REDIRECT(...)) { ... }")]},
    "A01", "CWE-698: Execution After Redirect (EAR)",
    """<?php
function guard() {
    if (! current_user_can('manage_options')) {
        // ruleid: wp-redirect-without-exit
        wp_redirect(home_url());
    }
    render_admin_report();
}
function guard_ok() {
    if (! is_user_logged_in()) {
        // ok: wp-redirect-without-exit
        wp_safe_redirect(wp_login_url());
        exit;
    }
    if (! current_user_can('edit_posts')) {
        // ok: wp-redirect-without-exit
        wp_safe_redirect(home_url()) && exit;
    }
    if (! wp_verify_nonce($_GET['_wpnonce'], 'export')) {
        // ok: wp-redirect-without-exit
        wp_redirect(admin_url());
        die();
    }
    if (! $this->owns($post)) {
        // ok: wp-redirect-without-exit
        wp_redirect(home_url());
        exit(0);
    }
}
function template_gate() {
    if (is_user_logged_in()) {
        return;
    } else {
        // ruleid: wp-redirect-without-exit
        wp_safe_redirect(wp_login_url(get_permalink()));
    }
}
function member_page() {
    if (! is_user_logged_in()) {
        // ruleid: wp-redirect-without-exit
        wp_redirect(wp_login_url());
        return;
    }
    the_member_content();
}
function after_save() {
    update_option('x', 1);
    // ok: wp-redirect-without-exit
    wp_safe_redirect(admin_url('options-general.php?page=x&updated=1'));
}
""", conf="MEDIUM", impact="HIGH",
    refs=["https://owasp.org/www-community/attacks/Execution_After_Redirect_(EAR)",
          "https://developer.wordpress.org/reference/functions/wp_redirect/"])

# --------------------------------------------------------------------------- #
add(CAT, "request-uri-substring-access-check", "WARNING",
    "A substring/regex test on the raw REQUEST_URI includes the query string, so '?x=/wp-admin' or "
    "'?x=/wp-json' satisfies it. If this decides whether protection applies, it can be bypassed. Parse "
    "the path first (wp_parse_url($uri, PHP_URL_PATH)) and compare it exactly or by prefix.",
    {"mode": "taint",
     "options": INTRAFILE,
     "pattern-sources": [PS(P("$_SERVER[$K]"), R("$K", r"""^['"](REQUEST_URI|QUERY_STRING)['"]$"""))],
     "pattern-sanitizers": [
         PS(P("$F($X, PHP_URL_PATH)"), R("$F", r"^\\?(parse_url|wp_parse_url)$")),
         P("strtok($X, '?')"),
     ],
     "pattern-sinks": [{"patterns": [
         EITHER(
             PS(P("$FN($H, ...)"), R("$FN", r"^\\?(strpos|stripos|str_contains|strstr|stristr|str_ends_with|substr_count)$"), {"focus-metavariable": "$H"}),
             PS(P("$FN($RX, $H, ...)"), R("$FN", r"^\\?(preg_match|preg_match_all)$"), {"focus-metavariable": "$H"}),
         ),
         EITHER({"pattern-inside": "if (<... $X ...>) { ... }"}, {"pattern-inside": "return <... $X ...>;"},
                {"pattern-inside": "$V = <... $X ...>;"}),
     ]}]},
    "A01", "CWE-863: Incorrect Authorization",
    """<?php
function shroud() {
    // ruleid: request-uri-substring-access-check
    if (strpos($_SERVER['REQUEST_URI'], '/wp-admin') !== false) {
        return;
    }
    $path = wp_parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
    // ok: request-uri-substring-access-check
    if (strpos($path, '/wp-admin') === 0) { return; }
}
function is_api_request() {
    // ruleid: request-uri-substring-access-check
    return str_contains($_SERVER['REQUEST_URI'], '/wp-json/');
}
function maintenance() {
    $uri = $_SERVER['REQUEST_URI'];
    // ruleid: request-uri-substring-access-check
    $is_login = preg_match('#wp-login\\.php#', $uri);
    // ruleid: request-uri-substring-access-check
    if (stripos($uri, 'preview=true') !== false) { return; }
    $clean = strtok($_SERVER['REQUEST_URI'], '?');
    // ok: request-uri-substring-access-check
    if (str_ends_with($clean, '/feed/')) { return; }
    // ok: request-uri-substring-access-check
    if (stripos($_SERVER['HTTP_USER_AGENT'], 'bot') !== false) { return; }
}
class Shroud {
    private function uri() {
        return $_SERVER['REQUEST_URI'];
    }
    public function isExcluded() {
        // ruleid: request-uri-substring-access-check
        return str_contains($this->uri(), '/wp-json/');
    }
    public function isExcludedPath() {
        // ok: request-uri-substring-access-check
        return str_starts_with(wp_parse_url($this->uri(), PHP_URL_PATH), '/wp-json/');
    }
}
""")

# --------------------------------------------------------------------------- #
add(CAT, "wp-access-filter-forced-true", "WARNING",
    "An access/permission filter is forced to return true for everyone. This opens the guarded "
    "feature (e.g. a third-party plugin's REST API) to unauthenticated users. Return true only after a "
    "capability check, or only for the specific route that needs it.",
    {"patterns": [
        EITHER("add_filter($H, '__return_true', ...)",
               "add_filter($H, function (...) { return true; }, ...)",
               "add_filter($H, fn (...) => true, ...)"),
        R("$H", r"""(?i)^['"].*(can_access|_permission|permissions_check|is_allowed|_allowed(?=['"]$)|authori[sz]ed|user_can|_can_|bypass|rest_authentication_errors|public_access).*['"]$"""),
    ]},
    "A01", "CWE-285: Improper Authorization",
    """<?php
// ruleid: wp-access-filter-forced-true
add_filter('facetwp_api_can_access', '__return_true');
// ok: wp-access-filter-forced-true
add_filter('facetwp_api_can_access', function () { return current_user_can('manage_options'); });
// ok: wp-access-filter-forced-true
add_filter('show_admin_bar', '__return_true');
// ruleid: wp-access-filter-forced-true
add_filter('rest_authentication_errors', fn ($result) => true);
// ruleid: wp-access-filter-forced-true
add_filter('mailpoet_api_permissions_check', function ($allowed) { return true; }, 10, 1);
// ok: wp-access-filter-forced-true
add_filter('facetwp_api_can_access', '__return_false');
// ok: wp-access-filter-forced-true
add_filter('myplugin_api_can_access', function ($ok, $route) { return $route === '/public' ? true : $ok; }, 10, 2);
// ruleid: wp-access-filter-forced-true
add_filter('wpforms_file_download_allowed', '__return_true');
// ok: wp-access-filter-forced-true
add_filter('myplugin_allowed_blocks', '__return_true');
""", conf="HIGH")
