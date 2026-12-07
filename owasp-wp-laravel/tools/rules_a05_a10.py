from common import *

RULES, add = collector()

FALSY = r"""^(false|FALSE|0|'0'|"0")$"""
TRUTHY = r"""^(true|TRUE|1|'1'|"1"|'on'|'On'|"on")$"""

# =========================================================================== #
CAT = "a05-security-misconfiguration"

add(CAT, "debug-output-left-in-code", "WARNING",
    "Debug output (var_dump/print_r/var_export/dd/dump/phpinfo) or display_errors is enabled outside "
    "a WP_DEBUG guard. On production this leaks internals, tokens and personal data into the page or "
    "AJAX response.",
    {"patterns": [
        EITHER(
            FN("var_dump", "debug_zval_dump", "debug_print_backtrace", "phpinfo", "dd", "dump", "ddd", "xdebug_var_dump"),
            P("print_r($X)"), P("print_r($X, false)"), P("var_export($X)"),
            PS(P("ini_set($K, $V)"), R("$K", r"""^['"](display_errors|display_startup_errors)['"]$"""), R("$V", TRUTHY)),
        ),
        {"pattern-not-inside": "if (<... WP_DEBUG ...>) { ... }"},
        {"pattern-not-inside": "if (<... WP_CLI ...>) { ... }"},
        {"pattern-not-inside": "if (<... wp_get_environment_type() ...>) { ... }"},
        # Laravel environment/debug guards.
        *[{"pattern-not-inside": "if (<... %s ...>) { ... }" % g} for g in (
            "app()->environment(...)", "app()->isLocal()", "app()->runningUnitTests()", "config('app.debug')")],
        {"pattern-not-inside": {"patterns": [{"pattern-inside": "if (<... $APP::$ENV(...) ...>) { ... }"},
                                             R("$APP", r"^\\?(Illuminate\\Support\\Facades\\)?App$"),
                                             R("$ENV", r"^(environment|isLocal|runningUnitTests)$")]}},
        # The body of a debug helper itself (function dd($x) { var_dump($x); die; }). Calls to it are still reported.
        {"pattern-not-inside": {"patterns": [{"pattern-inside": "function $DBG(...) { ... }"},
                                             R("$DBG", r"(?i)^(dd|ddd|dump|debug|dump_\w+|\w+_dump|debug_\w+)$")]}},
    ]},
    "A05", "CWE-489: Active Debug Code",
    """<?php
function import() {
    // ruleid: debug-output-left-in-code
    var_dump($response);
    // ruleid: debug-output-left-in-code
    print_r($vacancies);
    // ruleid: debug-output-left-in-code
    var_export($settings);
    // ruleid: debug-output-left-in-code
    \\dd($request->all());
    // ruleid: debug-output-left-in-code
    phpinfo();
    // ruleid: debug-output-left-in-code
    ini_set('display_errors', '1');
    if (defined('WP_DEBUG') && WP_DEBUG) {
        // ok: debug-output-left-in-code
        var_dump($response);
    }
    if (defined('WP_CLI') && WP_CLI) {
        // ok: debug-output-left-in-code
        print_r($result);
    }
    if ('local' === wp_get_environment_type()) {
        // ok: debug-output-left-in-code
        var_dump($payload);
    }
    if (app()->environment('local')) {
        // ok: debug-output-left-in-code
        dump($query);
    }
    if (App::environment(['local', 'testing'])) {
        // ok: debug-output-left-in-code
        dump($query);
    }
    if (app()->isLocal()) {
        // ok: debug-output-left-in-code
        dd($payload);
    }
    if (\\Illuminate\\Support\\Facades\\App::isLocal()) {
        // ok: debug-output-left-in-code
        var_dump($payload);
    }
    if (app()->runningUnitTests()) {
        // ok: debug-output-left-in-code
        print_r($rows);
    }
    if (config('app.debug')) {
        // ok: debug-output-left-in-code
        dump($sql);
    }
    if (wp_get_environment_type() !== 'production') {
        // ok: debug-output-left-in-code
        var_dump($payload);
    }
    if (config('app.name')) {
        // ruleid: debug-output-left-in-code
        dump($sql);
    }
    // ok: debug-output-left-in-code
    error_log(print_r($x, true));
    // ok: debug-output-left-in-code
    $export = var_export($config, true);
    // ok: debug-output-left-in-code
    ini_set('display_errors', '0');
}
function dd($x) {
    // ok: debug-output-left-in-code
    var_dump($x);
    die;
}
""", conf="HIGH", impact="LOW")

add(CAT, "exception-details-exposed", "INFO",
    "An exception message/trace is sent back to the client (JSON error, WP_Error, wp_die, echo). Upstream "
    "API exceptions often contain internal URLs, request bodies, tokens or personal data. Log the details "
    "server-side and return a generic message.",
    {"patterns": [
        {"pattern-inside": "try { ... } catch ($T $E) { ... }"},
        EITHER(
            "wp_send_json_error(<... $E->$M() ...>, ...)",
            "wp_send_json(<... $E->$M() ...>, ...)",
            "wp_die(<... $E->$M() ...>, ...)",
            "echo <... $E->$M() ...>;",
            "printf(<... $E->$M() ...>, ...)",
            "new WP_Error($C, <... $E->$M() ...>, ...)",
            "new WP_REST_Response(<... $E->$M() ...>, ...)",
            "response()->json(<... $E->$M() ...>, ...)",
            "abort($S, <... $E->$M() ...>)",
        ),
        R("$M", r"^(getMessage|getTraceAsString|getTrace|getFile|getLine|__toString|getResponse)$"),
        # Handlers that only run for users with a capability (admin-facing detail).
        {"pattern-not-inside": "function $FN(...) { ... <... current_user_can(...) ...>; ... }"},
    ]},
    "EXC", "CWE-209: Generation of Error Message Containing Sensitive Information",
    """<?php
try {
    $client->send($request);
} catch (\\Exception $e) {
    // ruleid: exception-details-exposed
    wp_send_json_error(['message' => $e->getMessage()]);
}
try {
    $zaak = $this->zgw->createZaak($data);
} catch (\\Throwable $e) {
    // ruleid: exception-details-exposed
    return new WP_Error('zaak_failed', $e->getMessage(), ['status' => 500]);
}
try {
    $this->sync();
} catch (\\Exception $e) {
    // ruleid: exception-details-exposed
    wp_die('Import failed: ' . $e->getTraceAsString());
}
try {
    $result = Http::post($endpoint, $payload)->throw();
} catch (RequestException $e) {
    // ruleid: exception-details-exposed
    return response()->json(['error' => $e->getMessage()], 502);
}
try {
    $client->send($request);
} catch (\\Exception $e) {
    error_log($e->getMessage());
    // ok: exception-details-exposed
    wp_send_json_error(['message' => __('Something went wrong', 'x')]);
}
try {
    $client->send($request);
} catch (\\Exception $e) {
    // ok: exception-details-exposed
    wp_send_json_error(['code' => $e->getCode()], 500);
}
function retry() {
    if (! current_user_can('edit_transactions')) { wp_die(); }
    try { run(); } catch (\\Exception $e) {
        // ok: exception-details-exposed
        wp_send_json_error(['message' => $e->getMessage()]);
    }
}
""", sub="audit", conf="MEDIUM", impact="LOW")

add(CAT, "cors-misconfiguration", "WARNING",
    "CORS allows any origin ('*') or reflects the request's Origin header without an allow-list check. "
    "Combined with credentials, any website can read authenticated responses. Echo back only origins "
    "from a fixed allow-list, and never combine '*' with credentials.",
    {"pattern-either": [
        PS(P("header($H, ...)"), R("$H", r"""(?is)^['"]\s*access-control-allow-origin\s*:\s*\*.*""")),
        PS(P("header($H, ...)"), R("$H", r"""(?is).*access-control-allow-origin.*(HTTP_ORIGIN|get_http_origin|\$origin|\$_SERVER).*"""),
           {"pattern-not-inside": "if (<... in_array(...) ...>) { ... }"},
           {"pattern-not-inside": "if (<... preg_match(...) ...>) { ... }"},
           {"pattern-not-inside": "if (<... is_allowed_http_origin(...) ...>) { ... }"}),
        PS(P("$R->$M($K, $V, ...)"), R("$M", r"^(header|set|withHeader)$"),
           R("$K", r"""(?i)^['"]access-control-allow-origin['"]$"""),
           R("$V", r"""(?is)^(['"]\*['"]|.*(HTTP_ORIGIN|get_http_origin|header\(\s*['"]origin).*)$""")),
        P("[..., 'allowed_origins' => ['*'], ..., 'supports_credentials' => true, ...]"),
    ]},
    "A05", "CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
    """<?php
// ruleid: cors-misconfiguration
header('Access-Control-Allow-Origin: *');
// ruleid: cors-misconfiguration
header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
// ruleid: cors-misconfiguration
header('Access-Control-Allow-Origin: ' . get_http_origin());
// ruleid: cors-misconfiguration
$response->header('Access-Control-Allow-Origin', '*');
// ruleid: cors-misconfiguration
$response->headers->set('Access-Control-Allow-Origin', $request->header('Origin'));
// ruleid: cors-misconfiguration
return [
    'paths' => ['api/*'],
    'allowed_origins' => ['*'],
    'supports_credentials' => true,
];
if (in_array($origin, $allowed, true)) {
    // ok: cors-misconfiguration
    header('Access-Control-Allow-Origin: ' . $origin);
}
if (preg_match('#^https://([a-z0-9-]+\\.)?example\\.nl$#', $origin)) {
    // ok: cors-misconfiguration
    header('Access-Control-Allow-Origin: ' . $origin);
}
if (is_allowed_http_origin($origin)) {
    // ok: cors-misconfiguration
    header('Access-Control-Allow-Origin: ' . $origin);
}
// ok: cors-misconfiguration
header('Access-Control-Allow-Origin: https://www.example.nl');
// ok: cors-misconfiguration
$response->headers->set('Access-Control-Allow-Origin', config('app.frontend_url'));
""")

COOKIE = r"^(setcookie|setrawcookie)$"
add(CAT, "cookie-missing-security-flags", "WARNING",
    "Cookie set without HttpOnly or Secure, or (options-array form) without SameSite. Session and "
    "identity cookies (DigiD/eHerkenning state, SSO tokens, form state) then become readable by any XSS, "
    "sent over plain HTTP, or sent along with cross-site requests (CSRF). Use the options-array form: "
    "['secure' => true, 'httponly' => true, 'samesite' => 'Lax']; only that form can set SameSite. The "
    "7-argument positional form is accepted when both secure and httponly are true, but then relies on "
    "the browser's default SameSite.",
    {"patterns": [
        EITHER(
            PS(EITHER("$F($N, $V)", "$F($N, $V, $E)", "$F($N, $V, $E, $P)", "$F($N, $V, $E, $P, $D)", "$F($N, $V, $E, $P, $D, $S)"),
               R("$F", COOKIE), {"pattern-not": "$F($N, $V, [...])"}),
            PS(P("$F($N, $V, $E, $P, $D, $S, $H)"), R("$F", COOKIE), R("$S", FALSY)),
            PS(P("$F($N, $V, $E, $P, $D, $S, $H)"), R("$F", COOKIE), R("$H", FALSY)),
            PS(P("$F($N, $V, [...])"), R("$F", COOKIE), {"pattern-not": "$F($N, $V, [..., 'httponly' => true, ...])"}),
            PS(P("$F($N, $V, [...])"), R("$F", COOKIE), {"pattern-not": "$F($N, $V, [..., 'secure' => $SEC, ...])"}),
            PS(P("$F($N, $V, [...])"), R("$F", COOKIE), {"pattern-not": "$F($N, $V, [..., 'samesite' => $SS, ...])"}),
            PS(P("session_set_cookie_params([...])"), {"pattern-not": "session_set_cookie_params([..., 'samesite' => $SS, ...])"}),
            PS(P("ini_set($K, $V)"), R("$K", r"""^['"]session\.cookie_(httponly|secure)['"]$"""), R("$V", FALSY)),
        ),
        {"pattern-not": "$F($N, '', ...)"},
        {"pattern-not": "$F($N, null, ...)"},
        {"pattern-not": "$F($N, $V, time() - $X, ...)"},
    ]},
    "A05", "CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag",
    """<?php
// ruleid: cookie-missing-security-flags
setcookie('owc_resume', $token, time() + 3600, '/');
// ruleid: cookie-missing-security-flags
setcookie('owc_lang', $lang);
// ruleid: cookie-missing-security-flags
setcookie('owc_sso', $token, time() + 3600, COOKIEPATH, COOKIE_DOMAIN, false, true);
// ruleid: cookie-missing-security-flags
setcookie('owc_sso', $token, time() + 3600, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), false);
// ruleid: cookie-missing-security-flags
setcookie('owc_state', $state, ['expires' => time() + 600, 'path' => '/', 'secure' => true, 'httponly' => true]);
// ruleid: cookie-missing-security-flags
setcookie('owc_state', $state, ['expires' => time() + 600, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax']);
// ruleid: cookie-missing-security-flags
setrawcookie('owc_state', $state, ['expires' => time() + 600, 'secure' => true, 'samesite' => 'Lax']);
// ruleid: cookie-missing-security-flags
session_set_cookie_params(['lifetime' => 0, 'secure' => true, 'httponly' => true]);
// ruleid: cookie-missing-security-flags
ini_set('session.cookie_httponly', '0');
// ok: cookie-missing-security-flags
setcookie('owc_state', $state, ['expires' => time() + 600, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
// ok: cookie-missing-security-flags
setcookie('owc_state', $state, ['expires' => 0, 'secure' => is_ssl(), 'httponly' => true, 'samesite' => 'Strict']);
// ok: cookie-missing-security-flags
setcookie('owc_sso', $token, time() + 3600, COOKIEPATH, COOKIE_DOMAIN, true, true);
// ok: cookie-missing-security-flags
session_set_cookie_params(['lifetime' => 0, 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
// ok: cookie-missing-security-flags
ini_set('session.cookie_secure', '1');
// ok: cookie-missing-security-flags
setcookie('owc_state', '', time() - 3600, '/');
// ok: cookie-missing-security-flags
setcookie('owc_state', null);
""", conf="HIGH", impact="MEDIUM")

add(CAT, "wp-security-hardening-weakened", "WARNING",
    "A WordPress security control is relaxed: file editing/mods enabled, unfiltered HTML/uploads "
    "allowed, kses filters removed, or a high-risk capability (unfiltered_html, plugin install, user "
    "management) granted. These turn an editor account, or a single XSS, into full site compromise. "
    "Keep the defaults and grant such capabilities only to administrators.",
    {"pattern-either": [
        PS(P("define($K, $V)"), R("$K", r"""^['"](DISALLOW_FILE_EDIT|DISALLOW_FILE_MODS|DISALLOW_UNFILTERED_HTML|FORCE_SSL_ADMIN)['"]$"""), R("$V", FALSY)),
        P("kses_remove_filters()"),
        PS(P("remove_filter($H, $F, ...)"), R("$F", r"""^['"](wp_filter_kses|wp_filter_post_kses|wp_kses_post|wp_filter_nohtml_kses|wp_kses_data)['"]$""")),
        P("return [..., 'unfiltered_html', ...];"),
        P("$C[] = 'unfiltered_html';"),
        PS(P("$A[$K] = $V;"), R("$K", r"""^['"]unfiltered_(html|upload)['"]$"""), R("$V", TRUTHY)),
        PS(P("$R->add_cap($C, ...)"), {"pattern-not": "get_role('administrator')->add_cap(...)"}, R("$C", r"""^['"](unfiltered_html|unfiltered_upload|edit_plugins|edit_themes|install_plugins|activate_plugins|update_plugins|promote_users|edit_users|create_users|delete_users)['"]$""")),
    ]},
    "A05", "CWE-269: Improper Privilege Management",
    """<?php
add_filter('map_meta_cap', function ($caps, $cap) {
    if ($cap === 'unfiltered_html') {
        // ruleid: wp-security-hardening-weakened
        return ['unfiltered_html'];
    }
    return $caps;
}, 10, 2);
add_filter('user_has_cap', function ($allcaps) {
    // ruleid: wp-security-hardening-weakened
    $allcaps['unfiltered_upload'] = true;
    // ok: wp-security-hardening-weakened
    $allcaps['unfiltered_html'] = false;
    return $allcaps;
});
// ruleid: wp-security-hardening-weakened
get_role('editor')->add_cap('unfiltered_html');
// ruleid: wp-security-hardening-weakened
$role->add_cap('promote_users');
// ruleid: wp-security-hardening-weakened
define('DISALLOW_FILE_EDIT', false);
// ruleid: wp-security-hardening-weakened
define('FORCE_SSL_ADMIN', 0);
// ruleid: wp-security-hardening-weakened
kses_remove_filters();
// ruleid: wp-security-hardening-weakened
remove_filter('content_save_pre', 'wp_filter_post_kses');
// ok: wp-security-hardening-weakened
define('DISALLOW_FILE_EDIT', true);
// ok: wp-security-hardening-weakened
get_role('editor')->add_cap('edit_others_posts');
// ok: wp-security-hardening-weakened
get_role('administrator')->add_cap('unfiltered_upload');
// ok: wp-security-hardening-weakened
remove_filter('the_content', 'wpautop');
""")

DANGER_TAGS = r"""^['"](script|iframe|object|embed|base|on[a-z]+|srcdoc|formaction)['"]$"""
add(CAT, "wp-kses-allows-dangerous-html", "WARNING",
    "The kses allow-list is extended with script-capable elements/attributes (script, iframe, object, "
    "embed, base, on* handlers, srcdoc). If this filter ignores its $context, it also applies to "
    "comments, user bios and contributor posts, so low-privileged users can inject active content. "
    "Restrict to the specific context and validate iframe src against an allow-list.",
    {"pattern-either": [
        PS(P("$A[$K] = $V"), R("$A", r"(?i)^\$\w*(allowed|kses|tags)\w*(\[[^\]]*\])*$"), R("$K", DANGER_TAGS)),
        PS(P("[..., $K => $V, ...]"), R("$K", DANGER_TAGS),
           EITHER({"pattern-inside": "wp_kses($X, $T, ...)"},
                  {"pattern-inside": "add_filter('wp_kses_allowed_html', ...)"},
                  PS({"pattern-inside": "$A = [...];"}, R("$A", r"(?i)^\$\w*(allowed|kses|tags)\w*$"))),
           {"focus-metavariable": "$K"}),
    ]},
    "A05", "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    """<?php
add_filter('wp_kses_allowed_html', function ($tags) {
    // ruleid: wp-kses-allows-dangerous-html
    $tags['iframe'] = ['src' => true, 'style' => true, 'allowfullscreen' => true];
    return $tags;
});
// ruleid: wp-kses-allows-dangerous-html
$allowed_html['a']['onclick'] = true;
$allowed = [
    'p' => ['class' => true],
    // ruleid: wp-kses-allows-dangerous-html
    'script' => ['src' => true],
];
echo wp_kses($embed, [
    // ruleid: wp-kses-allows-dangerous-html
    'iframe' => ['src' => true, 'width' => true, 'height' => true],
]);
// ok: wp-kses-allows-dangerous-html
$allowed_tags['p'] = ['class' => true];
// ok: wp-kses-allows-dangerous-html
echo wp_kses($html, ['a' => ['href' => true, 'title' => true], 'strong' => []]);
// ok: wp-kses-allows-dangerous-html
$assets = ['script' => 'build/index.js', 'style' => 'build/style.css'];
""")

add(CAT, "wp-debug-defined-check-used-as-boolean", "INFO",
    "defined('WP_DEBUG') is true on virtually every site: wp-config.php defines WP_DEBUG, usually as "
    "false. Code meant to run only in (or outside) debug mode therefore runs (or is skipped) everywhere. "
    "Use defined('WP_DEBUG') && WP_DEBUG.",
    {"patterns": [
        EITHER(
            "if (defined('WP_DEBUG')) { ... }",
            "if (!defined('WP_DEBUG')) { ... }",
            "defined('WP_DEBUG') ? $A : $B",
        ),
        # wp-config.php style fallback: if (!defined('WP_DEBUG')) { define('WP_DEBUG', false); }
        {"pattern-not": "if (!defined('WP_DEBUG')) { ... define('WP_DEBUG', ...); ... }"},
    ]},
    "A05", "CWE-480: Use of Incorrect Operator",
    """<?php
// ruleid: wp-debug-defined-check-used-as-boolean
if (defined('WP_DEBUG')) { return; }
// ruleid: wp-debug-defined-check-used-as-boolean
if (!defined('WP_DEBUG')) { add_action('wp_footer', 'render_tracking'); }
// ruleid: wp-debug-defined-check-used-as-boolean
$suffix = defined('WP_DEBUG') ? '' : '.min';
// ok: wp-debug-defined-check-used-as-boolean
if (defined('WP_DEBUG') && WP_DEBUG) { return; }
// ok: wp-debug-defined-check-used-as-boolean
if (!defined('WP_DEBUG')) { define('WP_DEBUG', false); }
// ok: wp-debug-defined-check-used-as-boolean
$suffix = defined('SCRIPT_DEBUG') && SCRIPT_DEBUG ? '' : '.min';
""", conf="HIGH", impact="LOW")

add(CAT, "laravel-app-debug-enabled", "WARNING",
    "Laravel debug mode defaults to on. With APP_DEBUG=true, exception pages show the stack trace, "
    "environment variables (DB passwords, APP_KEY, API keys) and request data. Default to false: "
    "env('APP_DEBUG', false).",
    {"pattern-either": [
        P("env('APP_DEBUG', true)"),
        # Only a top-level `return [...]` (a config/*.php file), not arrays returned from functions or
        # methods such as Guzzle request options.
        PS(P("[..., 'debug' => $V, ...]"), R("$V", r"^(true|TRUE)$"), {"pattern-inside": "return [...];"},
           {"pattern-not-inside": "function $FN(...) { ... }"},
           {"pattern-not-inside": "function (...) { ... }"},
           {"pattern-not-inside": "fn(...) => $X"},
           {"pattern-not-inside": "class $CLS { ... }"},
           {"focus-metavariable": "$V"}),
    ]},
    "A05", "CWE-489: Active Debug Code",
    """<?php
return [
    // ruleid: laravel-app-debug-enabled
    'debug' => env('APP_DEBUG', true),
    'name' => env('APP_NAME', 'Laravel'),
];
return [
    // ruleid: laravel-app-debug-enabled
    'debug' => true,
];
function debug_config() {
    return [
        // ok: laravel-app-debug-enabled
        'debug' => true,
    ];
}
function safe_config() {
    return [
        // ok: laravel-app-debug-enabled
        'debug' => env('APP_DEBUG', false),
        // ok: laravel-app-debug-enabled
        'trace' => (bool) env('APP_DEBUG'),
    ];
}
function http_options() {
    // ok: laravel-app-debug-enabled
    $options = ['debug' => true];
    return $options;
}
class GuzzleClient {
    protected function requestOptions(): array {
        return [
            'timeout' => 10,
            // ok: laravel-app-debug-enabled
            'debug' => true,
        ];
    }
}
""", conf="HIGH")

# =========================================================================== #
CAT = "a09-logging-monitoring-failures"

# Secret words count only when the name ENDS in them ($accessToken, 'refresh_token', ->api_token), so
# $tokenCount, $token_expires and 'token_type' are not reported. Personal identifiers (BSN, KVK, RSIN,
# IBAN) count anywhere in the name ($bsnNummer, $kvk_number, $userBsn).
_SECRET_END = r"""s?(?!\w)"""
_ID = r"""(bsn|kvk|rsin|burgerservicenummer|iban)\w*"""
_SECRET = r"""(passw(or)?d(_?hash)?|pwd|secret|token|api_?key|authorization|bearer|cookie|private_?key|nameid)""" + _SECRET_END
SENS_LOG = (r"""(?is).*(\$\w*?(""" + _ID + "|" + _SECRET + r""")|"""
            r"""\[\s*['"]\w*?(""" + _ID + r"""|(passw(or)?d|secret|token|authorization|api_?key|nameid)s?)['"]\s*\]|"""
            r"""['"]\w*?(""" + _ID + r"""|(passw(or)?d|secret|token|authorization|api_?key|nameid|headers|arguments)s?)['"]\s*=>|"""
            r"""->\w*?(""" + _ID + "|" + _SECRET + r""")|"""
            r"""\$_(POST|REQUEST|COOKIE|SERVER|GET)\b|get_params\(\)|get_json_params\(\)|get_body\(\)|->all\(\)|getBody\(\)|wp_remote_retrieve_body|REQUEST_URI|getHeaders\(\)|compact\().*""")
add(CAT, "sensitive-data-logged", "WARNING",
    "Sensitive data is written to a log: BSN/KVK, passwords, tokens/Authorization headers, API keys, "
    "cookies, whole request/response bodies or REQUEST_URI (which may contain a BSN). Logs are copied, "
    "shipped to third parties (Teams/Sentry webhooks) and kept long, which violates data minimisation "
    "(AVG/GDPR). Log identifiers and outcomes, and redact secrets and personal data.",
    {"patterns": [
        EITHER(
            PS(P("$F($...ARGS)"), R("$F", r"^\\?(error_log|trigger_error|wp_trigger_error|write_log|logger|debug_log|\w+_log|log_\w+)$")),
            PS(P("$L->$M($...ARGS)"), R("$L", r"(?is).*(log|teams|monolog|sentry|channel).*"),
               R("$M", r"^(debug|info|notice|warning|warn|error|critical|alert|emergency|log|addRecord|write|\$\w+)$")),
            PS(P("Log::$M($...ARGS)"), R("$M", r"^(debug|info|notice|warning|error|critical|alert|emergency|log)$")),
        ),
        R("$...ARGS", SENS_LOG),
    ]},
    "A09", "CWE-532: Insertion of Sensitive Information into Log File",
    """<?php
// ruleid: sensitive-data-logged
error_log('DigiD login for ' . $bsn);
// ruleid: sensitive-data-logged
error_log('Aanvraag voor ' . $bsnNummer);
// ruleid: sensitive-data-logged
Log::info('Lookup', ['kvk_number' => $kvk]);
// ruleid: sensitive-data-logged
error_log('Hash: ' . $user->password_hash);
// ruleid: sensitive-data-logged
$this->logger->error('Request failed', ['headers' => $args['headers'], 'body' => $body]);
// ruleid: sensitive-data-logged
error_log(print_r($_POST, true));
// ruleid: sensitive-data-logged
resolve('teams')->$method('DataB', ['URI' => $_SERVER['REQUEST_URI'] ?? '']);
// ruleid: sensitive-data-logged
$this->plugin->getContainer()->get('message.logger')->debug($url, compact('arguments', 'response'));
// ruleid: sensitive-data-logged
Log::info('Form submitted', $request->all());
// ruleid: sensitive-data-logged
Log::debug('ZGW response', ['body' => wp_remote_retrieve_body($response)]);
// ruleid: sensitive-data-logged
trigger_error('Token refresh failed for ' . $accessToken, E_USER_WARNING);
// ruleid: sensitive-data-logged
$logger->warning('Login attempt', ['password' => $password]);
// ok: sensitive-data-logged
$this->logger->error('Request failed', ['status' => $code, 'zaak' => $zaakId]);
// ok: sensitive-data-logged
Log::info('User logged in', ['user_id' => $user->id]);
// ok: sensitive-data-logged
error_log('Sync finished: ' . $count . ' items');
// ok: sensitive-data-logged
$cache->set('token', $token);
// ok: sensitive-data-logged
error_log('Issued tokens: ' . $tokenCount);
// ok: sensitive-data-logged
Log::info('Token refreshed', ['token_expires' => $token_expires, 'type' => $tokenType]);
// ok: sensitive-data-logged
$logger->info('Token state', ['expires' => $this->tokenExpiresAt]);
// ruleid: sensitive-data-logged
Log::debug('OAuth', ['access_token' => $tok]);
// ruleid: sensitive-data-logged
error_log('Refresh: ' . $refresh_token);
// ruleid: sensitive-data-logged
$logger->info('Auth', ['key' => $this->api_token]);
// ruleid: sensitive-data-logged
error_log('Secret ' . $data['client_secret']);
""")

WEBROOT = (r"(?s).*(ABSPATH|WP_CONTENT_DIR|WP_PLUGIN_DIR|WPMU_PLUGIN_DIR|wp_upload_dir|plugin_dir_path|__DIR__|"
           r"dirname\(\s*__FILE__|get_template_directory|get_stylesheet_directory|public_path|DOCUMENT_ROOT).*")
add(CAT, "log-file-in-web-root", "WARNING",
    "A log file is written under the web root (ABSPATH, dirname(ABSPATH) on Bedrock, wp-content, a "
    "plugin directory, uploads). Anyone who guesses the file name can download it, with all the tokens "
    "and personal data it contains. Write logs outside the document root, or deny access in the web "
    "server config.",
    {"pattern-either": [
        PS(P("new $H($P, ...)"), R("$H", r"^\\?(\w+\\)*(StreamHandler|RotatingFileHandler)$"), R("$P", WEBROOT)),
        {"pattern-regex": r"(?s)new\s+\\?(?:[\w\\]+\\)?(?:StreamHandler|RotatingFileHandler)\s*\((?:(?!\)\s*[;)]).){0,300}?\b(ABSPATH|WP_CONTENT_DIR|WP_PLUGIN_DIR|wp_upload_dir|plugin_dir_path|__DIR__)"},
        PS(P("error_log($M, 3, $P, ...)"), R("$P", WEBROOT)),
        PS(P("ini_set('error_log', $P)"), R("$P", WEBROOT)),
        PS(P("file_put_contents($P, $D, $FL, ...)"), R("$FL", r"(?s).*FILE_APPEND.*"), R("$P", WEBROOT),
           R("$P", r"(?is).*(log|debug|trace|messages).*")),
        PS(P("fopen($P, $MODE)"), R("$MODE", r"""^['"]a\+?b?['"]$"""), R("$P", WEBROOT)),
    ]},
    "A09", "CWE-532: Insertion of Sensitive Information into Log File",
    """<?php
// ruleid: log-file-in-web-root
$handler = new StreamHandler(dirname(ABSPATH) . '/owc-http-messages.json', Logger::DEBUG);
// ruleid: log-file-in-web-root
file_put_contents(WP_CONTENT_DIR . '/digid-debug.log', $line, FILE_APPEND);
// ruleid: log-file-in-web-root
$handler = (new \\Monolog\\Handler\\RotatingFileHandler(
    filename: sprintf('%s/gfdigid-log.json', dirname(ABSPATH)),
    maxFiles: 7,
));
// ruleid: log-file-in-web-root
error_log($message . PHP_EOL, 3, plugin_dir_path(__FILE__) . 'logs/error.log');
// ruleid: log-file-in-web-root
ini_set('error_log', WP_CONTENT_DIR . '/php-errors.log');
// ruleid: log-file-in-web-root
$fh = fopen(wp_upload_dir()['basedir'] . '/import.log', 'a');
// ok: log-file-in-web-root
$handler = new StreamHandler('php://stderr', Logger::DEBUG);
// ok: log-file-in-web-root
error_log($message, 3, '/var/log/owc/error.log');
// ok: log-file-in-web-root
error_log($message);
// ok: log-file-in-web-root
file_put_contents(wp_upload_dir()['basedir'] . '/export.csv', $row, FILE_APPEND);
// ok: log-file-in-web-root
file_put_contents(WP_CONTENT_DIR . '/cache/debug.json', $json);
// ok: log-file-in-web-root
$fh = fopen(__DIR__ . '/data/municipalities.csv', 'r');
""")

# =========================================================================== #
CAT = "a10-ssrf"

SSRF_FUNCS = (r"^(wp_remote_get|wp_remote_post|wp_remote_head|wp_remote_request|wp_remote_fopen|download_url|"
              r"curl_init|get_headers|fsockopen|pfsockopen|stream_socket_client|simplexml_load_file|getimagesize|exif_read_data)$")
VERBS = r"^(get|post|put|patch|delete|head|getAsync|postAsync|withUrl)$"


def ssrf_sinks(extra_funcs=""):
    funcs = SSRF_FUNCS if not extra_funcs else SSRF_FUNCS[:-2] + "|" + extra_funcs + ")$"
    return [
        PS(P("$F($U, ...)"), R("$F", funcs), {"focus-metavariable": "$U"}),
        FOCUS("curl_setopt($C, CURLOPT_URL, $U)", "$U"),
        FOCUS("curl_setopt_array($C, [..., CURLOPT_URL => $U, ...])", "$U"),
        PS(P("Http::$M($U, ...)"), R("$M", VERBS), {"focus-metavariable": "$U"}),
        PS(P("$H->$M($U, ...)"), R("$H", r"(?s)^Http::.*"), R("$M", VERBS), {"focus-metavariable": "$U"}),
        PS(P("$C->$M($U, ...)"), R("$C", r"(?i).*(client|guzzle|http)$"), R("$M", VERBS), {"focus-metavariable": "$U"}),
        PS(P("$C->$M($METHOD, $U, ...)"), R("$C", r"(?i).*(client|guzzle|http)$"), R("$M", r"^(request|requestAsync)$"), {"focus-metavariable": "$U"}),
        FOCUS("new Client([..., 'base_uri' => $U, ...])", "$U"),
    ]


SAN_SSRF = SAN_NUM + [FN("wp_http_validate_url")]
add(CAT, "ssrf", "ERROR",
    "User input (request parameter, REST param, block/shortcode attribute) decides which URL the server "
    "fetches. Attackers can reach internal services (169.254.169.254, localhost admin ports, intranet "
    "APIs) and, when the response is returned or credentials are attached, read their data. Use "
    "wp_safe_remote_get()/wp_safe_remote_post(), which reject private/loopback hosts, and allow-list "
    "hosts.",
    {"mode": "taint",
     "options": TAINT_OPTIONS,
     "pattern-sources": SRC_WEB + SRC_ATTRIBUTES,
     "pattern-sanitizers": SAN_SSRF,
     "pattern-sinks": ssrf_sinks()},
    "A10", "CWE-918: Server-Side Request Forgery (SSRF)",
    """<?php
function test_connection() {
    // ruleid: ssrf
    $response = wp_remote_get($_POST['api_url'] . '/lists');
}
function render_list_posts($attributes) {
    $url = trailingslashit($attributes['baseUrl']) . 'wp-json/wp/v2/posts';
    // ruleid: ssrf
    $response = wp_remote_get($url);
    // ok: ssrf
    $response = wp_safe_remote_get($url);
}
function feed_shortcode($atts) {
    $atts = shortcode_atts(['feed' => ''], $atts);
    // ruleid: ssrf
    $ch = curl_init($atts['feed']);
}
function rest_preview(WP_REST_Request $request) {
    $ch = curl_init();
    // ruleid: ssrf
    curl_setopt($ch, CURLOPT_URL, $request->get_param('url'));
    // ok: ssrf
    $res = wp_remote_get('https://api.example.nl/items/' . absint($request->get_param('id')));
    $url = wp_http_validate_url($request->get_param('url'));
    // ok: ssrf
    $res = wp_remote_get($url);
}
class Proxy {
    public function fetch(Request $request) {
        // ruleid: ssrf
        return $this->client->get($request->input('url'));
    }
    public function webhook(Request $request) {
        // ruleid: ssrf
        return Http::withToken($this->token)->post($request->input('callback'), ['ok' => true]);
    }
    public function guzzle(Request $request) {
        // ruleid: ssrf
        return $this->httpClient->request('GET', $request->query('target'));
    }
    public function fixed(Request $request) {
        // ok: ssrf
        return Http::get('https://api.example.nl/zaken', ['q' => $request->query('q')]);
    }
}
""", conf="HIGH", impact="HIGH",
    refs=["https://developer.wordpress.org/reference/functions/wp_safe_remote_get/"])

add(CAT, "ssrf-from-stored-url", "INFO",
    "A URL stored in post meta / ACF field / Gravity Forms entry, which contributors or form submitters "
    "can write, is fetched with a non-safe HTTP function. That is a stored SSRF into internal networks. "
    "Use wp_safe_remote_*() and allow-list hosts and schemes (no file://, php://).",
    {"mode": "taint",
     "options": TAINT_OPTIONS,
     "pattern-sources": [
         FN("get_post_meta", "get_field", "get_post_custom", "carbon_get_post_meta", "rwmb_meta", "get_term_meta", "get_user_meta"),
         P("rgar($E, ...)"),
         PS(P("$E[$K]"), R("$E", r"^\$entry$")),
     ],
     # get_attached_file() returns a local path under uploads, not a URL.
     "pattern-sanitizers": SAN_SSRF + [FN("get_attached_file", "wp_get_original_image_path")],
     "pattern-sinks": ssrf_sinks("file_get_contents|fopen")},
    "A10", "CWE-918: Server-Side Request Forgery (SSRF)",
    """<?php
function live_layer($post_id) {
    $url = get_post_meta($post_id, 'datalayer_url', true);
    // ruleid: ssrf-from-stored-url
    $res = wp_remote_get($url);
    $doc = rgar($entry, '12');
    // ruleid: ssrf-from-stored-url
    $content = file_get_contents($doc);
    // ruleid: ssrf-from-stored-url
    $tmp = download_url($entry['5']);
    // ruleid: ssrf-from-stored-url
    $ch = curl_init(get_field('feed_url', $post_id));
    // ok: ssrf-from-stored-url
    $res = wp_safe_remote_get($url);
    $file = get_attached_file(get_post_meta($post_id, 'datalayer_file_id', true));
    // ok: ssrf-from-stored-url
    $data = file_get_contents($file);
    // ok: ssrf-from-stored-url
    $res = wp_remote_get('https://api.example.nl/layers/' . absint(get_post_meta($post_id, 'layer_id', true)));
    // ok: ssrf-from-stored-url
    $res = wp_remote_get(get_option('owc_api_base_url'));
}
""", sub="audit", conf="MEDIUM", impact="MEDIUM", likelihood="LOW")
