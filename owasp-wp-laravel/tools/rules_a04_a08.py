from common import *

RULES, add = collector()

FALSY = r"""^(false|FALSE|0|'0'|"0")$"""
TRUTHY = r"""^(true|TRUE|1|'1'|"1")$"""

# =========================================================================== #
CAT = "a04-insecure-design"

add(CAT, "file-upload-client-mime-trusted", "WARNING",
    "The upload's MIME type/extension is taken from what the client sent ($_FILES[...]['type'], "
    "getClientMimeType(), getClientOriginalExtension()). Attackers set these freely. Validate with "
    "wp_check_filetype_and_ext() / finfo on the file contents, and use the 'mimes' validation rule in "
    "Laravel.",
    {"mode": "taint",
     "options": INTRAFILE,
     "pattern-sources": [P("$_FILES"), P("$R->file(...)"), P("$R->allFiles()"), P("$R->get_file_params()")],
     "pattern-sinks": [
         FOCUS("$F['type']", "$F"),
         PS(P("$F->$M()"), R("$M", r"^(getClientMimeType|getClientOriginalExtension)$"), {"focus-metavariable": "$F"}),
     ]},
    "A04", "CWE-434: Unrestricted Upload of File with Dangerous Type",
    """<?php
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
""")

add(CAT, "wp-upload-type-check-disabled", "ERROR",
    "Upload file-type checking is switched off ('test_type' => false or ALLOW_UNFILTERED_UPLOADS). Any "
    "file type, including .php/.phtml/.svg/.html, can be stored in the uploads directory and served "
    "from the site's origin.",
    {"pattern-either": [
        PS(EITHER(
               # Literal overrides passed straight to an upload handler.
               {"pattern-inside": "$H(..., [..., 'test_type' => $V, ...], ...)"},
               # Overrides array assigned to a variable that is later passed to an upload handler.
               {"pattern-inside": "$O = [..., 'test_type' => $V, ...];\n...\n$H(..., $O, ...);"},
               {"pattern-inside": "$O['test_type'] = $V;\n...\n$H(..., $O, ...);"},
           ),
           R("$H", r"^\\?_?(wp_handle_upload|wp_handle_sideload|media_handle_upload|media_handle_sideload)$"),
           P("$V"), R("$V", FALSY), {"focus-metavariable": "$V"}),
        # The usual variable names for upload overrides, wherever they are used.
        PS(EITHER("$O = [..., 'test_type' => $V, ...];", "$O['test_type'] = $V;"),
           R("$O", r"(?i)^\$(upload_)?overrides?$"), R("$V", FALSY), {"focus-metavariable": "$V"}),
        PS(P("define('ALLOW_UNFILTERED_UPLOADS', $V)"), R("$V", TRUTHY)),
    ]},
    "A04", "CWE-434: Unrestricted Upload of File with Dangerous Type",
    """<?php
// ruleid: wp-upload-type-check-disabled
$moved = wp_handle_upload($_FILES['file'], ['test_form' => false, 'test_type' => false]);
// ok: wp-upload-type-check-disabled
$moved = wp_handle_upload($_FILES['file'], ['test_form' => false, 'mimes' => ['pdf' => 'application/pdf']]);
// ok: wp-upload-type-check-disabled
$moved = wp_handle_sideload($file, ['test_form' => false, 'test_type' => true]);
// ruleid: wp-upload-type-check-disabled
$overrides = array('test_form' => false, 'test_type' => 0);
// ruleid: wp-upload-type-check-disabled
$upload_overrides['test_type'] = false;
// ok: wp-upload-type-check-disabled
$args = ['test_form' => false, 'test_type' => false];
// ruleid: wp-upload-type-check-disabled
$id = media_handle_upload('file', 0, [], array('test_form' => false, 'test_type' => false));
function sideload_it($tmp) {
    // ruleid: wp-upload-type-check-disabled
    $opts = ['test_form' => false, 'test_type' => false];
    return wp_handle_sideload($tmp, $opts);
}
// ok: wp-upload-type-check-disabled
$validator = ['field' => 'email', 'test_type' => false];
// ok: wp-upload-type-check-disabled
register_setting('x', 'y', ['test_type' => false]);
// ruleid: wp-upload-type-check-disabled
define('ALLOW_UNFILTERED_UPLOADS', true);
// ok: wp-upload-type-check-disabled
define('ALLOW_UNFILTERED_UPLOADS', false);
""", conf="HIGH", impact="HIGH")

CHECK_FILETYPE = {"pattern-not-inside": {"patterns": [
    EITHER({"pattern-inside": "function $FN(...) { ... <... $CHK(...) ...>; ... }"},
           {"pattern-inside": "function $FN(...) { ... <... $O->$CHK(...) ...>; ... }"}),
    R("$CHK", r"^\\?(wp_check_filetype|wp_check_filetype_and_ext|finfo_file|finfo_buffer|mime_content_type|getimagesize|getimagesizefromstring|exif_imagetype|wp_get_image_mime|wp_handle_upload|wp_handle_sideload|media_handle_upload|media_handle_sideload|validate\w*|check\w*[tT]ype\w*)$"),
]}}
add(CAT, "file-write-without-type-validation", "WARNING",
    "An uploaded or base64-supplied file is written to disk, and the function never validates the real "
    "file type. WordPress's own checks (wp_handle_upload/wp_check_filetype_and_ext) are bypassed, so "
    "SVG/HTML (stored XSS) or PHP files can land in a web-served directory. Validate type and extension "
    "against an allow-list, or use media_handle_sideload().",
    {"patterns": [
        EITHER("move_uploaded_file($T, $D)",
               "file_put_contents($P, <... base64_decode(...) ...>, ...)",
               "$FS->put_contents($P, <... base64_decode(...) ...>, ...)",
               "$X = base64_decode(...);\n...\nfile_put_contents($P, $X, ...);",
               "$X = base64_decode(...);\n...\n$FS->put_contents($P, $X, ...);"),
        CHECK_FILETYPE,
    ]},
    "A04", "CWE-434: Unrestricted Upload of File with Dangerous Type",
    """<?php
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
""")

DANGER_EXT = r"""^['"](svgz?|svg\|svgz|html?|htm\|html|xhtml?|php\d?|phtml|phar|pht|shtml|js|mjs|swf|exe|sh|xml)['"]$"""
DANGER_MIME = (r"""^['"](image/svg\+xml|text/html|application/(x-)?(httpd-)?php[\w-]*|text/(x-)?php|text/javascript|"""
               r"""application/(x-)?javascript|application/x-shockwave-flash|application/xhtml\+xml|text/xml|application/xml)['"]$""")
add(CAT, "wp-upload-mimes-dangerous-types", "WARNING",
    "An active-content type (SVG, HTML, XHTML, XML, JS, PHP, SWF) is added to the allowed upload MIME "
    "types. Everyone with upload_files (authors, and contributors via some plugins) can then upload "
    "files that execute script on the site's origin. Sanitize SVGs (e.g. enshrined/svg-sanitize) or "
    "serve them from a separate domain.",
    {"pattern-either": [
        PS(P("$M[$K] = $V;"), R("$K", DANGER_EXT), R("$V", DANGER_MIME)),
        PS(P("[..., $K => $V, ...]"), R("$K", DANGER_EXT), R("$V", DANGER_MIME), {"focus-metavariable": "$V"}),
    ]},
    "A04", "CWE-434: Unrestricted Upload of File with Dangerous Type",
    """<?php
add_filter('upload_mimes', function ($mimes) {
    // ruleid: wp-upload-mimes-dangerous-types
    $mimes['svg'] = 'image/svg+xml';
    // ok: wp-upload-mimes-dangerous-types
    $mimes['webp'] = 'image/webp';
    // ok: wp-upload-mimes-dangerous-types
    unset($mimes['svg']);
    return $mimes;
});
function allow_extra_mimes($mimes) {
    return array_merge($mimes, [
        // ruleid: wp-upload-mimes-dangerous-types
        'svg|svgz' => 'image/svg+xml',
        // ruleid: wp-upload-mimes-dangerous-types
        'html' => 'text/html',
        // ok: wp-upload-mimes-dangerous-types
        'ics' => 'text/calendar',
    ]);
}
""", conf="HIGH")

add(CAT, "php-or-with-string-literal-always-true", "ERROR",
    "'$x == \"a\" || \"b\"' does not test $x against \"b\": a non-empty string literal is always true, so "
    "the whole condition is always true. When this guards validation or authentication (e.g. which IdPs "
    "are optional) the check is silently skipped. Write in_array($x, ['a', 'b'], true).",
    {"pattern-either": [
        PS(EITHER("$X == $A || $B", "$X === $A || $B"), R("$B", r"""^['"].+['"]$""")),
        PS(EITHER("$X != $A && $B", "$X !== $A && $B"), R("$B", r"""^['"].+['"]$""")),
    ]},
    "A04", "CWE-571: Expression is Always True",
    """<?php
// ruleid: php-or-with-string-literal-always-true
if ($idp == 'digid' || 'eherkenning') { return true; }
// ok: php-or-with-string-literal-always-true
if ($idp === 'digid' || $idp === 'eherkenning') { return true; }
// ruleid: php-or-with-string-literal-always-true
$optional = $loa === 'substantial' || "high";
// ruleid: php-or-with-string-literal-always-true
if ($role != 'administrator' && 'editor') { wp_die('Forbidden'); }
// ok: php-or-with-string-literal-always-true
if (in_array($idp, ['digid', 'eherkenning'], true)) { return true; }
// ok: php-or-with-string-literal-always-true
if ($idp === 'digid' || $allowFallback) { return true; }
""", conf="HIGH")

add(CAT, "gravity-pdf-public-access-enabled", "WARNING",
    "Gravity PDF 'public_access' is switched on. Anyone can then download every entry's PDF by "
    "iterating sequential entry IDs (BSN and other personal data), even if this is only meant to last "
    "for the duration of one request (a crash or concurrent request leaves it open). Generate the PDF "
    "server-side with GPDFAPI::create_pdf() instead of toggling access.",
    {"pattern-either": [
        P("[..., 'public_access' => 'Yes', ...]"),
        PS(P("$S['public_access'] = $V"), R("$V", r"""(?s).*['"]Yes['"].*""")),
    ]},
    "A04", "CWE-639: Authorization Bypass Through User-Controlled Key",
    """<?php
$settings = GPDFAPI::get_pdf($form_id, $pdf_id);
// ruleid: gravity-pdf-public-access-enabled
$settings['public_access'] = 'Yes';
GPDFAPI::update_pdf($form_id, $pdf_id, $settings);
// ruleid: gravity-pdf-public-access-enabled
$settings['public_access'] = 'enable' === $access ? 'Yes' : '';
// ruleid: gravity-pdf-public-access-enabled
GPDFAPI::update_pdf($form_id, $pdf_id, array_merge($settings, ['public_access' => 'Yes']));
// ok: gravity-pdf-public-access-enabled
$settings['public_access'] = 'No';
// ok: gravity-pdf-public-access-enabled
$pdf = GPDFAPI::create_pdf($entry_id, $pdf_id);
""", conf="HIGH", impact="HIGH")

# =========================================================================== #
CAT = "a06-vulnerable-components"

add(CAT, "wp-automatic-updates-disabled", "INFO",
    "Automatic (security) updates are disabled. This is fine only when a Composer/CI pipeline reliably "
    "ships WordPress core and plugin security releases within days; otherwise known-vulnerable versions "
    "stay live.",
    {"pattern-either": [
        P("add_filter('automatic_updater_disabled', '__return_true', ...)"),
        PS(P("add_filter($H, '__return_false', ...)"),
           R("$H", r"""^['"](auto_update_core|allow_minor_auto_core_updates|auto_update_plugin|auto_update_theme|auto_update_translation)['"]$""")),
        PS(P("define('AUTOMATIC_UPDATER_DISABLED', $V)"), R("$V", TRUTHY)),
        PS(P("define('WP_AUTO_UPDATE_CORE', $V)"), R("$V", FALSY)),
    ]},
    "A06", "CWE-1104: Use of Unmaintained Third Party Components",
    """<?php
// ruleid: wp-automatic-updates-disabled
add_filter('automatic_updater_disabled', '__return_true');
// ok: wp-automatic-updates-disabled
add_filter('auto_update_plugin', '__return_true');
// ruleid: wp-automatic-updates-disabled
add_filter('allow_minor_auto_core_updates', '__return_false');
// ruleid: wp-automatic-updates-disabled
add_filter('auto_update_plugin', '__return_false', 20);
// ruleid: wp-automatic-updates-disabled
define('AUTOMATIC_UPDATER_DISABLED', true);
// ok: wp-automatic-updates-disabled
define('AUTOMATIC_UPDATER_DISABLED', false);
// ruleid: wp-automatic-updates-disabled
define('WP_AUTO_UPDATE_CORE', false);
// ok: wp-automatic-updates-disabled
define('WP_AUTO_UPDATE_CORE', 'minor');
// ok: wp-automatic-updates-disabled
add_filter('auto_update_theme', '__return_false_for_child');
""", sub="audit", conf="HIGH", impact="LOW")

# Loaders that serve different code per request/version and cannot carry SRI; the vendor is the trust anchor.
NO_SRI_HOSTS = (
    r"""(?!(maps\.googleapis\.com|maps\.google\.com|www\.google\.com/recaptcha|www\.gstatic\.com/recaptcha|"""
    r"""www\.googletagmanager\.com|www\.google-analytics\.com|js\.stripe\.com|challenges\.cloudflare\.com|"""
    r"""connect\.facebook\.net|platform\.twitter\.com|www\.youtube\.com/iframe_api)/)"""
)
add(CAT, "third-party-script-without-integrity", "INFO",
    "A script is loaded from a third-party origin without Subresource Integrity. If that CDN or host is "
    "compromised, it runs arbitrary JavaScript in your users' sessions (supply-chain XSS). Self-host it "
    "via npm/Composer, or add integrity + crossorigin attributes (script_loader_tag filter).",
    {"pattern-either": [
        PS(P("$F($H, $U, ...)"), R("$F", r"^wp_(enqueue|register)_script$"),
           R("$U", r"""^['"](https?:)?//(?!localhost|127\.0\.0\.1)""" + NO_SRI_HOSTS + r""".*""")),
        {"pattern-regex": r"""<script\b(?![^>]*\bintegrity=)[^>]*\bsrc=\\?["'](https?:)?//(?!localhost)""" + NO_SRI_HOSTS},
    ]},
    "A06", "CWE-829: Inclusion of Functionality from Untrusted Control Sphere",
    """<?php
// ruleid: third-party-script-without-integrity
wp_enqueue_script('leaflet', 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.js', [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_script('gmaps', 'https://maps.googleapis.com/maps/api/js?key=' . $key, [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_script('app', plugins_url('dist/app.js', __FILE__), [], '1.0', true);
// ruleid: third-party-script-without-integrity
wp_register_script('swiper', '//cdn.jsdelivr.net/npm/swiper@11/swiper-bundle.min.js', [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_script('recaptcha', 'https://www.google.com/recaptcha/api.js?render=' . $siteKey, [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_script('dev', 'http://localhost:5173/resources/js/app.js', [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_style('leaflet', 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.css');
// ruleid: third-party-script-without-integrity
echo "<script src=\\"https://cdn.example.com/widget.js\\"></script>";
?>
<!-- ruleid: third-party-script-without-integrity -->
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<!-- ok: third-party-script-without-integrity -->
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js" integrity="sha256-abc" crossorigin=""></script>
""", sub="audit", conf="MEDIUM", impact="MEDIUM", likelihood="LOW")

# =========================================================================== #
CAT = "a07-authentication-failures"

add(CAT, "auth-identity-hardcoded", "ERROR",
    "An identity getter (BSN/KVK/user) returns a hard-coded value. Every visitor is treated as that "
    "person, typically a forgotten 'DELETE ME LATER' test shortcut. Remove it.",
    {"patterns": [
        {"pattern-inside": "function $F(...) { ... }"},
        R("$F", r"(?i).*(bsn|kvk|rsin|identif|getuser|current_?user|logged_?in|subject|nameid)"),
        EITHER(
            P("return $S;"),
            # Identity field inside a returned array: return ['bsn' => 123456782, ...];
            PS(P("return [..., $K => $S, ...];"), {"focus-metavariable": "$S"},
               R("$K", r"""(?i)^['"](bsn|kvk|rsin|sub|subject|nameid|user_?id|identifier)['"]$""")),
        ),
        # Quoted or integer 8-9 digit literal (timestamps are 10 digits, ports at most 5).
        R("$S", r"""^(['"]?)\d{8,9}\1$"""),
    ]},
    "A07", "CWE-798: Use of Hard-coded Credentials",
    """<?php
class DigiD {
    public function getBsn() {
        // ruleid: auth-identity-hardcoded
        return '900198424';
        return $this->session->get('bsn');
    }
    public function getBsn2() {
        // ok: auth-identity-hardcoded
        return $this->session->get('bsn');
    }
}
class EherkenningSession {
    public function kvkNumber(): string {
        // ruleid: auth-identity-hardcoded
        return "12345678";
    }
    public function getBsnInt(): int {
        // ruleid: auth-identity-hardcoded
        return 900198424;
    }
    public function getUserData(): array {
        // ruleid: auth-identity-hardcoded
        return ['bsn' => 123456782, 'name' => 'Test'];
    }
    public function getUserTimeout(): int {
        // ok: auth-identity-hardcoded
        return 1700000000;
    }
    public function getUserPort(): int {
        // ok: auth-identity-hardcoded
        return 8080;
    }
    public function getUserSettings(): array {
        // ok: auth-identity-hardcoded
        return ['expires' => 123456782];
    }
    public function getSchemaVersion(): string {
        // ok: auth-identity-hardcoded
        return '20240101';
    }
    public function getBsnPlaceholder(): string {
        // ok: auth-identity-hardcoded
        return '000000000x';
    }
}
""", conf="HIGH", impact="HIGH")

add(CAT, "auth-identity-env-override", "WARNING",
    "The authenticated identity (BSN/KVK) can be replaced by an environment variable (FAKE_*, MOCK_*, ...), "
    "or a fake-login route is enabled by one. If that variable is ever set on acceptance/production (or "
    "leaks in via a shared .env), every visitor is logged in as that person. Guard it with "
    "wp_get_environment_type() === 'local' and fail closed.",
    {"patterns": [
        EITHER("getenv($K)", "$_ENV[$K]", "$_SERVER[$K]", "env($K, ...)", "env($K)", "constant($K)"),
        R("$K", r"""(?i)^['"].*(fake|mock|dummy|bypass|impersonat|test_?bsn|test_?kvk|debug_?bsn).*['"]$"""),
        {"pattern-not-inside": "if (<... wp_get_environment_type() ...>) { ... }"},
        # $fakeSession = env('DIGID_FAKE_SESSION') that only switches a button to /fake_login. Reads that end up
        # as the identity ($bsn = ..., $fakeKvk = ..., $session->set('bsn', env(...)), return env(...)) stay.
        {"pattern-not-inside": {"patterns": [{"pattern-inside": "$V = $E;"},
                                             R("$V", r"(?i)^\$(?!\w*(bsn|kvk|rsin|ident|user|subject|nameid|login|uid)).*$")]}},
    ]},
    "A07", "CWE-287: Improper Authentication",
    """<?php
class Kvk {
    public function kvk() {
        // ruleid: auth-identity-env-override
        if ($fake = getenv('OWC_KVK_PREFILL_FAKE_KVK')) { return $fake; }
        if ('local' === wp_get_environment_type()) {
            // ok: auth-identity-env-override
            return getenv('OWC_KVK_PREFILL_FAKE_KVK');
        }
        // ruleid: auth-identity-env-override
        $fakeKvk = $_ENV['OWC_KVK_PREFILL_FAKE_KVK'] ?? '';
        // ruleid: auth-identity-env-override
        $session->set('bsn', encrypt(env('DIGID_FAKE_SESSION', '')));
        // ok: auth-identity-env-override
        $fakeSession = env('DIGID_FAKE_SESSION', '');
    }
    public function bsn() {
        // ruleid: auth-identity-env-override
        return $_SERVER['DIGID_MOCK_BSN'] ?? $this->session->get('bsn');
    }
    public function subject() {
        // ruleid: auth-identity-env-override
        $bsn = defined('OWC_DEBUG_BSN') ? constant('OWC_DEBUG_BSN') : null;
        if (wp_get_environment_type() === 'local' && getenv('DIGID_BYPASS')) {
            // ok: auth-identity-env-override
            $bsn = getenv('DIGID_BYPASS');
        }
        // ok: auth-identity-env-override
        $endpoint = env('DIGID_IDP_URL', '');
    }
}
""", conf="HIGH", impact="HIGH", likelihood="LOW")

SESS_KEY = r"""(?i)^['"][\w\-.]*(bsn|kvk|rsin|user|uid|auth|login|logged|identity|subject|digid|eherkenning|eidas|oidc|openid|role|loa|level)[\w\-.]*['"]$"""
add(CAT, "session-not-regenerated-after-login", "INFO",
    "An identity is stored in the session (BSN/KVK/user/auth level) without regenerating the session "
    "ID in the same function. If an attacker can plant a session ID beforehand (session fixation), they "
    "share the victim's authenticated session. Call session_regenerate_id(true) / "
    "$request->session()->regenerate() right after a successful login.",
    {"patterns": [
        EITHER(
            PS(P("$_SESSION[$K] = $V;"), R("$K", SESS_KEY)),
            PS(P("$S->$M($K, $V, ...)"), R("$S", r"(?i).*session.*"), R("$M", r"^(put|set|setAttribute|push|setValue)$"), R("$K", SESS_KEY)),
            PS(P("Session::put($K, ...)"), R("$K", SESS_KEY)),
        ),
        # Clearing the identity (logout / failed login) is not a fixation sink.
        *[{"pattern-not": p} for p in ("$_SESSION[$K] = '';", "$_SESSION[$K] = null;", "$S->$M($K, '', ...)",
                                       "$S->$M($K, null, ...)", "$S->$M($K, false, ...)", "Session::put($K, '')",
                                       "Session::put($K, null)")],
        {"pattern-not-inside": {"patterns": [
            EITHER({"pattern-inside": "function $FN(...) { ... <... $CHK(...) ...>; ... }"},
                   {"pattern-inside": "function $FN(...) { ... <... $O->$CHK(...) ...>; ... }"},
                   {"pattern-inside": "function $FN(...) { ... <... $C::$CHK(...) ...>; ... }"}),
            R("$CHK", r"(?i)^(session_regenerate_id|regenerate|migrate|regenerateId|regenerate_id|invalidate|renew)$"),
        ]}},
    ]},
    "A07", "CWE-384: Session Fixation",
    """<?php
function acs($nameId) {
    // ruleid: session-not-regenerated-after-login
    $_SESSION['owc_digid_bsn'] = $nameId;
}
function acs2($nameId) {
    session_regenerate_id(true);
    // ok: session-not-regenerated-after-login
    $_SESSION['owc_digid_bsn'] = $nameId;
}
function logout($session) {
    // ok: session-not-regenerated-after-login
    $session->set('bsn', '');
    // ok: session-not-regenerated-after-login
    $_SESSION['owc_digid_bsn'] = null;
}
function add_to_cart($items) {
    // ok: session-not-regenerated-after-login
    $_SESSION['cart'] = $items;
}
class EherkenningController {
    public function callback(Request $request) {
        // ruleid: session-not-regenerated-after-login
        $request->session()->put('eherkenning_kvk', $assertion->kvk());
    }
    public function callbackRegenerated(Request $request) {
        $request->session()->regenerate();
        // ok: session-not-regenerated-after-login
        $request->session()->put('eherkenning_kvk', $assertion->kvk());
    }
    public function oidc() {
        // ruleid: session-not-regenerated-after-login
        Session::put('oidc_user', $claims['sub']);
    }
    public function oidcMigrated() {
        Session::migrate(true);
        // ok: session-not-regenerated-after-login
        Session::put('oidc_user', $claims['sub']);
    }
    public function failed() {
        // ok: session-not-regenerated-after-login
        Session::put('oidc_user', null);
    }
}
""", sub="audit", conf="LOW")

add(CAT, "wp-custom-authentication-path", "INFO",
    "Custom authentication code: a filter on WordPress' login/auth pipeline or a programmatic login "
    "(wp_set_auth_cookie/wp_set_current_user/Auth::login). Review that the identity is actually proven "
    "here (signature/assertion checked, token single-use and expiring, no fallback that logs in by "
    "e-mail or ID alone) and that privileged accounts cannot be taken over this way.",
    {"patterns": [{"pattern-either": [
        PS(P("add_filter($H, ...)"),
           R("$H", r"""^['"](authenticate|determine_current_user|wp_authenticate_user|check_password|auth_cookie_valid|rest_authentication_errors|send_auth_cookies|auth_cookie_expiration|allow_password_reset|application_password_is_api_request)['"]$""")),
        P("wp_set_auth_cookie(...)"),
        P("wp_set_current_user(...)"),
        P("Auth::loginUsingId(...)"),
        P("Auth::login(...)"),
    ]},
        # Switching back to the user that was current before (cron/import code that temporarily switches).
        {"pattern-not": {"patterns": [{"pattern-inside": "$U = get_current_user_id();\n...\n"},
                                      P("wp_set_current_user($U)")]}},
    ]},
    "A07", "CWE-287: Improper Authentication",
    """<?php
// ruleid: wp-custom-authentication-path
add_filter('authenticate', [$this, 'sso_login'], 30, 3);
// ruleid: wp-custom-authentication-path
wp_set_auth_cookie($user->ID, false);
// ok: wp-custom-authentication-path
add_filter('login_message', 'msg');
function import() {
    $restore = get_current_user_id();
    // ruleid: wp-custom-authentication-path
    wp_set_current_user($cronUser);
    // ok: wp-custom-authentication-path
    wp_set_current_user($restore);
}
// ruleid: wp-custom-authentication-path
add_filter('determine_current_user', 'owc_token_user', 20);
// ok: wp-custom-authentication-path
add_action('wp_login', 'owc_log_login', 10, 2);
class SamlController {
    public function acs() {
        // ruleid: wp-custom-authentication-path
        Auth::login($user, true);
        // ruleid: wp-custom-authentication-path
        Auth::loginUsingId($userId);
        // ok: wp-custom-authentication-path
        Auth::logout();
    }
}
""", sub="audit", conf="LOW", impact="HIGH", likelihood="LOW")

add(CAT, "oidc-auto-provision-or-account-linking", "INFO",
    "OIDC login is configured to link existing WordPress accounts by e-mail/username and/or create "
    "accounts automatically. If the IdP lets users choose or change their e-mail, or any IdP tenant "
    "user can log in, this enables account takeover (including administrators). Restrict to verified "
    "claims, an allowed tenant/group, and non-privileged roles.",
    {"pattern-either": [
        PS(P("define($K, $V)"), R("$K", r"""^['"]OIDC_(LINK_EXISTING_USERS|CREATE_IF_DOES_NOT_EXIST)['"]$"""), R("$V", TRUTHY)),
        PS(P("[..., $K => $V, ...]"), R("$K", r"""^['"](link_existing_users|create_if_does_not_exist)['"]$"""), R("$V", TRUTHY), {"focus-metavariable": "$V"}),
    ]},
    "A07", "CWE-287: Improper Authentication",
    """<?php
// ruleid: oidc-auto-provision-or-account-linking
define('OIDC_LINK_EXISTING_USERS', true);
// ok: oidc-auto-provision-or-account-linking
define('OIDC_LINK_EXISTING_USERS', false);
// ruleid: oidc-auto-provision-or-account-linking
define('OIDC_CREATE_IF_DOES_NOT_EXIST', 1);
update_option('openid_connect_generic_settings', [
    'client_id' => 'example-client',
    // ruleid: oidc-auto-provision-or-account-linking
    'link_existing_users' => '1',
    // ok: oidc-auto-provision-or-account-linking
    'create_if_does_not_exist' => '0',
]);
""", sub="audit", conf="LOW")

SENS_PARAM = r"""(?i)^['"](\w*_)?(token|access_token|id_token|refresh_token|password|passwd|pwd|bsn|kvk|rsin|secret|api_?key|apikey|session_?id|sid|ssn)['"]$"""
add(CAT, "sensitive-data-in-url", "WARNING",
    "A token, password, API key or BSN/KVK is put in a URL query string. URLs end up in access logs, "
    "proxy logs, browser history, Referer headers and analytics. Send secrets in a header or POST body; "
    "use an opaque, short-lived reference instead of a BSN.",
    {"pattern-either": [
        PS(P("add_query_arg([..., $K => $V, ...], ...)"), R("$K", SENS_PARAM)),
        PS(P("add_query_arg($K, $V, ...)"), R("$K", SENS_PARAM)),
        {"pattern-regex": r"""['"][^'"\n]*[?&](token|access_token|id_token|refresh_token|password|passwd|bsn|kvk|secret|api_?key|apikey|session_?id|\w+_token)=['"]\s*\."""},
    ]},
    "A07", "CWE-598: Use of GET Request Method With Sensitive Query Strings",
    """<?php
// ruleid: sensitive-data-in-url
$url = add_query_arg(['ats_token' => $token, 'user' => $id], home_url());
// ruleid: sensitive-data-in-url
$feed = 'https://feeds.example.nl/vacancies?api_key=' . $key;
// ok: sensitive-data-in-url
$url = add_query_arg(['paged' => 2], home_url());
// ruleid: sensitive-data-in-url
$redirect = add_query_arg('access_token', $accessToken, $returnUrl);
// ruleid: sensitive-data-in-url
$link = home_url('/aanvraag/?bsn=' . $bsn);
// ok: sensitive-data-in-url
$link = add_query_arg('step', 'confirm', get_permalink());
// ok: sensitive-data-in-url
$doc = 'https://developer.example.org/auth?token=YOUR_TOKEN';
""")

add(CAT, "jwt-without-expiry", "INFO",
    "A JWT is issued without an 'exp' claim, so a leaked token stays valid forever. Add a short exp (and "
    "iat/nbf, aud).",
    {"patterns": [
        R("$J", r"^(\\?Firebase\\JWT\\)?JWT$"),
        EITHER(
            PS(P("$J::encode([...], ...)"), {"pattern-not": "$J::encode([..., 'exp' => $E, ...], ...)"}),
            # Payload built in a variable from a literal array in the same function, never given 'exp'.
            PS(P("$J::encode($P, ...)"),
               {"pattern-inside": "$P = [...];\n...\n"},
               {"pattern-not-inside": "$P = [..., 'exp' => $E, ...];\n...\n"},
               {"pattern-not-inside": "$P['exp'] = $E;\n...\n"},
               {"pattern-not-inside": "$P += [..., 'exp' => $E, ...];\n...\n"},
               {"pattern-not-inside": "$P = $F(..., [..., 'exp' => $E, ...], ...);\n...\n"}),
        ),
    ]},
    "A07", "CWE-613: Insufficient Session Expiration",
    """<?php
// ruleid: jwt-without-expiry
$jwt = JWT::encode(['iss' => $client, 'iat' => time(), 'client_id' => $client], $secret, 'HS256');
// ok: jwt-without-expiry
$jwt = JWT::encode(['iss' => $client, 'iat' => time(), 'exp' => time() + 300], $secret, 'HS256');
// ruleid: jwt-without-expiry
$jwt = \\Firebase\\JWT\\JWT::encode(['sub' => $userId], $key, 'RS256');
// ok: jwt-without-expiry
$jwt = JWT::encode(['exp' => $expires, 'sub' => $userId, 'aud' => 'api'], $key, 'RS256');
function issue_token($userId, $key) {
    $payload = ['sub' => $userId, 'iat' => time()];
    // ruleid: jwt-without-expiry
    return JWT::encode($payload, $key, 'HS256');
}
function issue_token2($userId, $key) {
    $claims = array('sub' => $userId);
    // ruleid: jwt-without-expiry
    return \\Firebase\\JWT\\JWT::encode($claims, $key, 'HS256');
}
function issue_token3($userId, $key) {
    $payload = ['sub' => $userId, 'exp' => time() + 600];
    // ok: jwt-without-expiry
    return JWT::encode($payload, $key, 'HS256');
}
function issue_token4($userId, $key) {
    $payload = ['sub' => $userId];
    $payload['exp'] = time() + 600;
    // ok: jwt-without-expiry
    return JWT::encode($payload, $key, 'HS256');
}
function issue_token5($payload, $key) {
    // ok: jwt-without-expiry
    return JWT::encode($payload, $key, 'HS256');
}
// ok: jwt-without-expiry
$decoded = JWT::decode($jwt, new Key($key, 'HS256'));
""", sub="audit")

# =========================================================================== #
CAT = "a08-data-integrity-failures"

add(CAT, "php-object-injection", "ERROR",
    "Attacker-influenced data (request, cookie, remote API response, decrypted token) is passed to "
    "unserialize()/maybe_unserialize(). With any POP gadget chain loaded (WordPress, Guzzle, Monolog, "
    "Carbon, Illuminate, ...) this is remote code execution. Use json_decode(), or unserialize($x, "
    "['allowed_classes' => false]).",
    {"mode": "taint",
     "options": {**TAINT_OPTIONS, **INTRAFILE},
     "pattern-sources": SRC_WEB + SRC_REMOTE + [FN("openssl_decrypt", "sodium_crypto_secretbox_open")],
     "pattern-sanitizers": SAN_NUM,
     "pattern-sinks": [
         # No options, an options variable, or a literal without 'allowed_classes' (defaults to true).
         PS(P("unserialize($X, ...)"), {"pattern-not": "unserialize($X, [..., 'allowed_classes' => $AC, ...])"},
            {"focus-metavariable": "$X"}),
         # 'allowed_classes' => true; false or a class list is safe.
         PS(P("unserialize($X, [..., 'allowed_classes' => $AC, ...])"), R("$AC", TRUTHY), {"focus-metavariable": "$X"}),
         FOCUS("maybe_unserialize($X)", "$X"),
     ]},
    "A08", "CWE-502: Deserialization of Untrusted Data",
    """<?php
// ruleid: php-object-injection
$data = maybe_unserialize(stripslashes($_COOKIE['owc_form_state']));
$payload = openssl_decrypt(base64_decode($_GET['ats_token']), 'aes-256-cbc', $key, 0, $iv);
// ruleid: php-object-injection
$user = maybe_unserialize($payload);
class Crypt {
    public function decrypt(string $payload) {
        $decrypted = \\openssl_decrypt($value, $this->cipher, $this->encryption_key, OPENSSL_RAW_DATA, $iv);
        // ruleid: php-object-injection
        return maybe_unserialize($decrypted);
    }
}
// ok: php-object-injection
$data = unserialize($_COOKIE['x'], ['allowed_classes' => false]);
// ok: php-object-injection
$data = unserialize($_COOKIE['x'], array('allowed_classes' => false));
// ok: php-object-injection
$data = unserialize($_POST['x'], ['allowed_classes' => [Foo::class, Bar::class]]);
// ruleid: php-object-injection
$data = unserialize($_POST['x'], ['max_depth' => 5]);
// ruleid: php-object-injection
$data = unserialize($_POST['x'], $options);
// ok: php-object-injection
$n = maybe_unserialize((int) $_GET['n']);
// ok: php-object-injection
$n = maybe_unserialize(intval($_GET['n']));
// ok: php-object-injection
$data = json_decode(wp_unslash($_COOKIE['x']), true);
// ruleid: php-object-injection
$state = unserialize(base64_decode($_POST['state']), ['allowed_classes' => true]);
$body = wp_remote_retrieve_body(wp_remote_get($endpoint));
// ruleid: php-object-injection
$items = unserialize($body);
// ok: php-object-injection
$settings = unserialize('a:1:{s:4:"mode";s:4:"list";}');
class WizardController {
    public function restore(Request $request) {
        // ruleid: php-object-injection
        $wizard = unserialize($request->input('wizard'));
    }
}
class SessionStore {
    public function restore() {
        return $this->decode($_COOKIE['myplugin_session'] ?? '');
    }
    private function decode($payload) {
        // ruleid: php-object-injection
        return maybe_unserialize(base64_decode($payload));
    }
}
""", conf="HIGH", impact="HIGH")

add(CAT, "unserialize-without-allowed-classes", "INFO",
    "unserialize() without ['allowed_classes' => false] (or a list) instantiates any class named in the "
    "data. If the data can ever be influenced by a user, a remote API or a lower-privileged role, this "
    "becomes object injection. Prefer JSON, or restrict the allowed classes.",
    {"patterns": [P("unserialize($X)"), R("$X", r"""^(?!['"]).*""")]},
    "A08", "CWE-502: Deserialization of Untrusted Data",
    """<?php
// ruleid: unserialize-without-allowed-classes
$v = unserialize($meta['regicare_data'][0]);
// ok: unserialize-without-allowed-classes
$v = unserialize($raw, ['allowed_classes' => false]);
// ruleid: unserialize-without-allowed-classes
$rows = \\unserialize($row->meta_value);
// ok: unserialize-without-allowed-classes
$v = unserialize($raw, ['allowed_classes' => [DateTimeImmutable::class]]);
// ok: unserialize-without-allowed-classes
$defaults = unserialize('a:0:{}');
// ok: unserialize-without-allowed-classes
$v = maybe_unserialize($row->meta_value);
""", sub="audit", conf="LOW")

add(CAT, "wp-double-unserialize", "WARNING",
    "get_option()/get_post_meta($id, $key) already return unserialized values. Unserializing them again "
    "means that a string stored by a user (e.g. an author typing a serialized payload into a text meta "
    "field) is turned into objects: PHP object injection. Drop the extra maybe_unserialize().",
    {"pattern-either": [
        PS(P("$U($G(...))"), R("$U", r"^\\?(maybe_)?unserialize$"),
           R("$G", r"^\\?(get_option|get_site_option|get_transient|get_site_transient|get_theme_mod|get_field)$")),
        PS(P("$U($G($ID, $K, ...))"), R("$U", r"^\\?(maybe_)?unserialize$"),
           R("$G", r"^\\?(get_post_meta|get_user_meta|get_term_meta|get_comment_meta|get_metadata)$")),
    ]},
    "A08", "CWE-502: Deserialization of Untrusted Data",
    """<?php
// ruleid: wp-double-unserialize
$items = maybe_unserialize(get_post_meta($post->ID, 'woo_bijlagen', true));
// ok: wp-double-unserialize
$all = array_map('maybe_unserialize', get_post_meta($post->ID));
// ruleid: wp-double-unserialize
$config = unserialize(get_option('owc_form_config'));
// ruleid: wp-double-unserialize
$prefs = \\maybe_unserialize(get_user_meta($user_id, 'owc_preferences', true));
// ruleid: wp-double-unserialize
$cache = maybe_unserialize(get_transient('owc_vacancies'));
// ok: wp-double-unserialize
$config = get_option('owc_form_config');
// ok: wp-double-unserialize
$value = maybe_unserialize($wpdb->get_var($wpdb->prepare("SELECT meta_value FROM {$wpdb->postmeta} WHERE meta_id = %d", $id)));
""", conf="HIGH")

LARAVEL_REQ = r"(?i)^(\$\w*request|\$this->request|request\(\))$"
add(CAT, "mass-assignment", "WARNING",
    "The complete request payload is passed to a model/record writer (fill/create/update, wp_insert_post, "
    "wp_update_user, $wpdb->insert). The caller can set any field: post_author, post_status, role, "
    "user_pass, is_admin, foreign keys. Pass only an explicit allow-list ($request->only([...]), "
    "validated(), wp_array_slice_assoc()).",
    {"mode": "taint",
     "options": INTRAFILE,
     "pattern-sources": [
         PS(P("$R->$M()"), R("$R", LARAVEL_REQ), R("$M", r"^(all|input|post|json|query)$")),
         P("Request::all()"),
         PS(P("$R->$M()"), R("$M", r"^(get_params|get_json_params|get_body_params)$")),
         PS(P("$_POST"), {"pattern-not-inside": "$_POST[$K]"}),
         PS(P("$_REQUEST"), {"pattern-not-inside": "$_REQUEST[$K]"}),
         PS(P("$_GET"), {"pattern-not-inside": "$_GET[$K]"}),
     ],
     "pattern-sanitizers": [FN("array_intersect_key", "wp_array_slice_assoc", "shortcode_atts", "array_only"),
                            P("Arr::only(...)"), P("$R->only(...)"), P("$R->validated(...)"), P("$R->safe(...)")],
     "pattern-sinks": [
         PS(P("$M->$F($X)"), R("$F", r"^\\?(fill|forceFill|update)$"), {"focus-metavariable": "$X"}),
         PS(P("$C::$F($X, ...)"), R("$F", r"^\\?(create|forceCreate|make|insert)$"), {"focus-metavariable": "$X"}),
         PS(P("$C::$F($A, $X, ...)"), R("$F", r"^\\?(firstOrCreate|updateOrCreate|firstOrNew|updateOrInsert)$"), {"focus-metavariable": "$X"}),
         PS(P("$FN($X, ...)"), R("$FN", r"^\\?(wp_insert_post|wp_update_post|wp_insert_user|wp_update_user)$"), {"focus-metavariable": "$X"}),
         PS(P("$DB->$F($T, $X, ...)"), R("$DB", r"^\$(wpdb|this->wpdb)$"), R("$F", r"^\\?(insert|update|replace)$"), {"focus-metavariable": "$X"}),
     ]},
    "A08", "CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes",
    """<?php
function create_item(WP_REST_Request $request) {
    // ruleid: mass-assignment
    return wp_insert_post($request->get_params());
}
class ApplicantController {
    public function store(Request $request) {
        // ruleid: mass-assignment
        Applicant::create($request->all());
        // ok: mass-assignment
        Applicant::create($request->only(['name', 'email']));
    }
    public function update(Request $request, Applicant $applicant) {
        // ruleid: mass-assignment
        $applicant->update($request->all());
        $data = $request->input();
        // ruleid: mass-assignment
        $applicant->fill($data)->save();
        // ruleid: mass-assignment
        Applicant::updateOrCreate(['email' => $applicant->email], $request->json()->all());
        // ok: mass-assignment
        $applicant->update($request->validated());
        // ok: mass-assignment
        $applicant->fill(Arr::only($data, ['name', 'phone']));
        // ok: mass-assignment
        Applicant::create(['name' => $request->input('name'), 'email' => $request->input('email')]);
    }
}
function save_profile() {
    // ruleid: mass-assignment
    wp_update_user(array_merge(['ID' => get_current_user_id()], $_POST));
    // ok: mass-assignment
    wp_update_user(['ID' => get_current_user_id(), 'display_name' => sanitize_text_field($_POST['display_name'])]);
    // ok: mass-assignment
    wp_update_user(array_merge(['ID' => get_current_user_id()], wp_array_slice_assoc($_POST, ['first_name', 'last_name'])));
}
function log_submission(WP_REST_Request $request) {
    global $wpdb;
    // ruleid: mass-assignment
    $wpdb->insert($wpdb->prefix . 'owc_submissions', $request->get_json_params());
}
class Profile {
    public function save() {
        $this->store($_POST);
        $this->store(wp_array_slice_assoc($_POST, ['first_name', 'last_name']));
    }
    private function store(array $data) {
        $data['ID'] = get_current_user_id();
        // ruleid: mass-assignment
        wp_update_user($data);
    }
}
""")

add(CAT, "laravel-model-unguarded", "INFO",
    "Mass-assignment protection is switched off ($guarded = [] or Model::unguard()). Any create()/fill() "
    "with request data can then set every column. Declare $fillable explicitly.",
    {"pattern-either": [
        {"pattern-regex": r"(?i)\b(?:(?:public|protected|private|static|var)\s+)+\$guarded\s*=\s*(\[\s*\]|array\s*\(\s*\))\s*;"},
        P("Model::unguard()"),
        P("$M::unguard()"),
    ]},
    "A08", "CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes",
    """<?php
class Applicant extends Model {
    // ruleid: laravel-model-unguarded
    protected $guarded = [];
}
class Vacancy extends Model {
    // ruleid: laravel-model-unguarded
    protected $guarded = array();
}
class Upload extends Model {
    // ruleid: laravel-model-unguarded
    public $guarded = [];
}
class Attachment extends Model {
    // ruleid: laravel-model-unguarded
    public $guarded = array( );
}
class Document extends Model {
    // ok: laravel-model-unguarded
    protected $guarded = ['id', 'user_id'];
}
class Note extends Model {
    // ok: laravel-model-unguarded
    protected $fillable = [];
}
class DatabaseSeeder extends Seeder {
    public function run() {
        // ruleid: laravel-model-unguarded
        Model::unguard();
        // ruleid: laravel-model-unguarded
        Applicant::unguard();
        // ok: laravel-model-unguarded
        Model::reguard();
    }
}
""", sub="audit", conf="HIGH", impact="MEDIUM", likelihood="LOW")
