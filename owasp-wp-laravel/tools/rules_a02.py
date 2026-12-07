from common import *

RULES, add = collector()
CAT = "a02-cryptographic-failures"

FALSY = r"""^(false|FALSE|0|'0'|"0"|'false')$"""

# --------------------------------------------------------------------------- #
# Code that only runs in a development environment: an early return unless the environment is development
# ("if (APP_ENV !== 'development') return;" / "if (false === env_is_dev()) return;"), or a block that
# runs only when it is. A check against 'production' is NOT a dev guard: staging/acceptance would still
# turn verification off, so those stay reported.
DEV_RX = r"(development|\blocal\b|is_dev\b|_dev\(\)|is_local\b)"
DEV_ONLY_GUARDS = [
    {"pattern-not-inside": {"patterns": [
        {"pattern-inside": "if ($COND) { return ...; }\n...\n"},
        R("$COND", r"(?is)^(?!.*production)(?=.*(!==|!=|false\s*===|===\s*false|^!)).*" + DEV_RX + ".*$")]}},
    {"pattern-not-inside": {"patterns": [
        {"pattern-inside": "if ($COND) { ... }"},
        R("$COND", r"(?is)^(?!.*production)(?!.*(!==|!=|false\s*===|===\s*false|^!)).*" + DEV_RX + ".*$")]}},
]

add(CAT, "tls-verification-disabled", "ERROR",
    "TLS certificate/hostname verification is disabled. Anyone on the network path can impersonate the "
    "remote API and read or alter the traffic, including bearer tokens, client certificates, BSN/KVK and "
    "other personal data. Keep verification on; for private CAs pass 'sslcertificates' / CURLOPT_CAINFO "
    "instead.",
    {"patterns": [{"pattern-either": [
        PS(P("[..., $K => $V, ...]"), R("$K", r"""^['"](sslverify|verify|verify_peer|verify_peer_name)['"]$"""), R("$V", FALSY), {"focus-metavariable": "$V"}),
        PS(P("$A[$K] = $V"), R("$K", r"""^['"](sslverify|verify|verify_peer|verify_peer_name)['"]$"""), R("$V", FALSY)),
        PS(P("[..., $K => $V, ...]"), R("$K", r"""^['"]allow_self_signed['"]$"""), R("$V", r"^(true|TRUE|1)$"), {"focus-metavariable": "$V"}),
        PS(P("curl_setopt($C, $O, $V)"), R("$O", r"^CURLOPT_SSL_VERIFY(PEER|HOST)$"), R("$V", FALSY)),
        PS(P("[..., $O => $V, ...]"), R("$O", r"^CURLOPT_SSL_VERIFY(PEER|HOST)$"), R("$V", FALSY), {"focus-metavariable": "$V"}),
        PS(EITHER("add_filter($H, '__return_false', ...)", "add_filter($H, function (...) { return false; }, ...)",
                  "add_filter($H, fn (...) => false, ...)"),
           R("$H", r"""^['"]https_(local_)?ssl_verify['"]$""")),
        P("Http::withoutVerifying()"),
        P("$X->withoutVerifying()"),
    ]}] + DEV_ONLY_GUARDS},
    "A02", "CWE-295: Improper Certificate Validation",
    """<?php
// ruleid: tls-verification-disabled
wp_remote_get($url, ['timeout' => 10, 'sslverify' => false]);
// ruleid: tls-verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
// ruleid: tls-verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
curl_setopt_array($ch, [
    CURLOPT_URL => $url,
    // ruleid: tls-verification-disabled
    CURLOPT_SSL_VERIFYPEER => false,
]);
add_filter('http_request_args', function ($args) {
    // ruleid: tls-verification-disabled
    $args['sslverify'] = false;
    return $args;
});
// ruleid: tls-verification-disabled
add_filter('https_ssl_verify', '__return_false');
// ruleid: tls-verification-disabled
$client = new Client(['verify' => false]);
// ruleid: tls-verification-disabled
Http::withoutVerifying()->get($url);
// ok: tls-verification-disabled
wp_remote_get($url, ['sslverify' => true]);
// ok: tls-verification-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
function devContext() {
    if (($_ENV['APP_ENV'] ?? '') !== 'development') {
        return null;
    }
    // ok: tls-verification-disabled
    return stream_context_create(['ssl' => ['verify_peer' => false]]);
}
function devContext2() {
    if (false === plugin_env_is_dev()) { return null; }
    // ok: tls-verification-disabled
    return stream_context_create(['ssl' => ['verify_peer_name' => false]]);
}
function notProduction() {
    if ('production' === ($_ENV['APP_ENV'] ?? 'production')) { return; }
    add_filter('http_request_args', function ($args) {
        // ruleid: tls-verification-disabled
        $args['sslverify'] = false;
        return $args;
    });
}
function inverted() {
    if (($_ENV['APP_ENV'] ?? '') === 'development') { return; }
    // ruleid: tls-verification-disabled
    wp_remote_get($url, ['sslverify' => false]);
}
$ctx = stream_context_create(['ssl' => [
    // ruleid: tls-verification-disabled
    'allow_self_signed' => true,
]]);
// ruleid: tls-verification-disabled
add_filter('https_local_ssl_verify', fn ($verify) => false);
// ruleid: tls-verification-disabled
add_filter('https_ssl_verify', function () { return false; }, 10, 2);
class ZaakClient {
    public function fetch(string $url) {
        // ruleid: tls-verification-disabled
        return $this->http->withoutVerifying()->get($url);
    }
}
if (wp_get_environment_type() === 'local') {
    // ok: tls-verification-disabled
    add_filter('https_local_ssl_verify', '__return_false');
}
// ok: tls-verification-disabled
add_filter('https_ssl_verify', '__return_true');
// ok: tls-verification-disabled
$client = new Client(['verify' => $caBundlePath]);
// ok: tls-verification-disabled
stream_context_create(['ssl' => ['allow_self_signed' => false, 'cafile' => $ca]]);
""", conf="HIGH", impact="HIGH",
    refs=["https://developer.wordpress.org/reference/classes/wp_http/request/"])

# --------------------------------------------------------------------------- #
WEAK_HASH_CALLS = [
    "md5($X)", "sha1($X)", "md5($X, ...)", "sha1($X, ...)", "crc32($X)", "crypt($X)",
]
WEAK_ALGS = r"""(?i)^['"](md5|sha1|md4|md2|crc32b?|adler32|fnv1a?\d+|joaat)['"]$"""
SECRET_RX = (r"(?i).*(passw(or)?d|passwd|\bpwd\b|secret|token|api_?key|apikey|private_?key|salt|\botp\b|\bpin\b|credential)"
             # ...naming the secret value itself, not metadata about it (token_cache_version, secret_name,
             # tokenExpiry) and not a string prefix ('token_' . $user_id).
             r"(?!s?[_\-]?(version|cache|ttl|expir|count|length|len\b|prefix|name|type|label|option|field|setting|"
             r"id\b|ids\b|url|endpoint|header|lifetime)|s?[_\-]['\"])")
# Hashing into a cache/transient key only shortens the key; nothing is stored for verification.
NOT_CACHE_KEY = [
    {"pattern-not-inside": PS(P("$CK = $E;"), R("$CK", r"(?i).*(cache|transient)"))},
    {"pattern-not-inside": PS(P("$F(...)"), R("$F", r"(?i)^\\?(set_|get_|delete_)(site_)?transient$|^\\?wp_cache_\w+$"))},
    {"pattern-not-inside": PS(P("$C::$M(...)"), R("$C", r"^\\?(Illuminate\\Support\\Facades\\)?Cache$"))},
]

add(CAT, "weak-hash-for-secret", "WARNING",
    "A fast, unsalted hash (md5/sha1/crc32) is applied to a password, secret or token. Passwords need "
    "password_hash()/wp_hash_password(); tokens need random_bytes() and hash_hmac('sha256', ..., $key) "
    "plus hash_equals() for comparison.",
    {"patterns": [
        EITHER(*WEAK_HASH_CALLS, PS(P("hash($ALG, $X, ...)"), R("$ALG", WEAK_ALGS))),
        R("$X", SECRET_RX),
        R("$X", r"(?i)^(?!.*cache).*$"),
        *NOT_CACHE_KEY,
    ]},
    "A02", "CWE-328: Use of Weak Hash",
    """<?php
// ruleid: weak-hash-for-secret
$stored = md5($password);
// ruleid: weak-hash-for-secret
$t = sha1($user->ID . $secret . time());
// ruleid: weak-hash-for-secret
$h = hash('md5', $api_key);
// ok: weak-hash-for-secret
$cache_key = md5(serialize($args));
// ruleid: weak-hash-for-secret
$check = crc32($reset_token);
// ruleid: weak-hash-for-secret
$h = hash('sha1', $_POST['password']);
// ruleid: weak-hash-for-secret
update_user_meta($id, 'pin_hash', md5($pin, true));
// ok: weak-hash-for-secret
$h = hash_hmac('sha256', $token, AUTH_KEY);
// ok: weak-hash-for-secret
$stored = wp_hash_password($password);
// ok: weak-hash-for-secret
$h = hash('sha256', $api_key);
// ok: weak-hash-for-secret
$etag = sha1($post->post_content);
// ok: weak-hash-for-secret
$v = md5(get_option('token_cache_version'));
// ok: weak-hash-for-secret
$key = 'oauth_' . md5('token_' . $user_id);
// ok: weak-hash-for-secret
$cache_key = md5($access_token);
// ok: weak-hash-for-secret
$data = get_transient('api_' . md5($api_key . $endpoint));
// ok: weak-hash-for-secret
$value = Cache::remember('sso_' . sha1($this->token), 300, $callback);
// ok: weak-hash-for-secret
$h = md5($secret_name . $token_type . $tokenExpiry);
// ruleid: weak-hash-for-secret
$h = md5($user->resetToken);
// ruleid: weak-hash-for-secret
$h = sha1($settings['client_secret']);
""")

# --------------------------------------------------------------------------- #
def _segment(words):
    """Regex for words that are a whole name segment: `$bsn`, `user_email`, `getBsn()`, `'kvk_nummer'`,
    `telefoonnummer`, but not a substring of another word (`$iphone`, `$sessionId`)."""
    alts = []
    for w in words:
        alts.append(r"(?<![A-Za-z])" + w)                                  # bsn, user_email, 'kvk'
        alts.append(r"(?<![iI])" + w[0].upper() + "(?i:" + w[1:] + ")")  # getBsn, userEmail, BSN
    return "(?:" + "|".join(alts) + ")"


# Dutch/English compounds that still name the identifier itself: kvknummer, emailadres, geboortedatum.
IDENT_TAIL = r"(?:nummer|number|nr|adres|address|datum|date|day|dag|es|s)?(?![a-z])"
# Names where the identifier word describes something else: emailTemplate, email_subject, phone_label.
IDENT_NOT = (r"(?!(?i:[_\-]?(template|tpl|subject|body|message|content|text|label|title|field|setting|option|"
             r"type|format|html|header|footer|from|sender|notification|enabled|verified|domain|placeholder)))")
IDENT_RX = (r"(?s).*" + _segment(["bsn", "burgerservicenummer", "kvk", "rsin", "e_?mail", "e-mail", "phone",
                                  "telephone", "telefoon", "postcode", "zipcode", "birth", "geboorte", "iban", "ssn"])
            + IDENT_TAIL + IDENT_NOT)
# Gravatar/libravatar URLs are md5(strtolower(trim($email))) by design: the hash is public anyway.
AVATAR_RX = r"(?is).*avatar"
add(CAT, "reversible-hash-of-personal-identifier", "WARNING",
    "A low-entropy personal identifier (BSN, KVK, e-mail, phone, postcode, birth date, IBAN) is hashed "
    "without a secret key. There are only 10^9 BSNs, so the hash is trivially reversed by brute force; it "
    "is not pseudonymisation. If it ends up in transient/cache keys, logs or URLs, the identifier leaks. "
    "Use hash_hmac('sha256', $id, <secret key>) or wp_hash().",
    {"patterns": [
        EITHER(*WEAK_HASH_CALLS, P("hash($ALG, $X, ...)")),
        R("$X", IDENT_RX),
        {"pattern-not-regex": r"(?i).*avatar.*"},
        *[{"pattern-not-inside": PS(P(fn), R("$...BODY", AVATAR_RX))} for fn in (
            "function $FN(...) { $...BODY; }", "function (...) { $...BODY; }")],
    ]},
    "A02", "CWE-759: Use of a One-Way Hash without a Salt",
    """<?php
// ruleid: reversible-hash-of-personal-identifier
set_transient('zaken_' . md5($bsn), $zaken, HOUR_IN_SECONDS);
// ruleid: reversible-hash-of-personal-identifier
$key = hash('sha256', $this->getBsn());
// ok: reversible-hash-of-personal-identifier
$key = hash_hmac('sha256', $bsn, AUTH_KEY);
// ruleid: reversible-hash-of-personal-identifier
$ref = sha1($user->user_email);
// ruleid: reversible-hash-of-personal-identifier
$cache = 'kvk_' . hash('crc32b', $request->input('kvk_nummer'));
// ruleid: reversible-hash-of-personal-identifier
$id = md5($postcode . $huisnummer, false);
// ok: reversible-hash-of-personal-identifier
$key = wp_hash($bsn);
// ok: reversible-hash-of-personal-identifier
$key = md5($post_id . $locale);
// ok: reversible-hash-of-personal-identifier
$masked = substr($bsn, -4);
// ok: reversible-hash-of-personal-identifier
$url = 'https://www.gravatar.com/avatar/' . md5(strtolower(trim($email))) . '?s=64';
function profile_picture($user) {
    // ok: reversible-hash-of-personal-identifier
    $hash = md5(strtolower(trim($user->user_email)));
    return sprintf('https://secure.gravatar.com/avatar/%s?d=mp', $hash);
}
// ok: reversible-hash-of-personal-identifier
$key = md5($iphone_model . $locale);
// ok: reversible-hash-of-personal-identifier
$key = 'mail_' . md5($emailTemplate);
// ok: reversible-hash-of-personal-identifier
$key = md5($email_subject . $email_body);
// ok: reversible-hash-of-personal-identifier
$key = md5($this->microphone_id);
// ruleid: reversible-hash-of-personal-identifier
$key = md5($this->getEmail());
// ruleid: reversible-hash-of-personal-identifier
$key = sha1($telefoonnummer);
// ruleid: reversible-hash-of-personal-identifier
$key = sha1($user_telephone);
// ruleid: reversible-hash-of-personal-identifier
$key = md5($data['kvkNummer'] . $data['geboortedatum']);
// ruleid: reversible-hash-of-personal-identifier
$key = md5(strtolower($emailAddress));
// ruleid: reversible-hash-of-personal-identifier
$key = hash('md5', $customer->BSN);
""")

# --------------------------------------------------------------------------- #
RAND = r"^(rand|mt_rand|uniqid|lcg_value|str_shuffle|array_rand|microtime)$"
TOKEN_VAR = (r"(?i)^\$[\w>\-]*(token|nonce|secret|passw|pwd|salt|csrf|otp|verifier|challenge|session_?id|"
             r"api_?key|reset_?key|activation|uuid|guid|state)\w*$")
TOKEN_KEY = (r"""(?i)^['"]\w*(token|nonce|secret|passw|pwd|salt|csrf|otp|verifier|challenge|session_?id|"""
             r"""api_?key|reset_?key|activation|state)\w*['"]$""")
add(CAT, "insecure-random-for-security", "WARNING",
    "A predictable generator (rand/mt_rand/uniqid/microtime/str_shuffle) produces a security value "
    "(token, nonce, OIDC state, password, UUID). These values can be predicted. Use random_bytes(), "
    "random_int(), wp_generate_password(), wp_generate_uuid4() or Str::random().",
    {"pattern-either": [
        PS(P("$V = <... $F(...) ...>;"), R("$V", TOKEN_VAR), R("$F", RAND)),
        PS(P("[..., $K => <... $F(...) ...>, ...]"), R("$K", TOKEN_KEY), R("$F", RAND)),
        PS(P("return <... $F(...) ...>;"), {"pattern-inside": "function $FN(...) { ... }"},
           R("$FN", r"(?i).*(token|nonce|secret|password|salt|state|csrf|otp|uuid|guid)"), R("$F", RAND)),
        PS(P("sprintf($FMT, ..., $F(...), ...)"), R("$FMT", r"""(?i)^['"]%04x%04x-"""), R("$F", RAND)),
    ]},
    "A02", "CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
    """<?php
// ruleid: insecure-random-for-security
$token = md5(uniqid(mt_rand(), true));
// ruleid: insecure-random-for-security
$this->reset_token = substr(str_shuffle('abcdefghijklmnop0123456789'), 0, 12);
// ruleid: insecure-random-for-security
$args = ['state' => uniqid(), 'client_id' => $id];
function generate_uuid() {
    // ruleid: insecure-random-for-security
    return sprintf('%04x%04x-%04x-%04x-%04x-%04x%04x%04x', mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0x0fff) | 0x4000, mt_rand(0, 0x3fff) | 0x8000, mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff));
}
// ok: insecure-random-for-security
$token = bin2hex(random_bytes(32));
// ruleid: insecure-random-for-security
$password = substr(md5(microtime()), 0, 10);
// ruleid: insecure-random-for-security
$body = [
    'otp_code' => mt_rand(100000, 999999),
];
function make_reset_token() {
    // ruleid: insecure-random-for-security
    return md5(rand() . time());
}
// ok: insecure-random-for-security
$cache_id = uniqid('block-');
// ok: insecure-random-for-security
$otp = random_int(100000, 999999);
// ok: insecure-random-for-security
$args = ['state' => wp_generate_password(32, false), 'nonce' => Str::random(40)];
// ok: insecure-random-for-security
$color = $colors[array_rand($colors)];
function render_block_id() {
    // ok: insecure-random-for-security
    return 'block-' . uniqid();
}
""")

# --------------------------------------------------------------------------- #
SECRET_CMP = (r"(?i).*(token|secret|signature|hmac|digest|api_?key|apikey|passw|\bpwd\b|nonce|csrf|\botp\b|"
              r"verifier|\$hash\b|_hash\b|\['hash'\])")
NOT_LITERAL = r"""(?i)^(?!['"\d]|null\b|false\b|true\b|\[\]|array\(|strlen|count|gettype|get_class|is_|\$\w+->type\b).*$"""
# A content hash compared with a cached hash only detects changes; it is not a secret.
NOT_CACHE = r"(?i)^(?!.*cache).*$"
# Metadata about a secret, not the secret: $token_type, $tokenName, $nonce['expires'], $this->getSignatureAlgo().
META_SEGS = ["type", "name", "id", "ids", "count", "length", "len", "size", "expires", "expires_at", "expiry",
             "expiration", "exp", "status", "version", "label", "prefix", "format", "method", "algo", "algorithm",
             "alg", "scope", "ttl", "lifetime", "created", "created_at", "updated_at", "timestamp", "time", "date",
             "enabled", "exists", "url", "key_name", "header_name", "field"]
NOT_META = (r"^(?!.*(?:(?<=[_$>'\"])(?i:" + "|".join(META_SEGS) + r")|(?<=[a-z])(?:"
            + "|".join(w.title().replace("_", "_?") for w in META_SEGS) + r"))['\"]?\]?(\(\))?$)")
CMP = ["$A == $B", "$A === $B", "$A != $B", "$A !== $B", "strcmp($A, $B)", "strcasecmp($A, $B)"]
CMP_FILTERS = [R(mv, rx) for rx in (NOT_LITERAL, NOT_CACHE, NOT_META) for mv in ("$A", "$B")]
add(CAT, "timing-unsafe-secret-comparison", "INFO",
    "A secret (token, signature, HMAC, API key, password) is compared with ==/===/strcmp. The comparison "
    "time leaks how many leading bytes match. Use hash_equals($known, $user_supplied). Comparing a "
    "plain-text password like this also means it is stored unhashed.",
    {"pattern-either": [
        PS(EITHER(*CMP), R("$A", SECRET_CMP), *CMP_FILTERS),
        PS(EITHER(*CMP), R("$B", SECRET_CMP), *CMP_FILTERS),
    ]},
    "A02", "CWE-208: Observable Timing Discrepancy",
    """<?php
// ruleid: timing-unsafe-secret-comparison
if ($_GET['token'] === get_option('import_token')) { run(); }
// ruleid: timing-unsafe-secret-comparison
if ($signature != $expected) { die(); }
// ok: timing-unsafe-secret-comparison
if (hash_equals($expected, $signature)) { run(); }
// ok: timing-unsafe-secret-comparison
if ($token === '') { return; }
// ok: timing-unsafe-secret-comparison
if ($api_key === null) { return; }
// ruleid: timing-unsafe-secret-comparison
if (strcmp($request->header('X-Signature'), $computed) !== 0) { abort(403); }
// ruleid: timing-unsafe-secret-comparison
if ($hmac !== hash_hmac('sha256', $body, $secret)) { wp_die('Invalid'); }
// ruleid: timing-unsafe-secret-comparison
if (strcasecmp($provided, $this->apiKey) === 0) { return true; }
// ok: timing-unsafe-secret-comparison
if ($cache && $hash === $cache['hash']) { return; }
// ok: timing-unsafe-secret-comparison
if (strlen($token) !== 64) { return; }
// ok: timing-unsafe-secret-comparison
if (is_string($signature) === false) { return; }
// ok: timing-unsafe-secret-comparison
if ($token->type === $type) { return; }
// ok: timing-unsafe-secret-comparison
if ($status === $expected) { run(); }
// ok: timing-unsafe-secret-comparison
if ($token_type === $expected_type) { return; }
// ok: timing-unsafe-secret-comparison
if ($this->tokenName !== $name) { return; }
// ok: timing-unsafe-secret-comparison
if ($nonce['expires'] < time() || $nonce['expires'] == $now) { return; }
// ok: timing-unsafe-secret-comparison
if ($signature_algo !== 'RS256' && $signatureAlgo != $alg) { return; }
// ok: timing-unsafe-secret-comparison
if ($api_key_id === $row->id) { return; }
// ruleid: timing-unsafe-secret-comparison
if ($request_token === $stored_token) { return; }
// ruleid: timing-unsafe-secret-comparison
if ($this->getApiKey() == $key) { return; }
""", sub="audit", conf="LOW", impact="LOW", likelihood="LOW")

# --------------------------------------------------------------------------- #
NAME_RX = (r"(?i).*(passw(or)?d|passwd|\bpwd\b|secret|api_?key|apikey|access_?key|auth_?token|access_?token|"
           r"client_?secret|private_?key|bearer|signing_?key|encryption_?key|\bsalt\b|_salt\b)")
VAL_RX = r"""^['"](?=[^'"]*\d)(?=[^'"]*[A-Za-z])[A-Za-z0-9+/=_\-.:~!@#$%^&*]{12,}['"]$"""
VAL_EXCL = (r"""(?i)^(?!['"][a-z0-9_\-]*_(option|options|setting|settings|field|key|name|id|nonce|label)['"]$)"""
            r"""(?!.*(example|changeme|your[_\- ]|xxxx|placeholder|dummy|sample|https?://)).*$""")
add(CAT, "hardcoded-secret", "WARNING",
    "A secret (password, API key, client secret, token, salt) is hard-coded in source. It ends up in "
    "every clone, build artifact and backup and cannot be rotated per environment. Load it from the "
    "environment (getenv/env()/wp-config constant defined outside the repo) or a secret manager, and "
    "rotate the exposed value.",
    {"pattern-either": [
        PS(P("$V = $S;"), R("$V", NAME_RX), R("$S", VAL_RX), R("$S", VAL_EXCL)),
        PS(P("[..., $K => $S, ...]"), R("$K", NAME_RX), R("$S", VAL_RX), R("$S", VAL_EXCL), {"focus-metavariable": "$S"}),
        PS(P("define($K, $S)"), R("$K", NAME_RX), R("$S", VAL_RX), R("$S", VAL_EXCL)),
        PS(P("const $K = $S;"), R("$K", NAME_RX), R("$S", VAL_RX), R("$S", VAL_EXCL)),
        {"pattern-regex": r"""(?i)(private|protected|public|var)\s+(static\s+)?(\??\w+\s+)?\$\w*(secret|api_?key|apikey|password|passwd|token|private_?key)\w*\s*=\s*['"](?=[^'"\n]*\d)(?=[^'"\n]*[A-Za-z])[A-Za-z0-9+/=_\-.:~!@#$%^&*]{12,}['"]"""},
    ]},
    "A02", "CWE-798: Use of Hard-coded Credentials",
    """<?php
// ruleid: hardcoded-secret
$api_key = 'sk_9f8a7b6c5d4e3f2a1b0c';
// ruleid: hardcoded-secret
define('YUNITS_CLIENT_SECRET', 'a8F3kL9qZ2mX7vB1');
$config = [
    // ruleid: hardcoded-secret
    'client_secret' => 'Zx81Kq09PlMn22Hh',
];
class Api {
    // ruleid: hardcoded-secret
    private $apiKey = 'e3b0c44298fc1c149afbf4c8996fb924';
}
// ok: hardcoded-secret
$api_key = get_option('laposta_api_key');
// ok: hardcoded-secret
define('OWC_SIGNICAT_CLIENT_SECRET', getenv('SIGNICAT_SECRET'));
// ok: hardcoded-secret
$fields = ['client_secret' => 'owc_signicat_client_secret'];
class Signer {
    // ruleid: hardcoded-secret
    const SIGNING_KEY = 'NotReal0Test1Key2Value3';
}
// ruleid: hardcoded-secret
define('AUTH_SALT', 'n0tR3al-t3st-s4lt-v4lue');
// ok: hardcoded-secret
$password = 'your-password-here-123';
// ok: hardcoded-secret
$api_key = env('MAILCHIMP_API_KEY');
// ok: hardcoded-secret
$fields = ['api_key' => 'mailchimp_api_key'];
// ok: hardcoded-secret
$token = 'access_token_name';
// ok: hardcoded-secret
define('PLUGIN_SECRET', 'xxxx-xxxx-xxxx-1234');
// ok: hardcoded-secret
$client_secret = '';
""")

# --------------------------------------------------------------------------- #
add(CAT, "hardcoded-credential-formats", "ERROR",
    "Credential material committed to the repository: a private key, a cloud/API token with a known "
    "format, a secret webhook URL (Microsoft Teams / Slack), or basic-auth credentials in a URL. Revoke "
    "and rotate it, remove it from git history, and load it from the environment.",
    {"pattern-either": [
        {"pattern-regex": r"-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----"},
        {"pattern-regex": r"\bAKIA[0-9A-Z]{16}\b"},
        {"pattern-regex": r"\bxox[baprs]-[0-9A-Za-z-]{10,}"},
        {"pattern-regex": r"\bgh[pousr]_[A-Za-z0-9]{36}\b"},
        {"pattern-regex": r"\b[sr]k_live_[0-9a-zA-Z]{24,}"},
        {"pattern-regex": r"\bAIza[0-9A-Za-z_\-]{35}\b"},
        {"pattern-regex": r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:fx\b"},
        {"pattern-regex": r"https://[a-z0-9.-]+\.webhook\.office\.com/webhookb2/[^\s'\"]+"},
        {"pattern-regex": r"https://[a-z0-9-]+\.[a-z0-9.-]+\.logic\.azure\.com[^\s'\"]*sig=[A-Za-z0-9_%-]{20,}"},
        {"pattern-regex": r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"},
        # user:pass@host, but not documentation placeholders (user:password@..., ...@your.host)
        {"pattern-regex": r"""\bhttps?://(?!(user(name)?|admin|elastic)?:?(pass(word)?|secret|\*+)@)[A-Za-z0-9._%-]+:(?!\$|\{|%s)[^\s/@'"]{4,}@(?![A-Za-z0-9.-]*(your|localhost)\b)[A-Za-z0-9.-]+"""},
    ]},
    "A02", "CWE-798: Use of Hard-coded Credentials",
    """<?php
// ruleid: hardcoded-credential-formats
$deepl = '0f3b9a12-4c5d-6e7f-8a9b-0c1d2e3f4a5b:fx';
// ruleid: hardcoded-credential-formats
$hook = 'https://contoso.webhook.office.com/webhookb2/abc-123@def/IncomingWebhook/xyz/123';
// ruleid: hardcoded-credential-formats
$es = 'https://elastic:Sup3rSecret@search.example.nl:9200';
// ruleid: hardcoded-credential-formats
$k = "-----BEGIN RSA PRIVATE KEY-----";
// ruleid: hardcoded-credential-formats
$aws = 'AKIAIOSFODNN7EXAMPLE';
// ruleid: hardcoded-credential-formats
$slack = 'xoxb-0000000000-EXAMPLEEXAMPLE';
// ruleid: hardcoded-credential-formats
$gh = 'ghp_EXAMPLE0EXAMPLE0EXAMPLE0EXAMPLE0EXAM';
// ruleid: hardcoded-credential-formats
$stripe = 'sk_live_EXAMPLE0EXAMPLE0EXAMPLE0';
// ruleid: hardcoded-credential-formats
$maps = 'AIzaEXAMPLE0EXAMPLE0EXAMPLE0EXAMPLE0EXA';
// ruleid: hardcoded-credential-formats
$flow = 'https://prod-01.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sig=EXAMPLE0EXAMPLE0EXAMPLE0';
// ruleid: hardcoded-credential-formats
$slackHook = 'https://hooks.slack.com/services/T00000000/B00000000/EXAMPLEEXAMPLEEXAMPLE';
// ok: hardcoded-credential-formats
$es = 'https://' . $user . ':' . $pass . '@' . $host;
// ok: hardcoded-credential-formats
$pub = "-----BEGIN PUBLIC KEY-----";
// ok: hardcoded-credential-formats
$es = sprintf('https://%s:%s@%s', $user, $pass, $host);
// ok: hardcoded-credential-formats
$dev = 'http://elastic:changeme@localhost:9200';
// ok: hardcoded-credential-formats
$mail = 'https://www.example.nl/contact@info';
// ok: hardcoded-credential-formats
EP_HOST=[https://user:password@your.elastic.host.xyz]
// ok: hardcoded-credential-formats
An url looks like this: `https://username:password@your.elastic.host.xyz`
""", langs=("generic",), conf="HIGH", impact="HIGH")

# --------------------------------------------------------------------------- #
INTEGRITY_RX = r"(?is).*(hash_hmac|sodium_crypto_|openssl_digest\(|-gcm)"
add(CAT, "weak-encryption", "WARNING",
    "Weak or misused encryption. Possible causes: a broken cipher/mode (ECB, DES, RC4, Blowfish), "
    "mcrypt, a static or key-derived IV, key material derived from server facts (php_uname/gethostname) "
    "or an empty key, or CBC/CTR without integrity protection. Without a MAC the ciphertext can be "
    "bit-flipped (e.g. to swap a KVK/BSN in a hidden field). Use sodium_crypto_secretbox() or "
    "aes-256-gcm with a random IV and a key from the environment.",
    {"pattern-either": [
        PS(P("$F($D, $M, ...)"), R("$F", r"^openssl_(encrypt|decrypt)$"),
           R("$M", r"""(?i)^['"].*(ecb|des|rc2|rc4|bf-|blowfish|cast5|idea|seed).*['"]$""")),
        PS(P("$F(...)"), R("$F", r"^mcrypt_\w+$")),
        PS(P("openssl_encrypt($D, $M, $K, $O, $IV, ...)"),
           R("$IV", r"""(?s)^(['"].*['"]|str_repeat\(.*\)|substr\(\s*(md5|sha1|hash)\(.*|(md5|sha1)\(.*)$""")),
        PS(P("$F($D, $M, $K, ...)"), R("$F", r"^openssl_(encrypt|decrypt)$"),
           R("$K", r"""(?i)^(.*(php_uname|gethostname|php_sapi_name|\$_SERVER\[\s*['"](SERVER_NAME|HTTP_HOST)).*|['"]{2})$""")),
        # CBC/CTR without a MAC. Integrity counts only when it is in the same function/method/closure.
        PS(P("openssl_encrypt($D, $M, ...)"), R("$M", r"""(?i)^['"]aes-\d+-(cbc|ctr|cfb\d*|ofb)['"]$"""),
           *[{"pattern-not-inside": {"patterns": [P(fn), R("$...BODY", INTEGRITY_RX)]}} for fn in (
               "function $FN(...) { $...BODY; }",
               "function (...) { $...BODY; }",
               "function (...) use ($U1) { $...BODY; }",
               "function (...) use ($U1, $U2) { $...BODY; }",
               "function (...) use ($U1, $U2, $U3) { $...BODY; }")]),
    ]},
    "A02", "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
    """<?php
class Cryptor {
    public function encrypt($data) {
        // ruleid: weak-encryption
        return openssl_encrypt($data, 'aes-128-ctr', $this->key, 0, $this->iv);
    }
}
// ruleid: weak-encryption
$c = openssl_encrypt($d, 'AES-256-ECB', $key);
// ruleid: weak-encryption
$k = openssl_decrypt($d, $this->cipher, php_uname(), 0, $iv);
// ruleid: weak-encryption
$c = openssl_encrypt($d, 'des-ede3-cbc', $key, 0, $iv);
// ruleid: weak-encryption
$c = openssl_encrypt($d, 'bf-cbc', $key, 0, $iv);
// ruleid: weak-encryption
$c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC, $iv);
// ruleid: weak-encryption
$c = openssl_encrypt($d, $this->method, $key, 0, str_repeat("\\0", 16));
// ruleid: weak-encryption
$c = openssl_encrypt($d, $this->method, $key, 0, substr(md5($key), 0, 16));
// ruleid: weak-encryption
$p = openssl_decrypt($d, $this->method, '', 0, $iv);
// ruleid: weak-encryption
$c = openssl_encrypt($d, $this->method, md5($_SERVER['HTTP_HOST']), 0, $iv);
// ok: weak-encryption
$c = openssl_encrypt($d, $this->method, $this->key, OPENSSL_RAW_DATA, random_bytes(12), $tag);
// ok: weak-encryption
$p = openssl_decrypt($d, $this->method, getenv('APP_CRYPT_KEY'), OPENSSL_RAW_DATA, $iv, $tag);
class EncryptThenMac {
    public function seal($data) {
        // ok: weak-encryption
        $c = openssl_encrypt($data, 'aes-256-cbc', $this->key, OPENSSL_RAW_DATA, $iv);
        if ($c !== false) {
            return $iv . $c . hash_hmac('sha256', $iv . $c, $this->mac_key, true);
        }
    }
    public function legacy($data) {
        // An HMAC in another method of the same file does not protect this ciphertext.
        // ruleid: weak-encryption
        return openssl_encrypt($data, 'aes-256-cbc', $this->key, 0, $iv);
    }
    public function pick($data) {
        $cipher = in_array('AES-256-GCM', openssl_get_cipher_methods(), true) ? 'AES-256-GCM' : null;
        // ok: weak-encryption
        return $cipher ? openssl_encrypt($data, $cipher, $this->key, 0, $iv, $tag) : openssl_encrypt($data, 'AES-256-CBC', $this->key, 0, $iv);
    }
}
$box = function ($data) use ($key) {
    // ok: weak-encryption
    return openssl_encrypt($data, 'aes-128-ctr', $key, 0, $iv) . sodium_crypto_auth($data, $key);
};
""", )

# --------------------------------------------------------------------------- #
add(CAT, "crypto-key-silent-fallback", "ERROR",
    "An encryption/HMAC key property is silently set to an empty string (e.g. when the configured key "
    "has the wrong length). Anyone can then compute valid MACs and ciphertexts and forge tokens: SSO "
    "login tokens, signed links, encrypted BSN/KVK values. Throw an exception or refuse to operate when "
    "the key is missing or invalid.",
    {"patterns": [
        EITHER("$this->$P = '';", "$this->$P = \"\";", "$this->$P = null;"),
        R("$P", r"(?i).*(key|secret)$"),
        # The same class/trait must use the key for crypto (not merely some other class in the file).
        EITHER(*[{"pattern-inside": f"{kw} $C {{\n  ...\n  function $M(...) {{ ... <... $CRYPTO(...) ...>; ... }}\n  ...\n}}"}
                 for kw in ("class", "trait")]),
        R("$CRYPTO", r"^\\?(openssl_(en|de)crypt|hash_hmac|sodium_crypto_\w+)$"),
        # Wiping the key when the object is torn down or the session ends is intended.
        {"pattern-not-inside": PS(P("function $WIPE(...) { ... }"),
                                  R("$WIPE", r"(?i)^(__destruct|(clear|reset|wipe|forget|flush|purge|destroy|revoke|"
                                             r"logout|log_out|logOut|signout|sign_out|signOut|unset|erase|zero|close)\w*)$"))},
    ]},
    "A02", "CWE-321: Use of Hard-coded Cryptographic Key",
    """<?php
class Crypt {
    public function __construct(string $encryption_key) {
        if (mb_strlen($encryption_key, '8bit') === 32) {
            $this->encryption_key = $encryption_key;
        } else {
            // ruleid: crypto-key-silent-fallback
            $this->encryption_key = '';
        }
    }
    public function decrypt($v) { return openssl_decrypt($v, 'AES-256-CBC', $this->encryption_key); }
}
class Signer {
    // ok: crypto-key-silent-fallback
    private string $hmac_secret = '';
    public function __construct(?string $secret) {
        if ($secret === null || strlen($secret) < 32) {
            // ruleid: crypto-key-silent-fallback
            $this->hmac_secret = null;
            return;
        }
        // ok: crypto-key-silent-fallback
        $this->hmac_secret = $secret;
        // ok: crypto-key-silent-fallback
        $this->key_id = '';
    }
    public function setKey(string $key) {
        if (strlen($key) !== 32) {
            // ok: crypto-key-silent-fallback
            throw new InvalidArgumentException('Invalid key length');
        }
        // ruleid: crypto-key-silent-fallback
        $this->signingKey = "";
    }
    public function sign($v) { return hash_hmac('sha256', $v, $this->hmac_secret); }
    public function clear(): void {
        // ok: crypto-key-silent-fallback
        $this->hmac_secret = null;
    }
    public function __destruct() {
        // ok: crypto-key-silent-fallback
        $this->signingKey = '';
    }
    public function logout() {
        // ok: crypto-key-silent-fallback
        $this->hmac_secret = null;
    }
}
class TransientCache {
    public function __construct() {
        // No crypto in this class; the Crypt class above does not make this a crypto key.
        // ok: crypto-key-silent-fallback
        $this->cache_key = '';
    }
}
""", conf="MEDIUM", impact="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "jwt-decoded-without-signature-verification", "WARNING",
    "A JWT/ID token is split on '.' and its payload base64-decoded by hand, and this function never "
    "verifies the signature. Claims such as sub, bsn, acr or exp in an unverified token can be forged. "
    "Verify the token with a JWT library (firebase/php-jwt JWT::decode with the IdP's JWKS, "
    "lcobucci/jwt validator) and check iss, aud, exp and nonce.",
    {"patterns": [
        EITHER("base64_decode(...)",
               PS(P("$F(...)"), R("$F", r"(?i).*(base64_?url_?decode|b64.*decode|urlsafe.*decode)"))),
        EITHER(
            {"pattern-inside": "$P = explode('.', $T);\n...\n"},
            {"pattern-inside": "list($H, $PL, $S) = explode('.', $T);\n...\n"},
            {"pattern-inside": "list($H, $PL) = explode('.', $T);\n...\n"},
            {"pattern-inside": "[$H, $PL, $S] = explode('.', $T);\n...\n"},
            {"pattern-inside": "[$H, $PL] = explode('.', $T);\n...\n"},
            {"pattern-inside": "$F(<... explode('.', $T) ...>)"},
        ),
        {"pattern-not-inside": {"patterns": [
            EITHER(
                {"pattern-inside": "function $FN(...) { ... <... $CHK(...) ...>; ... }"},
                {"pattern-inside": "function $FN(...) { ... <... $O->$CHK(...) ...>; ... }"},
                {"pattern-inside": "function $FN(...) { ... <... $C::$CHK(...) ...>; ... }"},
            ),
            R("$CHK", r"(?i)^(.*verify.*|.*validate.*|decode|hash_equals|openssl_verify|sodium_crypto_sign_verify_detached)$"),
        ]}},
    ]},
    "A02", "CWE-347: Improper Verification of Cryptographic Signature",
    """<?php
function claims($id_token) {
    $parts = explode('.', $id_token);
    // ruleid: jwt-decoded-without-signature-verification
    return json_decode(base64_decode($parts[1]), true);
}
function claims2($jwt) {
    // ruleid: jwt-decoded-without-signature-verification
    return json_decode(base64_decode(explode('.', $jwt)[1]));
}
function verified($jwt, $keys) {
    $decoded = JWT::decode($jwt, $keys);
    $parts = explode('.', $jwt);
    // ok: jwt-decoded-without-signature-verification
    $header = json_decode(base64_decode($parts[0]));
}
function claims3($token) {
    [$header, $payload] = explode('.', $token);
    // ruleid: jwt-decoded-without-signature-verification
    return json_decode(base64url_decode($payload), true);
}
function claims4($token) {
    list($h, $payload, $sig) = explode('.', $token);
    // ruleid: jwt-decoded-without-signature-verification
    $claims = json_decode(base64_decode(strtr($payload, '-_', '+/')), true);
    return $claims['bsn'];
}
function verifiedManually($token, $pub) {
    [$h, $p, $s] = explode('.', $token);
    if (openssl_verify("$h.$p", base64url_decode($s), $pub, OPENSSL_ALGO_SHA256) !== 1) {
        throw new Exception('Invalid signature');
    }
    // ok: jwt-decoded-without-signature-verification
    return json_decode(base64url_decode($p), true);
}
function verifiedHelper($token) {
    $this->validateSignature($token);
    $parts = explode('.', $token);
    // ok: jwt-decoded-without-signature-verification
    return json_decode(base64_decode($parts[1]), true);
}
function dataUri($uri) {
    [$meta, $data] = explode(',', $uri);
    // ok: jwt-decoded-without-signature-verification
    return base64_decode($data);
}
""")

# --------------------------------------------------------------------------- #
add(CAT, "openssl-verify-result-misuse", "ERROR",
    "openssl_verify() returns 1 (valid), 0 (invalid) or -1/false (error). -1 is truthy, so a loose check "
    "accepts a signature that could not be verified, for example after a malformed key or algorithm "
    "confusion. Compare strictly: openssl_verify(...) === 1.",
    {"pattern-either": [
        P("if (openssl_verify(...)) { ... }"),
        P("if (!openssl_verify(...)) { ... }"),
        P("openssl_verify(...) == true"),
        P("openssl_verify(...) == false"),
        P("openssl_verify(...) != 0"),
        P("openssl_verify(...) !== 0"),
        P("openssl_verify(...) > -1"),
        P("(bool) openssl_verify(...)"),
        P("$R = openssl_verify(...);\n...\nif ($R) { ... }"),
        P("$R = openssl_verify(...);\n...\nif (!$R) { ... }"),
    ]},
    "A02", "CWE-347: Improper Verification of Cryptographic Signature",
    """<?php
// ruleid: openssl-verify-result-misuse
if (openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256)) { accept(); }
// ruleid: openssl-verify-result-misuse
if (!openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256)) { wp_die('Bad signature'); }
// ruleid: openssl-verify-result-misuse
$valid = openssl_verify($xml, $sig, $cert, 'sha256WithRSAEncryption');
if ($valid) { login(); }
// ruleid: openssl-verify-result-misuse
return openssl_verify($data, $sig, $pub) != 0;
// ruleid: openssl-verify-result-misuse
$ok = (bool) openssl_verify($data, $sig, $pub);
// ok: openssl-verify-result-misuse
if (openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256) === 1) { accept(); }
// ok: openssl-verify-result-misuse
$result = openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256);
if ($result !== 1) { throw new RuntimeException('Invalid signature'); }
// ok: openssl-verify-result-misuse
if (openssl_verify($data, $sig, $pub) == 1) { accept(); }
""", conf="HIGH", impact="HIGH")

# --------------------------------------------------------------------------- #
add(CAT, "weak-signature-algorithm", "WARNING",
    "Signature/digest uses SHA-1 or MD5, or a JWT with alg 'none'. SHA-1 signatures on SAML "
    "AuthnRequests/assertions are deprecated (and refused by DigiD/eHerkenning profiles that require "
    "SHA-256). 'none' disables the signature entirely. Use RSA-SHA256 or stronger.",
    {"pattern-either": [
        P("XMLSecurityKey::RSA_SHA1"), P("XMLSecurityDSig::SHA1"), P("OPENSSL_ALGO_SHA1"), P("OPENSSL_ALGO_MD5"),
        P("OPENSSL_ALGO_MD4"),
        PS(P("JWT::encode($P, $K, $A, ...)"), R("$A", r"""(?i)^['"]none['"]$""")),
        PS(P("[..., $K => $V, ...]"), R("$K", r"""^['"]alg['"]$"""), R("$V", r"""(?i)^['"]none['"]$""")),
        {"pattern-regex": r"http://www\.w3\.org/2000/09/xmldsig#(rsa|dsa|hmac)-sha1"},
    ]},
    "A02", "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
    """<?php
// ruleid: weak-signature-algorithm
$key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA1, ['type' => 'private']);
// ruleid: weak-signature-algorithm
openssl_sign($data, $sig, $pk, OPENSSL_ALGO_SHA1);
// ruleid: weak-signature-algorithm
$dsig->addReference($doc, XMLSecurityDSig::SHA1, ['http://www.w3.org/2000/09/xmldsig#enveloped-signature']);
// ruleid: weak-signature-algorithm
$ok = openssl_verify($data, $sig, $pub, OPENSSL_ALGO_MD5);
// ruleid: weak-signature-algorithm
$jwt = JWT::encode($payload, '', 'none');
// ruleid: weak-signature-algorithm
$header = ['typ' => 'JWT', 'alg' => 'none'];
// ruleid: weak-signature-algorithm
$settings['security']['signatureAlgorithm'] = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
// ok: weak-signature-algorithm
$key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, ['type' => 'private']);
// ok: weak-signature-algorithm
openssl_sign($data, $sig, $pk, OPENSSL_ALGO_SHA256);
// ok: weak-signature-algorithm
$jwt = JWT::encode($payload, $key, 'RS256');
// ok: weak-signature-algorithm
$settings['security']['digestAlgorithm'] = 'http://www.w3.org/2001/04/xmlenc#sha256';
""")

# --------------------------------------------------------------------------- #
URL_RX = (r"""^['"]http://(?!(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|[\w.-]*\.(local|test|localhost|lndo\.site|ddev\.site)|"""
          r"""example\.(com|org|net)|www\.w3\.org|schemas\.|ns\.adobe\.com|purl\.org|xmlns\.com|www\.opengis\.net|json-schema\.org)[/:'"]).*""")
HTTP_VERBS = r"^(get|post|put|patch|delete|head|request|send|getAsync|postAsync|requestAsync)$"
add(CAT, "insecure-http-url", "WARNING",
    "A plain http:// URL is used for an API call, base URL or script/style asset. Traffic (including "
    "API keys, tokens and personal data) travels unencrypted and can be modified in transit, and loaded "
    "scripts can be replaced. Use https://.",
    {"pattern-either": [
        PS(P("$F($U, ...)"), R("$F", r"^\\?(wp_remote_get|wp_remote_post|wp_remote_head|wp_remote_request|wp_safe_remote_get|wp_safe_remote_post|wp_safe_remote_request|wp_safe_remote_head|download_url|curl_init|file_get_contents|fopen|get_headers|fetch_feed)$"), R("$U", URL_RX)),
        PS(P("$F($H, $U, ...)"), R("$F", r"^wp_(enqueue|register)_(script|style)$"), R("$U", URL_RX)),
        PS(P("curl_setopt($C, CURLOPT_URL, $U)"), R("$U", URL_RX)),
        PS(P("Http::$M($U, ...)"), R("$U", URL_RX)),
        PS(P("$C->$M($U, ...)"), R("$C", r"(?is)^(\\?Http::.*|.*(client|guzzle|http))$"), R("$M", HTTP_VERBS), R("$U", URL_RX)),
        PS(P("[..., $K => $U, ...]"), R("$K", r"""(?i)^['"](base_uri|base_url|api_url|apiurl|endpoint|api_endpoint|host|uri)['"]$"""), R("$U", URL_RX), {"focus-metavariable": "$U"}),
        PS(P("define($K, $U)"), R("$K", r"(?i).*(url|endpoint|host|uri|base)"), R("$U", URL_RX)),
        PS(P("const $K = $U;"), R("$K", r"(?i).*(url|endpoint|host|uri|base)"), R("$U", URL_RX)),
    ]},
    "A02", "CWE-319: Cleartext Transmission of Sensitive Information",
    """<?php
// ruleid: insecure-http-url
$r = wp_remote_get('http://api.laposta.nl/v2/member');
// ruleid: insecure-http-url
define('UBEEO_API_URL', 'http://feeds.ubeeo.nl/api');
// ruleid: insecure-http-url
wp_enqueue_script('maps', 'http://maps.googleapis.com/maps/api/js', [], null);
// ok: insecure-http-url
$r = wp_remote_get('https://api.laposta.nl/v2/member');
// ruleid: insecure-http-url
$r = \\wp_remote_post('http://api.vendor.nl/v1/subscribe', ['body' => $data]);
// ruleid: insecure-http-url
$res = Http::withToken($token)->get('http://api.vendor.nl/v1/cases');
// ruleid: insecure-http-url
$res = Http::get('http://api.vendor.nl/v1/cases');
// ruleid: insecure-http-url
$res = $this->client->post('http://api.vendor.nl/v1/cases', ['json' => $payload]);
// ruleid: insecure-http-url
curl_setopt($ch, CURLOPT_URL, 'http://api.vendor.nl/v1/cases');
// ruleid: insecure-http-url
$client = new Client(['base_uri' => 'http://api.vendor.nl/v1/']);
class Endpoints {
    // ruleid: insecure-http-url
    const API_BASE = 'http://api.vendor.nl';
}
// ok: insecure-http-url
$r = wp_remote_get('http://localhost:9200/_cluster/health');
// ok: insecure-http-url
$r = wp_remote_get('http://mysite.ddev.site/wp-json/wp/v2/posts');
// ok: insecure-http-url
const SVG_NS_URI = 'http://www.w3.org/2000/svg';
// ok: insecure-http-url
$r = wp_remote_get($scheme . '://api.vendor.nl/v1/member');
// ok: insecure-http-url
$link = 'http://api.vendor.nl/docs';
""")
