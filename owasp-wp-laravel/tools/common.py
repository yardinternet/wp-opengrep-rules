"""Shared building blocks for the OWASP WordPress + Laravel opengrep rules.

opengrep does not resolve YAML anchors, so the taint sources and sanitizers that
many rules share live here and are expanded into every generated rule file.
Edit the rules in rules.py, then run `python3 tools/build.py`.
"""

# --------------------------------------------------------------------------- #
import re

# Tiny YAML emitter (no PyYAML dependency). Scalars are single-quoted, which is
# safe for every opengrep pattern; multi-line strings become block scalars.
# --------------------------------------------------------------------------- #


def _scalar(v, ind):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if "\n" in s:
        body = s if s.endswith("\n") else s + "\n"
        pad = "  " * (ind + 1)
        return "|\n" + "".join(pad + line + "\n" if line else "\n" for line in body[:-1].split("\n")).rstrip("\n")
    if re.fullmatch(r"[A-Za-z][\w\-./]*", s) and s.lower() not in _YAML_WORDS:
        return s
    return "'" + s.replace("'", "''") + "'"


_YAML_WORDS = {"y", "n", "yes", "no", "on", "off", "true", "false", "null", "~"}


def emit(o, ind=0):
    sp = "  " * ind
    out = []
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(v, (dict, list)):
                if not v:
                    out.append(f"{sp}{k}: {'{}' if isinstance(v, dict) else '[]'}")
                else:
                    out.append(f"{sp}{k}:")
                    out.append(emit(v, ind + 1))
            else:
                out.append(f"{sp}{k}: {_scalar(v, ind)}")
    elif isinstance(o, list):
        for item in o:
            if isinstance(item, dict):
                block = emit(item, ind + 1)
                out.append(sp + "- " + block[len(sp) + 2:])
            elif isinstance(item, list):
                block = emit(item, ind + 1)
                out.append(sp + "- " + block.lstrip())
            else:
                out.append(f"{sp}- {_scalar(item, ind)}")
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# Pattern helpers
# --------------------------------------------------------------------------- #


def P(p):
    return {"pattern": p}


def R(mv, rx):
    return {"metavariable-regex": {"metavariable": mv, "regex": rx}}


def PS(*ps):
    return {"patterns": list(ps)}


def EITHER(*ps):
    return {"pattern-either": [p if isinstance(p, dict) else P(p) for p in ps]}


def FN(*names):
    """Call to any of the named functions."""
    return PS(P("$FN(...)"), R("$FN", r"^\\?(" + "|".join(names) + ")$"))


def FOCUS(pattern, mv, *extra):
    return PS(P(pattern) if isinstance(pattern, str) else pattern, *extra, {"focus-metavariable": mv})


# --------------------------------------------------------------------------- #
# OWASP mapping (2021 and 2025 editions)
# --------------------------------------------------------------------------- #

OWASP = {
    "A01": ["A01:2021 - Broken Access Control", "A01:2025 - Broken Access Control"],
    "A02": ["A02:2021 - Cryptographic Failures", "A04:2025 - Cryptographic Failures"],
    "A03": ["A03:2021 - Injection", "A05:2025 - Injection"],
    "A04": ["A04:2021 - Insecure Design", "A06:2025 - Insecure Design"],
    "A05": ["A05:2021 - Security Misconfiguration", "A02:2025 - Security Misconfiguration"],
    "A06": ["A06:2021 - Vulnerable and Outdated Components", "A03:2025 - Software Supply Chain Failures"],
    "A07": ["A07:2021 - Identification and Authentication Failures", "A07:2025 - Authentication Failures"],
    "A08": ["A08:2021 - Software and Data Integrity Failures", "A08:2025 - Software or Data Integrity Failures"],
    "A09": ["A09:2021 - Security Logging and Monitoring Failures", "A09:2025 - Security Logging and Alerting Failures"],
    "A10": ["A10:2021 - Server-Side Request Forgery (SSRF)", "A01:2025 - Broken Access Control"],
    "EXC": ["A05:2021 - Security Misconfiguration", "A10:2025 - Mishandling of Exceptional Conditions"],
}

TAINT_OPTIONS = {"taint_assume_safe_numbers": True, "taint_assume_safe_booleans": True}

# Cross-function taint inside one file (opengrep `taint_intrafile`): a value read by a getter
# ($this->term() returning $_GET['s']) reaches a sink in the caller, request data passed to a helper
# reaches the sink inside it, and a helper that escapes its argument is seen as escaping. Flows
# across files are still not followed.
#
# Left off on purpose:
# - wp-state-change-without-nonce-or-capability: it asks whether the function holding the write
#   checks a nonce/capability, so a write in a helper of a checked handler would be reported.
# - ssrf, ssrf-from-stored-url, code-injection, wp-sql-injection-in-prepare,
#   wp-query-visibility-from-input: they time out on mutually recursive REST controllers
#   (prepare_item_for_response <-> prepare_location_for_response with $request passed along).
#
# Engine limit: an unqualified call foo() inside a class that has a method foo() is analysed as a
# call to that method. WordPress hook callbacks are often named after their hook
# (Importer::update_post_meta), so a flow "into" such a method can be wrong: check the trace.
INTRAFILE = {"taint_intrafile": True}

PATHS = {
    "exclude": [
        "**/vendor/**",
        "**/vendor-prefixed/**",
        "**/node_modules/**",
        "**/Dependencies/**",
        "**/plugin-update-checker/**",
        "**/jquery.*.js",
        "**/moxie*.js",
        "**/plupload*.js",
        # Scanner output: a previous SARIF/JSON report quotes the very code it flagged.
        "**/*.sarif",
        # Test code (PHPUnit, Jest/Vitest) builds hostile input on purpose.
        "**/tests/**",
        "**/__tests__/**",
        "**/*.test.*",
        "**/*.spec.*",
    ]
}

# --------------------------------------------------------------------------- #
# Taint sources
# --------------------------------------------------------------------------- #

SERVER_USER_KEYS = (
    r"""^['"](HTTP_\w+|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO|ORIG_PATH_INFO|"""
    r"""PATH_TRANSLATED|REDIRECT_URL|SCRIPT_URI|CONTENT_TYPE)['"]$"""
)

# Plain PHP + WordPress + Gravity Forms request input.
SRC_PHP = [
    P("$_GET"),
    P("$_POST"),
    P("$_REQUEST"),
    P("$_COOKIE"),
    P("$_FILES"),
    PS(P("$_SERVER[$K]"), R("$K", SERVER_USER_KEYS)),
    P("file_get_contents('php://input')"),
    P("getallheaders()"),
    P("filter_input($T, $N)"),
    PS(P("filter_input($T, $N, $F, ...)"), R("$F", r"^(FILTER_UNSAFE_RAW|FILTER_DEFAULT)$")),
    P("rgpost(...)"),
    P("rgget(...)"),
    P("get_query_var(...)"),
]

# WP_REST_Request accessors.
SRC_REST = [
    PS(
        P("$R->$M(...)"),
        R("$M", r"^(get_param|get_params|get_json_params|get_body_params|get_query_params|get_url_params|get_file_params|get_body|get_header|get_headers)$"),
    ),
    PS(P("$R[$K]"), R("$R", r"(?i)^\$\w*req(uest)?$")),
]

# Laravel / Symfony HttpFoundation request input.
SRC_LARAVEL = [
    PS(
        P("$R->$M(...)"),
        R("$R", r"(?i)^(\$\w*request|\$this->request|request\(\))(->(query|request|headers|cookies|files|server|attributes))?$"),
        R("$M", r"^(input|query|post|get|all|only|except|cookie|header|json|route|string|str|collect|getContent|getUri|getRequestUri|getQueryString|fullUrl|fullUrlWithQuery|url|path|server|file|allFiles|keys|getClientOriginalName)$"),
    ),
    P("request($K, ...)"),
    PS(P("Request::$M(...)"), R("$M", r"^(input|query|post|get|all|only|except|cookie|header|json|fullUrl|url|path|getContent)$")),
    PS(P("Input::$M(...)"), R("$M", r"^(get|all|only|except)$")),
]

SRC_WEB = SRC_PHP + SRC_REST + SRC_LARAVEL

# Superglobals only: used where WP REST / Laravel already enforce CSRF protection.
SRC_FORM = [P("$_GET"), P("$_POST"), P("$_REQUEST"), P("rgpost(...)"), P("rgget(...)")]

# Data that came back from a remote HTTP API.
SRC_REMOTE = [
    P("wp_remote_retrieve_body(...)"),
    P("wp_remote_retrieve_header(...)"),
    P("curl_exec(...)"),
    P("$R->getBody()"),
    PS(P("$R->$M()"), R("$R", r"(?i)^\$\w*(response|res|result)$"), R("$M", r"^(json|body|object|collect|getContent)$")),
]

# Block / shortcode attributes: writable by every user who can edit posts (contributor+).
SRC_ATTRIBUTES = [
    P("shortcode_atts(...)"),
    PS(P("$A[$K]"), R("$A", r"^\$(atts|attributes|attrs|block_attributes)$")),
    PS(P("$B->attributes[$K]"), R("$B", r"^\$(block|this->block)$")),
]

# --------------------------------------------------------------------------- #
# Sanitizers
# --------------------------------------------------------------------------- #

SAN_NUM = [
    FN("intval", "absint", "floatval", "boolval", "count", "wp_parse_id_list", "sanitize_key",
       "wp_hash", "md5", "sha1", "hash", "hash_hmac", "crc32", "strlen", "ctype_digit", "is_numeric",
       "isset", "empty", "in_array", "array_key_exists", "wp_verify_nonce", "hash_equals"),
    P("(int) $X"),
    P("(float) $X"),
    P("(bool) $X"),
    PS(P("array_map($F, ...)"), R("$F", r"""^['"](intval|absint|floatval)['"]$""")),
]

ESCAPERS = [
    "esc_html", "esc_attr", "esc_url", "esc_url_raw", "esc_js", "esc_textarea", "esc_xml",
    "esc_html__", "esc_attr__", "esc_html_x", "esc_attr_x", "wp_kses", "wp_kses_post", "wp_kses_data",
    "wp_kses_one_attr", "wp_kses_post_deep", "htmlspecialchars", "htmlentities", "wp_strip_all_tags",
    # WordPress/ACF helpers that return attributes already escaped with esc_attr().
    "get_block_wrapper_attributes", "acf_esc_attrs", "acf_esc_html",
    "sanitize_text_field", "sanitize_textarea_field", "sanitize_email", "sanitize_title",
    "sanitize_title_with_dashes", "sanitize_file_name", "sanitize_html_class", "sanitize_hex_color",
    "sanitize_hex_color_no_hash", "sanitize_user", "sanitize_mime_type", "sanitize_url", "tag_escape",
    "json_encode", "wp_json_encode", "e", "urlencode", "rawurlencode", "http_build_query",
    "number_format", "number_format_i18n", "date", "gmdate", "wp_date", "date_i18n", "base64_encode",
    "bin2hex",
]

# Value checked against a fixed list and replaced by a default otherwise:
#   in_array($tag, ['h2', 'h3'], true) ? $tag : 'h2'
# and helpers whose name says they return an allow-listed value (Render::headingTag(), sanitizeX(), ...).
# Taint is intra-file, so a helper's body is not seen: the name is the signal.
SAN_ALLOWLIST = [
    P("in_array($X, $L, true) ? $X : $D"),
    PS(EITHER("$C::$M(...)", "$O->$M(...)"),
       R("$M", r"(?i)^(\w*(allowed|allowlist|whitelist|sanitiz|escape)\w*|\w*Tag(Name)?)$")),
    # Helpers that can only return a boolean/number ('true'/'false', 0/1): Render::bool(), toInt(), ...
    PS(EITHER("$C::$M(...)", "$O->$M(...)"),
       R("$M", r"^(bool|boolean|int|integer|to(Bool|Boolean|Int|Integer)|(is|has|can)[A-Z]\w*)$")),
]

# Blade views escape {{ }} themselves; a rendered view is HTML that was escaped when it was built.
SAN_VIEW = [FN("view"), P("View::make(...)")]

# strip_tags() only neutralises markup without an allow-list. strip_tags($x, '<p><a>') keeps every
# attribute of the allowed tags (<p onmouseover=...>), so it is not a sanitizer.
SAN_XSS = SAN_NUM + [FN(*ESCAPERS), P("strip_tags($X)")] + SAN_ALLOWLIST + SAN_VIEW


def collector():
    """Return (RULES, add) for a rules module."""
    rules = []

    def add(cat, rid, sev, msg, body, owasp, cwe, test, ext="php", conf="MEDIUM", impact="MEDIUM",
            likelihood="MEDIUM", sub="vuln", refs=(), langs=("php",), paths=PATHS):
        rules.append(dict(cat=cat, id=rid, severity=sev, message=msg, body=body, owasp=owasp, cwe=cwe,
                          test=test, ext=ext, confidence=conf, impact=impact, likelihood=likelihood,
                          sub=sub, refs=list(refs), langs=list(langs), paths=paths))

    return rules, add
