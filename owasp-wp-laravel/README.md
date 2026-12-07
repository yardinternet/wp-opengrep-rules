# OWASP Top 10 rules for WordPress + Laravel

89 opengrep rules for WordPress plugins and themes, including ones that use Laravel components
(Illuminate, Blade, Acorn/Sage). All ten OWASP categories are covered; see [RULES.md](RULES.md).

## Run

```sh
opengrep scan --config path/to/wp-opengrep-rules/owasp-wp-laravel \
  --exclude vendor --exclude vendor-prefixed --exclude node_modules --exclude build --exclude dist \
  path/to/plugin
```

| Severity | Meaning |
|---|---|
| ERROR | High-confidence vulnerability. Fix it or justify it. |
| WARNING | Likely vulnerability. Review it. |
| INFO | Audit aid (attack surface, weak patterns that are often fine). Not a CI gate. |

Add `--severity ERROR --severity WARNING` for actionable results only.

## Edit

The rule YAML, its fixtures and `RULES.md` are generated from `tools/rules_*.py`; shared sources
and sanitizers are in `tools/common.py`. Don't edit the YAML.

```sh
python3 tools/build.py                       # regenerate
for d in a*/; do opengrep test "$d"; done    # run every fixture
```

## Limits

- Taint does not cross files. The rules marked *intra-file* in [RULES.md](RULES.md) follow it across
  functions within a file (getters, helpers the input is passed to, return values); the others only
  within one function.
- opengrep resolves a plain `update_post_meta()` call inside a class that has its own
  `update_post_meta()` method (a hook callback) to that method. Findings whose trace goes through
  such a call are false positives. Run with `--dataflow-traces` to see the trace.
- Sanitizers and nonce/capability checks are recognised by name, in the same function.
- JS rules skip built bundles (`public/**/*.js`, `htmx*.js`).
- Business-logic flaws (IDOR, trusted hidden fields) need a human.

## Tuning log

- 2026-12-07: 18 taint rules follow flows across functions within a file (`taint_intrafile`). On 85
  Yard packages and plugins this found 13 more flows and removed 3 false positives. The new flows
  include the ubeeo-ats SSO login (`wp_set_auth_cookie` with a user from the token),
  the zaak identificatie that reaches the ZGW filter in a helper, and documents written to a
  file named by a query var in plugin-owc-mijn-services. The rules that time out on recursive REST
  controllers, and `wp-state-change-without-nonce-or-capability`, are not changed (see
  `tools/common.py`).
- 2026-12-07: `wp-privilege-escalation-via-input` accepts a class-constant prefix
  (`self::PREFIX . $id`) and a hashed key (`md5($id)`) as safe. `path-traversal` treats
  `finfo_buffer()`/`finfo_file()`/`mime_content_type()` output as safe. The XSS rules no longer
  treat `return $result;` as returning HTML.
