---
name: owasp-scan
description: Scan a WordPress plugin/theme or Laravel-based WordPress project for OWASP Top 10 vulnerabilities with the opengrep rules in wp-opengrep-rules, then triage each finding (real issue, false positive, needs context) and propose fixes. Use when asked to security-scan, OWASP-check or opengrep a plugin, theme or package, or to review the findings of such a scan.
---

# OWASP scan with wp-opengrep-rules

Runs the 89 `owasp-wp-laravel` rules on a project and triages what they report. A finding is a
lead, not a verdict: read the code before calling anything a vulnerability.

## 1. Scan

```bash
<skill-dir>/scan.sh <path-to-project> [--severity "ERROR WARNING"] [--baseline <git-ref>] [--out <file.json>]
```

- `<skill-dir>` is this skill's base directory. The script finds the rules itself.
- Default severity is all three. Start with `--severity "ERROR WARNING"` on a large project; add
  `INFO` (audit aids: public REST routes, nopriv AJAX, unescaped echoes) for a full review.
- `--baseline main` reports only findings that are new compared with that git ref. Use it when the
  user asks about a branch or pull request.
- vendor, vendor-prefixed, node_modules, build, dist, tests and `*.min.js` are excluded.
- The JSON written to `--out` has each finding's message and matched lines; read it instead of
  re-running the scan.

If opengrep is missing, tell the user and link https://github.com/opengrep/opengrep#installation.

## 2. Triage

For every ERROR and WARNING finding (and INFO when asked):

1. Open the file around the reported line, and follow the value back to where it comes from and
   forward to where it is used. For a taint finding, `extra.dataflow_trace` in the JSON gives the
   path from source to sink; for rules marked *intra-file* in `RULES.md` it can run through other
   functions of the same file (a getter, a helper the input is passed to). No rule follows calls
   into other files: check callers there when the source or the check might live there.
   A trace that enters a method with the same name as a global WordPress function (a hook callback
   such as `Importer::update_post_meta`) through a plain `update_post_meta(...)` call is an engine
   error: that call is the WordPress function, so the finding is a false positive.
2. Read the rule's `message` (in the JSON, or `owasp-wp-laravel/<category>/<rule>.yml`) for what it
   is meant to catch.
3. Classify it:
   - **Real**: user-controlled or untrusted data reaches the sink without an adequate check.
   - **False positive**: the data is safe (constant, cast to int, allow-listed, escaped by a helper
     the rule doesn't know), or a guard exists that the rule can't see.
   - **Needs context**: depends on deployment, configuration or a caller you cannot see. Say what
     would decide it.
4. For real issues, give the concrete fix in the project's style: the WordPress function
   (`esc_url`, `$wpdb->prepare`, `wp_verify_nonce` + `current_user_can`, `wp_safe_redirect`, ...) or
   Laravel equivalent (bindings, `$request->validate`, `$fillable`).

## 3. Report

- Group by severity, real issues first. Per finding: `file:line`, rule, one sentence on why it is
  real or not, and the fix.
- End with the counts: real / false positive / needs context.
- Don't change the project's code unless the user asks. When they do, change one finding at a time
  and re-run the scan on that file to confirm it is gone.
- Recurring false positives point at a rule to improve: offer to fix the rule with the
  `maintain-rules` skill (in the wp-opengrep-rules repository), and include the code that triggered
  it.

Treat secrets found in the code with care: name the file and line, never repeat the value.
