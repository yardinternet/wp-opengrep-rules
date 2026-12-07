---
name: maintain-rules
description: Add, fix or tune opengrep rules in the wp-opengrep-rules repository (owasp-wp-laravel rule set) - new rules, false positives, missed cases, shared taint sources and sanitizers, and their ruleid/ok test fixtures. Use for any change to the rules in this repository, including a false positive or miss reported from an owasp-scan.
---

# Maintaining the owasp-wp-laravel rules

## The rule YAML is generated: edit Python, not YAML

`owasp-wp-laravel/<category>/<rule>.yml`, the fixture next to it and `RULES.md` are written by
`owasp-wp-laravel/tools/build.py`. A direct edit is overwritten on the next build.

| Edit | File |
|---|---|
| Rules of A01 | `tools/rules_a01.py` |
| Rules of A02 | `tools/rules_a02.py` |
| Rules of A03 | `tools/rules_a03.py` |
| Rules of A04, A06, A07, A08 | `tools/rules_a04_a08.py` |
| Rules of A05, A09, A10 | `tools/rules_a05_a10.py` |
| Taint sources, sanitizers, escapers, path excludes, OWASP mapping shared by many rules | `tools/common.py` |

opengrep does not resolve YAML anchors, so `common.py` is how one source list (`SRC_PHP`,
`SRC_REST`, `SRC_LARAVEL`, `SRC_WEB`, `SRC_FORM`, `SRC_REMOTE`, `SRC_ATTRIBUTES`) or sanitizer list
(`SAN_NUM`, `ESCAPERS`, `SAN_ALLOWLIST`, `SAN_VIEW`, `SAN_XSS`) reaches every rule that uses it. A
change there affects all of those rules: run the whole check afterwards, not one module.

Helpers: `P(pattern)`, `PS(*items)` (= `patterns`), `EITHER(*items)` (= `pattern-either`),
`R($MV, regex)` (= `metavariable-regex`), `FN("name", ...)` (call to any named function, with an
optional leading `\`), `FOCUS(pattern, $MV)`.

Each rule is one call:

```python
add(CAT, "rule-id", "ERROR|WARNING|INFO", "message", {body}, "A03", "CWE-89: ...",
    """<?php
// ruleid: rule-id
$wpdb->query("... $id");
// ok: rule-id
$wpdb->query($wpdb->prepare("... %d", $id));
""", conf="HIGH", impact="HIGH")   # ext="blade.php" / "jsx", langs=, paths=, refs= when needed
```

## Workflow

1. Write the failing case first: a `// ruleid:` line for a miss, an `// ok:` line for a false
   positive, in the rule's fixture string. The annotation goes on the line directly above the
   line where the finding starts (for taint rules: the sink).
2. Run `<skill-dir>/check.sh <module>` (e.g. `rules_a03`) and see the new case fail.
3. Change the rule as narrowly as possible, and re-run until it passes.
4. Before finishing, run `<skill-dir>/check.sh` without an argument: it rebuilds everything
   (including `RULES.md`), validates and runs all 89 fixtures, and exits non-zero on any failure.
5. For a change that could shift results on real code, compare before and after on a real
   project with the `owasp-scan` skill's `scan.sh ... --out before.json` (before the change) and
   `--out after.json` (after), then `<skill-dir>/compare.py before.json after.json`. Check every
   finding that appeared or disappeared.
6. Update the rule count in the READMEs if you added or removed a rule, and add a dated entry to
   the "Tuning log" in `owasp-wp-laravel/README.md` for anything users would notice.

If the engine cannot express a case, keep it as `// todoruleid:` / `// todook:` with a comment
saying why, rather than bending the rule.

## Fixture rules

- Every rule needs at least one `ruleid` and one `ok` case; add one per pattern branch, exclusion
  and sanitizer you touch. Realistic WordPress/Laravel code, no padding.
- Fixture strings are ordinary Python strings: write `"\\0"`, `"\\n"`, `\\\\` for a PHP
  backslash. `check.sh` fails if control bytes end up in a fixture.
- Never put real secrets in fixtures. Fake credentials must be obviously fake (`EXAMPLE`), and
  remember that GitHub push protection rejects some token formats (Slack `xoxb-`, Stripe
  `sk_live_`) even when fake.

## Engine behaviour that has bitten before

- `metavariable-regex` is anchored at the start: begin with `.*` when you mean "contains".
- Function-name regexes must allow a leading `\` (namespaced code calls `\update_option()`).
- `foo(...);` also matches `foo()` used inside an expression.
- An arrow function bound to a metavariable has the text `=> expr` (without `fn ()`): regexes on a
  callback must accept that form.
- `$C::$M(...)` also matches instance calls `$o->m()`; add a `pattern-regex` requiring `::` when
  you need static calls only.
- Taint never crosses files. A check done by a caller in another file is not seen.
- Most taint rules set `taint_intrafile` (`INTRAFILE` in `common.py`; see the comment there for the
  rules that leave it off and why): taint then flows through getters, helper arguments and return
  values within the file, and a helper that escapes is seen as escaping. Give such a rule at least
  one cross-function `ruleid` case, and confirm it needs the option: `opengrep test
  --disable-intrafile <folder>` must report it as missed.
- With `taint_intrafile`, an unqualified call `foo()` inside a class that also has a method `foo()`
  is analysed as a call to that method (a WordPress hook callback named after its hook). Don't
  reshape rules around it; treat such traces as false positives.
- With `taint_intrafile`, mutually recursive methods that pass `$request` along (REST controllers'
  `prepare_item_for_response`) can make a rule time out on that file. Before enabling it on another
  rule, scan real code and look for `Timeout` errors; three timeouts on a file make opengrep skip the
  file for every rule.
- `pattern-inside`/`pattern-not-inside` on a whole-file pattern makes an exclusion global; scope
  exclusions to the enclosing function or class.
- `opengrep test` takes one folder per run (`check.sh` loops over them).
- Pass `--config owasp-wp-laravel`, the rule set folder, so other rule sets in this repository are
  not loaded with it.
