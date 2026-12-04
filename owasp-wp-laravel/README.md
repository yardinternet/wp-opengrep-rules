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

- Taint is intra-file: flows across files are missed.
- Sanitizers and nonce/capability checks are recognised by name, in the same function.
- JS rules skip built bundles (`public/**/*.js`, `htmx*.js`).
- Business-logic flaws (IDOR, trusted hidden fields) need a human.
