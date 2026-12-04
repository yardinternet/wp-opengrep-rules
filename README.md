# wp-opengrep-rules

[opengrep](https://github.com/opengrep/opengrep) rule sets used by the Yard WordPress team.

| Rule set | |
|---|---|
| [`owasp-wp-laravel`](owasp-wp-laravel/) | 89 OWASP Top 10 rules for WordPress plugins and themes that also use Laravel components (Illuminate, Blade, Acorn/Sage). See its [README](owasp-wp-laravel/README.md) and [rule catalogue](owasp-wp-laravel/RULES.md). |

## Run locally

```sh
opengrep scan --config owasp-wp-laravel path/to/plugin
```

Point `--config` at a rule set folder, not at the repository root.

## Claude Code skills

Two skills in `.claude/skills/` load automatically when Claude Code runs in this repository:

| Skill | |
|---|---|
| `owasp-scan` | Scans a project with `owasp-wp-laravel` (`scan.sh <path>`), then triages each finding as real, false positive or needs context, with fixes. |
| `maintain-rules` | Adds or fixes rules: edits `tools/rules_*.py`, writes the `ruleid`/`ok` cases, and runs `check.sh` (rebuild, validate, all fixtures) and `compare.py` (before/after on real code). |

To use `owasp-scan` from inside any plugin repository, link it into your personal skills:

```sh
ln -s "$PWD/.claude/skills/owasp-scan" ~/.claude/skills/owasp-scan
```

The script finds the rules through the link, so `git pull` here updates the rules it scans with.

## Adding a rule set

Put it in its own top-level folder, with an annotated `ruleid`/`ok` fixture next to each rule so
`opengrep test <folder>` covers it.
