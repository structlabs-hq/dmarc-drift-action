# DMARC Drift Action

Audit SPF, DKIM and DMARC for a list of domains on a schedule or in a pull request, compare the
result with a committed baseline, and fail when the posture regresses. Dependency-free, Node 20,
no secrets required.

```yaml
name: dmarc drift
on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: structlabs-hq/dmarc-drift-action@v1
        with:
          domains: |
            example.com
            example.org
          dkim_selectors: default,google,selector1
          baseline: .github/dmarc-baseline.json
          fail_on: warn
```

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `domains` | required | Comma or newline separated apex domains. |
| `dkim_selectors` | `default,google,selector1,selector2,k1` | Selectors to probe. |
| `baseline` | empty | Path to a committed JSON baseline. |
| `fail_on` | `none` | `none`, `warn` or `fail`. |
| `checker_url` | `https://structlabs-spoof-checker.pages.dev` | Link shown in the job summary. |

## Output

- A markdown table with grade, score, SPF, DMARC and DKIM selectors in the job summary.
- A baseline drift section when a record or the score changed.
- Exit codes: `0` ok, `1` policy failure (`warn` or `fail`), `2` invalid inputs or baseline.

## Baseline

Run once with `fail_on: none`, copy the **Baseline JSON** block from the job summary, and save it next to the workflow:

```json
{
  "example.com": {
    "spf": "v=spf1 include:_spf.example.com -all",
    "dmarc": "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
    "dkim": ["default"],
    "score": 0,
    "grade": "A"
  }
}
```

## Scope

The action reads public DNS only. It does not send mail, does not need credentials, and gives a
point-in-time observation, not a security guarantee. Check a domain in the browser with the
[free public checker](https://structlabs-spoof-checker.pages.dev).

## Versioning

Create the `v1` tag only after the first publish; until then pin the action by commit SHA.

## License

MIT
