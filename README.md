# LaunchGuard — Live URL & JS Bundle Secret/Security Auditor

**Live Web App & API:** [https://app-launchguard.sorcora.com](https://app-launchguard.sorcora.com)

Zero-install pre-launch security & secret-leak auditor for indie web apps, SPAs, and Cloudflare Workers. Inspects live HTML, `__NEXT_DATA__`, up to 5 linked JS bundles, `/.env`, `/.git/HEAD`, source maps, CORS, and security headers in under 10 seconds.

## 10-Second API Usage
```bash
curl -sS "https://app-launchguard.sorcora.com/api/scan?url=https://example.com" | jq '{grade, score, summary, findings}'
```

## 10-Second GitHub Action CI Gate
Drop this into `.github/workflows/launchguard.yml` to fail any deployment if a live URL leaks a `critical` or `high` secret:

```yaml
name: LaunchGuard Post-Deploy Security Gate
on:
  workflow_dispatch:
  deployment_status:
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run LaunchGuard Live Audit
        run: |
          REPORT=$(curl -sf "https://app-launchguard.sorcora.com/api/scan?url=${{ vars.PROD_URL }}")
          echo "$REPORT" | jq '{grade, score, summary}'
          CRIT=$(echo "$REPORT" | jq '.summary.critical + .summary.high')
          if [ "$CRIT" -gt 0 ]; then
            echo "LaunchGuard blocked release: $CRIT critical/high findings!"
            echo "$REPORT" | jq '.findings'
            exit 1
          fi
```

## Embeddable Live Security Grade Badge
Add a live, auto-updating security grade badge to any GitHub README:

```markdown
[![LaunchGuard](https://app-launchguard.sorcora.com/api/badge.svg?url=https://your-app.com)](https://app-launchguard.sorcora.com)
```

## Endpoints
- `GET /` — Interactive light-editorial Web UI (SVG severity chart, filter pills, Markdown export)
- `GET /api/scan?url=<public_url>` & `POST /api/scan` — Live bounded JSON audit (`<=12` subrequests, `<=1.5MB`/fetch, `<=6s`/fetch)
- `GET /api/badge.svg?url=<public_url>` — Live embeddable SVG security grade badge (`Cache-Control: public, max-age=300`)
- `GET /SKILL.md` — Agent skill contract
- `GET /openapi.json` — OpenAPI 3.1 schema
- `GET /llms.txt` — LLM-readable index
- `GET /health` — Service health

## Run Unit Tests Locally
```bash
node --test test/scanner.test.mjs
```
