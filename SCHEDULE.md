# Live probe schedule (24/day)

| Channel | Hours (UTC) | Cron |
|---------|-------------|------|
| GitHub Actions | even: 0,2,4,...,22 | `5 0,2,4,6,8,10,12,14,16,18,20,22 * * *` |
| Vercel Cron | odd: 1,3,5,...,23 | `10 1,3,5,7,9,11,13,15,17,19,21,23 * * *` |

Script lives **in this repo**: `scripts/live_probe/probe_live.py` + `providers.txt`.
No private repo clone.

Vercel env: `GH_TOKEN` (repo write), optional `CRON_SECRET`.
