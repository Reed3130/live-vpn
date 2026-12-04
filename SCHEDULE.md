# Live probe — 24 раза/сутки, 2 источника

| Источник | Когда (UTC) | Cron |
|----------|-------------|------|
| **GitHub Actions** | каждый чётный час :05 | `5 0,2,4,6,8,10,12,14,16,18,20,22 * * *` |
| **Vercel Cron** | каждый нечётный час :10 | `10 1,3,5,7,9,11,13,15,17,19,21,23 * * *` |

Итого **24 прогона/сутки**, каждый час срабатывает один из каналов.

## Источники данных (скрипт)
- providers.txt (Igareck WHITE-*)
- EXTRA вместо white: `https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/main/alive_bs.txt`

Скрипт: `scripts/live_probe/probe_live.py` (в этом репо, без private clone).
