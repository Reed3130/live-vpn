# Расписание прогона live-vpn

Цикл: download providers → filter → live.txt → README (количество + время).

## Каналы (что уже работает)

| Канал | Когда | Где |
|-------|--------|-----|
| **GitHub Actions primary** | каждый час в **:05 UTC** | `.github/workflows/live_probe.yml` |
| **GitHub Actions backup** | каждый час в **:35 UTC** | `.github/workflows/live_probe_backup.yml` |
| **Vercel Cron** | **1×/сутки** 12:15 UTC (лимит Hobby) | `vercel.json` → `/api/probe` |
| **Ручной запуск** | Actions → Run workflow | оба workflow |

Public repo = минуты Actions бесплатно (с оговорками GitHub).

## Дополнительно (нужен твой аккаунт, 2 минуты)

### cron-job.org (бесплатный HTTP-cron)
1. Зарегистрируйся на https://cron-job.org
2. Create cronjob → URL:
   `https://api.github.com/repos/Reed3130/live-vpn/actions/workflows/live_probe.yml/dispatches`
3. Method: **POST**
4. Headers:
   - `Authorization: Bearer YOUR_GITHUB_PAT` (scope `repo` или `actions:write` + `contents:write`)
   - `Accept: application/vnd.github+json`
   - `Content-Type: application/json`
5. Body: `{"ref":"main"}`
6. Schedule: каждый час (или каждые 30 мин)

Токен храни только в cron-job.org, не в публичном репо.

### Cloudflare Workers Cron
Бесплатно до 5 cron triggers; нужен аккаунт Cloudflare + Worker, который дергает тот же GitHub `workflow_dispatch` API.

### Pro Vercel
Снимет лимит «1 cron/день» — тогда можно вернуть multi-hour в `vercel.json`.

## Не использовать
- Публичный URL с зашитым PAT
- Переписывание скрипта ради планировщика
