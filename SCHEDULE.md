# live-vpn — всё в публичном репо

Скрипт, провайдеры, white.txt, live.txt, Actions и Vercel — **только** `Reed3130/live-vpn`.
Приватный AVK-VPN-private для прогона **не нужен**.

## Цикл
1. Скачать `providers.txt` (+ `white.txt` из этого же репо)
2. Фильтры (UA, дубли, битые, OpenClash/mihomo schemes)
3. Записать `live.txt` (только ссылки)
4. Обновить README: Количество + Обновленно
5. Commit/push

## Расписание
| Канал | Когда |
|-------|--------|
| Actions primary | каждый час **:05 UTC** |
| Actions backup | каждый час **:35 UTC** |
| Vercel Hobby | **1×/сутки** 12:15 UTC |
| Manual | Actions → Run workflow |

## Файлы
- `scripts/live_probe/probe_live.py` — скрипт
- `scripts/live_probe/providers.txt` — источники
- `white.txt` — живые от приложений
- `live.txt` — результат
- `api/probe.js` + `vercel.json` — Vercel mirror

## cron-job.org (опционально)
POST `https://api.github.com/repos/Reed3130/live-vpn/actions/workflows/live_probe.yml/dispatches`  
Body: `{"ref":"main"}` + PAT в заголовке Authorization.
