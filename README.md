# Config Aggregator

One subscription link that merges many public free-config sources, filters
them, and refreshes itself every day. Add the link once to your client
(v2rayNG, PattNG, sing-box, …) and use **Update subscription** to refresh.

## Subscription link

```
https://raw.githubusercontent.com/<owner>/<repo>/sub/sub.txt
```

Replace `<owner>/<repo>` with this repository's owner and name. The file
lives on the orphan `sub` branch and is rebuilt daily at **00:00 GMT**
(03:30 Tehran) by GitHub Actions. Build details for the latest run are in
[`stats.json`](https://raw.githubusercontent.com/<owner>/<repo>/sub/stats.json)
on the same branch.

> ⚠️ This link is public. Anyone who knows it can use the same list.
> The configs themselves come from public sources and contain nothing
> personal, but do not treat the link as a secret.

## What the daily build does

Sources are listed in [`sources.json`](sources.json). Every source has an
`enabled` flag: set it to `true` or `false` to include or exclude that
source from the next build. A few large or dead sources are included in the
file but left disabled.

Filters and protocols are controlled in [`filters.json`](filters.json):
under `protocols`, set a protocol to `true` to keep it or `false` to drop
it (for example, `vmess` is `false` by default; set it to `true` to bring
vmess back, or set `ss` to `false` to remove Shadowsocks). Under
`filters`, every pipeline step can be switched on or off and tuned —
TCP-ping timeout and concurrency, the per-server variant cap, DNS and
dedupe checks, deep validation, and emoji-flag naming. Changes apply on
the next workflow run; no code edit is needed.

Each run applies, in order:

1. Fetch enabled sources; decode base64 subscriptions.
2. Drop `http://` / `https://` lines (clients mistake them for new
   subscriptions) and drop all **vmess** configs.
3. Validity filter: bad UUIDs, empty hosts, bad ports, legacy Shadowsocks
   ciphers and malformed lines are removed.
4. Deep parameter checks: `allowInsecure`, Reality without a public key
   or SNI, `flow` without TLS/Reality, and trojan without TLS are removed.
5. DNS check: hosts that do not resolve, or resolve to private/local/
   reserved IPs, are removed.
6. Exact deduplication within and across sources, ignoring remarks.
7. **TCP ping**: one connection attempt per unique `host:port`; endpoints
   that do not answer are removed. hysteria2 and tuic run over UDP and are
   exempt from this test. Note that an open port only proves the server is
   alive, not that the proxy works from your network.
8. At most **10 variants** per server + port + credential are kept,
   preferring diverse security/transport/SNI combinations.
9. Remarks are rebuilt as `🇩🇪 DE | VLESS | source | n` — flag emoji and
   country code of the server (🌐 when unknown), protocol, and source name.

If a build ever produces a suspiciously small result, it fails instead of
publishing, so the previous day's file stays in place.

## Repository layout

| Path | Purpose |
| --- | --- |
| `sources.json` | All sources with `enabled` flags |
| `filters.json` | Protocol and filter on/off switches and settings |
| `build.py` | The filter pipeline (Python standard library only) |
| `.github/workflows/update.yml` | Daily build + publish to the `sub` branch |
| `sub` branch | Generated `sub.txt` and `stats.json` (single commit) |

## Run locally

```bash
python build.py                      # full pipeline
python build.py --skip-ping          # no TCP ping
python build.py --skip-dns --skip-geoip --skip-ping   # offline checks only
```

## Credits and disclaimer

All configs come from the public projects listed in `sources.json`; this
repository only aggregates and filters them. Free public configs are
untrusted by nature: traffic through them can be observed by whoever runs
the server, so never send anything sensitive through them. Availability is
not guaranteed, and endpoints may stop working at any time.

---

## فارسی

این مخزن کانفیگ‌های رایگان چند منبع عمومی را هر روز ساعت ۰۰:۰۰ به وقت
گرینویچ (۰۳:۳۰ تهران) جمع‌آوری، فیلتر و در قالب یک لینک subscription
ثابت منتشر می‌کند. لینک را یک بار در برنامه‌تان (مثل PattNG یا v2rayNG)
وارد کنید و بعد فقط «به‌روزرسانی اشتراک» را بزنید.

فیلترها به ترتیب: حذف خط‌های http/https و همه vmessها، حذف کانفیگ‌های
خراب و پارامترهای ناامن، حذف هاست‌های بدون DNS معتبر، حذف تکراری‌ها،
تست TCP ping برای هر سرور (هرچه جواب نداد حذف می‌شود؛ hysteria2 و tuic
به دلیل UDP بودن از این تست معاف‌اند)، حداکثر ۱۰ نسخه از هر سرور، و
نام‌گذاری استاندارد با ایموجی پرچم کشور سرور.

منبع‌ها در فایل `sources.json` هستند و با تغییر `enabled` می‌شود هر
منبع را دستی روشن یا خاموش کرد. فیلترها و پروتکل‌ها هم در فایل
`filters.json` کنترل می‌شوند؛ مثلاً برای برگرداندن vmess کافی است مقدارش
را `true` کنید و برای حذف ss مقدارش را `false`. توجه کنید که لینک subscription عمومی
است و هر کسی آن را داشته باشد می‌تواند از همان لیست استفاده کند.
