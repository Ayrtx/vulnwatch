# vulnwatch

A small, dependency-free Python tool that watches public feeds for Windows Server
vulnerabilities and out-of-band (OOB) updates, then builds a static HTML dashboard.
Designed to run from cron on a Raspberry Pi or any Linux box.

## What it does

- Reads the Microsoft Security Response Center (MSRC) CVRF feed for the current and previous month.
- Reads CISA's Known Exploited Vulnerabilities (KEV) list.
- Reads each fix's Microsoft support page to see whether it is out-of-band and how it reaches WSUS.
- Scans the Windows release health message center for out-of-band notices.
- Hides fixes released before the latest Patch Tuesday, as cumulative updates supersede them.
- Writes `www/index.html`: summary tiles, grouped cards, a latest-KB-per-version table and a filter box.

<img width="884" height="957" alt="image" src="https://github.com/user-attachments/assets/20cd8c23-4673-4e56-b4b8-f5a259bd72cf" />


## How items are rated

| Rating | Rule |
|---|---|
| Patch now | Exploited (MSRC or CISA KEV), or out-of-band and either Critical or syncing to WSUS automatically |
| Review | Out-of-band, Critical or publicly disclosed |
| Patch if affected | Out-of-band notice from the message center |
| Routine | Everything else in the current cycle |

These are heuristics based on public data. The tool does not know what is installed on
your servers, so it cannot tell you what is missing. Verify before acting.

## Setup

Requires Python 3.9+ and nothing else.

```
python3 -m venv venv
./venv/bin/python vulnwatch.py
python3 -m http.server 8080 -d www     # view at http://<host>:8080
```

Run every 6 hours with cron:

```
0 */6 * * * cd $HOME/vulnwatch && ./venv/bin/python vulnwatch.py >> log 2>&1
```

### Options (environment variables)

- `VERSIONS` — server versions to track, default `2016,2019,2022,2025`.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_TO` — optional. If `SMTP_HOST` is set, an email is sent for newly urgent ("Patch now") items.

## Notes

- Support pages are fetched slowly (5 seconds apart) and cached for 24 hours to avoid being rate limited.
- Feed failures show in red on the dashboard. Treat a run with errors as incomplete.
- The page scrapes Microsoft web pages, so changes to their wording can break detection.
- Unofficial and not affiliated with Microsoft. Provided as-is, without warranty.
