#!/usr/bin/env python3
"""Windows Server vulnerability watcher. Standard library only."""
import datetime as dt, html, json, os, re, smtplib, sqlite3, time, urllib.request
from email.message import EmailMessage
from pathlib import Path

BASE = Path(__file__).resolve().parent
VERSIONS = os.getenv("VERSIONS", "2016,2019,2022,2025").split(",")
MSRC = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MESSAGES = "https://learn.microsoft.com/en-us/windows/release-health/windows-message-center"

def fetch(url):
    req = urllib.request.Request(url, headers={"Accept": "application/json" if "api.msrc" in url else "*/*", "User-Agent": "vulnwatch"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return r.read().decode("utf-8-sig")

def patch_tuesday(d):
    first = d.replace(day=1)
    return d == first + dt.timedelta(days=(1 - first.weekday()) % 7 + 7)

def latest_patch_tuesday(today):
    d = today
    while not patch_tuesday(d):
        d -= dt.timedelta(days=1)
    return d.isoformat()

def parse_cvrf(doc, kev):
    products = {p["ProductID"]: p["Value"] for p in doc["ProductTree"]["FullProductName"]}
    wanted = {i for i, n in products.items()
              if any(n.startswith(f"Windows Server {v}") for v in VERSIONS)}
    for v in doc.get("Vulnerability", []):
        fixes = [r for r in v.get("Remediations", [])
                 if r.get("Type") == 2 and wanted & set(r.get("ProductID", []))]
        threats = v.get("Threats", [])
        ids = {i for x in fixes + threats + v.get("ProductStatuses", []) for i in x.get("ProductID", [])}
        if not ids & wanted:
            continue
        cve = v["CVE"]
        text = lambda t: [x["Description"].get("Value", "") for x in threats if x.get("Type") == t]
        status = " ".join(text(1))
        score = max([s.get("BaseScore", 0) for s in v.get("CVSSScoreSets", [])], default=0)
        critical = any("Critical" in x for x in text(3))
        dates = [r["Date"][:10] for r in v.get("RevisionHistory", [])]
        first = min(dates, default="")
        exploited = cve in kev or "Exploited:Yes" in status
        public = "Publicly Disclosed:Yes" in status
        kbs = sorted({"KB" + r["Description"]["Value"] for r in fixes
                      if r.get("Description", {}).get("Value", "").isdigit()})
        flags = ", ".join(n for n, on in [("exploited", exploited), ("publicly disclosed", public),
                                          ("critical", critical)] if on)
        byver = {ver: sorted({"KB" + r["Description"]["Value"] for r in fixes
                              if r.get("Description", {}).get("Value", "").isdigit()
                              and any(products.get(p, "").startswith(f"Windows Server {ver}")
                                      and "23H2" not in products.get(p, "") for p in r["ProductID"])})
                 for ver in VERSIONS}
        yield dict(byver=byver, id=cve, title=v.get("Title", {}).get("Value", cve), score=score, date=first,
                   kbs=", ".join(kbs), flags=flags, exploited=exploited, critical=critical, public=public,
                   url="https://msrc.microsoft.com/update-guide/vulnerability/" + cve)

def parse_kb(page):
    """Is this KB out-of-band, and does it reach WSUS by itself?"""
    head = " ".join(re.findall(r"(?is)<(?:title|h1)[^>]*>(.*?)</(?:title|h1)>", page))
    text = " ".join(html.unescape(re.sub("<[^>]+>", " ", page)).split())
    if re.search(r"(?<!not )automatically sync\w* with (Windows Server Update Services|WSUS)", text, re.I):
        wsus = "automatic"
    elif re.search(r"(not|n.t) (automatically )?(sync|available)[^.]{0,60}WSUS|WSUS[^.|]{0,20}\bNo\b", text):
        wsus = "manual import"
    else:
        wsus = "unknown"
    released = ""
    m = re.search(r"([A-Z][a-z]+ \d{1,2}, \d{4})", head)
    if m:
        try:
            released = dt.datetime.strptime(m[1], "%B %d, %Y").date().isoformat()
        except ValueError:
            pass
    return bool(re.search("out-of-band", head, re.I)), wsus, released

def rate(i, kb_info):
    found = [kb_info.get(k) for k in i["kbs"].split(", ") if k]
    i["kbinfo"] = {k: kb_info.get(k) for k in i["kbs"].split(", ") if k}
    oob = i["oob"] = any(x and x[0] for x in found)
    wsus = sorted({x[1] for x in found if x and x[0]})
    unchecked = not found or None in found
    if oob:
        i["flags"] = ", ".join(filter(None, [i["flags"], "out-of-band", "WSUS: " + "/".join(wsus)]))
    if i["exploited"] or (oob and (i["critical"] or "automatic" in wsus)):
        i["rating"] = "Patch now"
    elif oob or i["critical"] or i["public"]:
        i["rating"] = "Review"
    else:
        i["rating"] = "Routine"
    if unchecked and found:
        i["flags"] = ", ".join(filter(None, [i["flags"], "KB page not checked"]))

def parse_messages(page):
    page = re.sub(r"(?s)<(script|style).*?</\1>", " ", page)
    blocks = re.findall(r"(?s)<(?:p|td|h2|h3)[^>]*>(.*?)</(?:p|td|h2|h3)>", page)
    for b in blocks:
        t = " ".join(html.unescape(re.sub("<[^>]+>", " ", b)).split())
        if re.search(r"out[- ]of[- ]band", t, re.I) and "Server" in t:
            yield dict(id="msg:" + t[:150], rating="Patch if affected", title=t[:300], score=0,
                       date="", kbs="", flags="out-of-band notice", url=MESSAGES)

def collect():
    items, errors = [], []
    try:
        kev = {v["cveID"] for v in json.loads(fetch(KEV))["vulnerabilities"]}
    except Exception as e:
        kev, errors = set(), [f"CISA KEV: {e}"]
    today = dt.date.today()
    for d in (today.replace(day=1) - dt.timedelta(days=1), today):
        month = d.strftime("%Y-%b")
        try:
            items += parse_cvrf(json.loads(fetch(MSRC + month)), kev)
        except Exception as e:
            errors.append(f"MSRC {month}: {e}")
    try:
        items += parse_messages(fetch(MESSAGES))
    except Exception as e:
        errors.append(f"Message center: {e}")
    kb_info = {}
    cache = sqlite3.connect(BASE / "state.db")
    cache.execute("CREATE TABLE IF NOT EXISTS kb(id TEXT PRIMARY KEY, info TEXT, at REAL)")
    for kb in sorted({k for i in items if "exploited" in i for k in i["kbs"].split(", ") if k}):
        row = cache.execute("SELECT info, at FROM kb WHERE id=?", (kb,)).fetchone()
        if row and time.time() - row[1] < 86400:
            kb_info[kb] = json.loads(row[0])
            continue
        try:
            time.sleep(5)
            kb_info[kb] = parse_kb(fetch("https://support.microsoft.com/help/" + kb[2:]))
            cache.execute("REPLACE INTO kb VALUES(?,?,?)", (kb, json.dumps(kb_info[kb]), time.time()))
            cache.commit()
        except Exception as e:
            if row:
                kb_info[kb] = json.loads(row[0])
            errors.append(f"{kb} page: {e}")
    for i in items:
        if "exploited" in i:
            rate(i, kb_info)
    return list({i["id"]: i for i in items}.values()), errors

def mark_new(db, items):
    """Flag items new or changed in the last 48 hours; return those changed this run."""
    db.execute("CREATE TABLE IF NOT EXISTS seen(id TEXT PRIMARY KEY, state TEXT, since REAL)")
    now, changed = dt.datetime.now().timestamp(), []
    for i in items:
        state = f'{i["rating"]}|{i["flags"]}|{i["kbs"]}'
        row = db.execute("SELECT state, since FROM seen WHERE id=?", (i["id"],)).fetchone()
        since = row[1] if row and row[0] == state else now
        if since == now:
            db.execute("REPLACE INTO seen VALUES(?,?,?)", (i["id"], state, now))
            changed.append(i)
        i["new"] = now - since < 48 * 3600
    return changed

def send(subject, body):
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, os.environ["SMTP_USER"], os.environ["MAIL_TO"]
    msg.set_content(body)
    with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "587")), timeout=60) as s:
        s.starttls()
        s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
        s.send_message(msg)

def render(items, errors, hidden=0):
    e = html.escape
    order = {"Patch now": 0, "Review": 1, "Patch if affected": 2, "Routine": 3}
    groups = {}
    for i in items:
        key = (i["rating"], i["date"], i.get("oob", False), "" if i["date"] else i["id"])
        groups.setdefault(key, []).append(i)

    def chip(kb, info):
        if info is None:
            label, cls = "not checked", ""
        elif info[0]:
            label, cls = "out-of-band, WSUS: " + info[1], "oob"
        else:
            label, cls = "not out-of-band", ""
        return f'<a class="kb {cls}" href="https://support.microsoft.com/help/{kb[2:]}">{kb}<small>{label}</small></a>'

    cards = ""
    for key in sorted(sorted(groups, key=lambda k: k[1], reverse=True), key=lambda k: order[k[0]]):
        rating, date, oob, _ = key
        g = sorted(groups[key], key=lambda i: (not i.get("exploited"), -i["score"]))
        kbs = {k: v for i in g for k, v in i.get("kbinfo", {}).items()}
        rows = "".join(
            f'<li><a href="{e(i["url"])}">{e(i["title"] if i["id"].startswith("msg:") else i["id"] + ": " + i["title"])}</a>'
            f'<small> {e(i["flags"])} {i["score"] or ""}</small></li>' for i in g)
        title = "Windows notice" if not date else f'{"Out-of-band" if oob else "Security"} fixes, {date}'
        exploited = sum(bool(i.get("exploited")) for i in g)
        cards += (f'<section class="card r{order[rating]}"><b>{rating}</b><h2>{title}'
                  f'{" <em>NEW</em>" if any(i.get("new") for i in g) else ""}</h2>'
                  f'<p>{len(g)} item(s), {exploited} exploited</p>'
                  f'<div>{"".join(chip(k, v) for k, v in sorted(kbs.items()))}</div>'
                  f'<details{" open" if rating == "Patch now" else ""}><summary>Details</summary><ul>{rows}</ul></details></section>')

    totals = "".join(f'<div class="stat r{n}"><strong>{sum(i["rating"] == r for i in items)}</strong>{r}</div>'
                     for r, n in order.items())
    latest = ""
    for ver in VERSIONS:
        found = {k: i.get("kbinfo", {}).get(k) for i in items for k in i.get("byver", {}).get(ver, [])}
        link = lambda kbs: ", ".join(f'<a href="https://support.microsoft.com/help/{k[2:]}">{k}</a>'
                                     for k in sorted(kbs, reverse=True)) or "none found"
        cutoff = latest_patch_tuesday(dt.date.today())
        found = {k: x for k, x in found.items() if not (x and x[2] and x[2] < cutoff)}
        oob = [k for k, x in found.items() if x and x[0]]
        other = [k for k, x in found.items() if not (x and x[0])]
        latest += f"<tr><th>{ver}</th><td>{link(oob)}</td><td>{link(other)}</td></tr>"
    picker = ('<details class=card><summary>Latest KBs by server version</summary><div style="overflow-x:auto">'
              '<table cellpadding=8 style="margin:auto;text-align:center"><tr><th>Server</th><th>Out-of-band</th><th>Monthly or unconfirmed</th></tr>'
              f'{latest}</table></div></details>')
    health = "".join(f"<p class=err>Feed failed: {e(x)}</p>" for x in errors)
    now = dt.datetime.now()
    (BASE / "www").mkdir(exist_ok=True)
    (BASE / "www/index.html").write_text(f"""<!doctype html><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>Server patch watch</title>
<style>:root{{color-scheme:light dark}}body{{font:15px system-ui;max-width:1000px;margin:auto;padding:16px}}
.stats{{display:flex;flex-wrap:wrap;gap:12px}}.stat,.card{{border:1px solid #8885;border-left:6px solid #888;border-radius:10px;padding:12px 16px}}
.stat{{flex:1;min-width:120px}}.stat strong{{display:block;font-size:28px}}.card{{margin:12px 0}}h2{{font-size:18px;margin:4px 0}}
.r0{{border-left-color:#e53935}}.r1{{border-left-color:#e69500}}.r2{{border-left-color:#1e88e5}}
.kb{{display:inline-block;border:1px solid #8886;border-radius:6px;padding:4px 8px;margin:0 6px 6px 0}}.kb small{{display:block}}
.oob{{border-color:#e53935}}li{{margin:6px 0}}input{{width:100%;box-sizing:border-box;padding:10px;margin-top:12px}}
.err{{color:#e53935;font-weight:700}}summary{{cursor:pointer}}</style>
<h1>Server patch watch</h1><p>Last run {now:%d %b %Y %H:%M}. Windows Server {", ".join(VERSIONS)}.</p>{health}
<p>{hidden} older items hidden: covered by later cumulative updates.</p><p id=stale class=err></p><div class=stats>{totals}</div>{picker}
<input placeholder="Filter, e.g. patch now, KB number, Hyper-V">{cards}
<script>if(Date.now()-{int(now.timestamp()*1000)}>7*36e5)stale.textContent="Data is over 7 hours old. Check the Pi.";
document.querySelector("input").oninput=function(){{for(const c of document.querySelectorAll("section.card"))c.hidden=!c.textContent.toLowerCase().includes(this.value.toLowerCase())}}</script>""", encoding="utf-8")

def main():
    items, errors = collect()
    cutoff = latest_patch_tuesday(dt.date.today())
    total = len(items)
    items = [i for i in items if not i["date"] or i["date"] >= cutoff]
    db = sqlite3.connect(BASE / "state.db")
    urgent = [i for i in mark_new(db, items) if i["rating"] == "Patch now"]
    render(items, errors, total - len(items))
    if urgent and os.getenv("SMTP_HOST"):
        send(f"Server patch watch: {len(urgent)} patch now",
             "\n\n".join(f'{i["id"]} {i["title"]}\n{i["flags"]} {i["kbs"]}\n{i["url"]}' for i in urgent[:40]))
    db.commit()
    print(f"{len(items)} items, {len(urgent)} newly urgent, {len(errors)} errors")

if __name__ == "__main__":
    main()
