#!/usr/bin/env python3
"""Fortryx Threat Atlas - automated live signals.

Pulls machine-readable feeds that need no editorial judgment and writes them to
auto/signals.json and auto/wire.json. Runs on GitHub Actions, costs nothing,
and never touches incidents.json, archive.json or cves.json - those belong to
the scheduled Claude refresh.

Every fetch failure is non-fatal. Anything that can't be reached is recorded in
"errors" and the rest of the file is still written.

Usage: python3 ops/live_signals.py [--out auto] [--max-age-min 60]
"""

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

UA = "FortryxThreatAtlas/1.0 (+https://atlas.fortryx.io) signals-bot"
TIMEOUT = 15
NOW = datetime.now(timezone.utc)

# ---------------------------------------------------------------- sources ----

# Atlassian Statuspage pages. Each exposes /api/v2/summary.json.
# A host that moves off Statuspage starts answering 404 or HTML and lands in
# the "errors" list in auto/signals.json; prune it from here when that happens.
STATUSPAGE = [
    ("Cloudflare", "www.cloudflarestatus.com"),
    ("GitHub", "www.githubstatus.com"),
    ("OpenAI", "status.openai.com"),
    ("Anthropic", "status.anthropic.com"),
    ("Zoom", "status.zoom.us"),
    ("Atlassian", "status.atlassian.com"),
    ("Bitbucket", "bitbucket.status.atlassian.com"),
    ("Trello", "trello.status.atlassian.com"),
    ("Dropbox", "status.dropbox.com"),
    ("Box", "status.box.com"),
    ("Twilio", "status.twilio.com"),
    ("Coinbase", "status.coinbase.com"),
    ("Reddit", "www.redditstatus.com"),
    ("Discord", "discordstatus.com"),
    ("Snowflake", "status.snowflake.com"),
    ("MongoDB Atlas", "status.cloud.mongodb.com"),
    ("Elastic", "status.elastic.co"),
    ("Grafana", "status.grafana.com"),
    ("Supabase", "status.supabase.com"),
    ("Akamai", "www.akamaistatus.com"),
    ("DigitalOcean", "status.digitalocean.com"),
    ("Squarespace", "status.squarespace.com"),
    ("Shopify", "www.shopifystatus.com"),
    ("New Relic", "status.newrelic.com"),
    ("Vercel", "www.vercel-status.com"),
    ("Netlify", "www.netlifystatus.com"),
    ("npm", "status.npmjs.org"),
    ("HubSpot", "status.hubspot.com"),
    ("Figma", "status.figma.com"),
]

# Status feeds published as RSS/Atom rather than a status API. Items are only
# shown when they are fresh, because these feeds don't say what is still open.
STATUS_RSS = [
    ("AWS", "https://status.aws.amazon.com/rss/all.rss"),
    ("Microsoft Azure", "https://azurestatuscdn.azureedge.net/en-us/status/feed/"),
]
STATUS_RSS_HOURS = 6

# Some providers leave a Statuspage incident open for months. An entry that
# has not been updated in this many days is not a current signal.
STATUS_MAX_AGE_DAYS = 7

# Reputable news and advisory feeds. Headline, source, link and time only - no
# article text is copied.
WIRE = [
    ("CISA advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("The Record", "https://therecord.media/feed"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("NCSC UK", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"),
    ("NetBlocks", "https://netblocks.org/feed"),
]
WIRE_HOURS = 48
WIRE_MAX = 48

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_DAYS = 14
FAA_URL = "https://nasstatus.faa.gov/api/airport-status-information"

SEV_RANK = {"critical": 4, "major": 3, "minor": 2, "maintenance": 1, "none": 0}

# ------------------------------------------------------------------ helpers --


def get(url, accept="application/json, text/xml, */*"):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        raw = r.read(8 * 1024 * 1024)
    return raw


def get_json(url):
    return json.loads(get(url).decode("utf-8", "replace"))


def clean(s, limit=240):
    if not s:
        return ""
    s = re.sub(r"<[^>]+>", " ", str(s))
    s = (s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
          .replace("&quot;", '"').replace("&#39;", "'").replace("&apos;", "'")
          .replace("&nbsp;", " "))
    s = re.sub(r"&#(\d+);", lambda m: chr(int(m.group(1))), s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit]


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


DATE_FORMATS = [
    "%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z",
    "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%d %H:%M:%S", "%Y-%m-%d",
]


def parse_date(s):
    if not s:
        return None
    s = str(s).strip()
    fixed = re.sub(r"([+-]\d{2}):(\d{2})$", r"\1\2", s)
    for f in DATE_FORMATS:
        for cand in (s, fixed):
            try:
                d = datetime.strptime(cand, f)
                return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    return None


def feed_items(raw):
    """Pull (title, link, date) out of RSS or Atom without extra packages."""
    out = []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return out
    tag = lambda e: e.tag.split("}")[-1].lower()
    for node in root.iter():
        if tag(node) not in ("item", "entry"):
            continue
        title = link = when = ""
        for ch in node:
            t = tag(ch)
            if t == "title" and not title:
                title = clean(ch.text or "", 200)
            elif t == "link" and not link:
                link = (ch.get("href") or ch.text or "").strip()
            elif t in ("pubdate", "published", "updated", "date") and not when:
                when = (ch.text or "").strip()
        if title:
            out.append((title, link, parse_date(when)))
    return out


# ------------------------------------------------------------------ fetchers --


def fetch_statuspage(name, host):
    d = get_json("https://%s/api/v2/summary.json" % host)
    ind = ((d.get("status") or {}).get("indicator") or "none").lower()
    cutoff = NOW - timedelta(days=STATUS_MAX_AGE_DAYS)
    open_inc = []
    for i in (d.get("incidents") or []):
        if (i.get("status") or "").lower() == "resolved":
            continue
        touched = (parse_date(i.get("updated_at"))
                   or parse_date(i.get("started_at"))
                   or parse_date(i.get("created_at")))
        if touched and touched < cutoff:
            continue          # open for weeks: not a current signal
        open_inc.append(i)
    bad = [c for c in (d.get("components") or [])
           if (c.get("status") or "operational").lower() not in ("operational",)
           and not c.get("group")]
    if not open_inc:
        return None
    rows = []
    for i in open_inc[:3]:
        rows.append({
            "provider": name,
            "sev": (i.get("impact") or ind or "minor").lower(),
            "title": clean(i.get("name"), 160),
            "state": clean(i.get("status"), 40),
            "since": clean(i.get("started_at") or i.get("created_at"), 40),
            "updated": clean(i.get("updated_at"), 40),
            "url": (i.get("shortlink") or "https://%s" % host),
            "affected": [clean(c.get("name"), 60) for c in bad[:4]],
        })
    return rows


def fetch_gcp():
    d = get_json("https://status.cloud.google.com/incidents.json")
    rows = []
    cutoff = NOW - timedelta(days=STATUS_MAX_AGE_DAYS)
    for i in d if isinstance(d, list) else []:
        if i.get("end"):
            continue
        touched = (parse_date((i.get("most_recent_update") or {}).get("when"))
                   or parse_date(i.get("begin")))
        if touched and touched < cutoff:
            continue
        rows.append({
            "provider": "Google Cloud",
            "sev": (i.get("severity") or "minor").lower(),
            "title": clean(i.get("external_desc"), 160),
            "state": "open",
            "since": clean(i.get("begin"), 40),
            "updated": clean((i.get("most_recent_update") or {}).get("when"), 40),
            "url": "https://status.cloud.google.com" + (i.get("uri") or ""),
            "affected": sorted({clean(p.get("service_name"), 60)
                                for p in (i.get("affected_products") or [])})[:4],
        })
    return rows[:4] or None


def fetch_status_rss(name, url):
    cutoff = NOW - timedelta(hours=STATUS_RSS_HOURS)
    rows = []
    for title, link, when in feed_items(get(url)):
        if when and when < cutoff:
            continue
        if not when:
            continue
        low = title.lower()
        if "operating normally" in low or "service is operating" in low:
            continue
        rows.append({
            "provider": name, "sev": "minor", "title": title, "state": "notice",
            "since": iso(when), "updated": iso(when),
            "url": link or url, "affected": [],
        })
    return rows[:4] or None


def fetch_faa():
    """Ground stops and delay programmes only.

    The feed's "Airport Closures" category is mostly standing NOTAMs - an
    airport closed to non-scheduled transient GA, or closed daily between set
    hours, sometimes running for months. Those are routine restrictions, not
    disruptions, so the category is skipped rather than reported as an outage.
    """
    raw = get(FAA_URL, accept="application/xml, text/xml, */*")
    root = ET.fromstring(raw)
    name = lambda e: e.tag.split("}")[-1].lower()
    rows = []

    for dt in root.iter():
        if name(dt) != "delay_type":
            continue
        label = ""
        for ch in dt:
            if name(ch) == "name":
                label = clean(ch.text or "", 60)
                break
        low = label.lower()
        if "closure" in low:
            continue
        kind = ("Ground stop" if "stop" in low else
                "Ground delay" if "ground delay" in low else
                "De-icing" if "deic" in low or "ice" in low else
                label or "Delay")

        for node in dt.iter():
            code, info = None, {}
            fields = ("reason", "avg", "max", "min", "endtime", "end_time",
                      "hour", "minute", "trend")
            for ch in node:
                t, txt = name(ch), clean(ch.text or "", 120)
                if t in ("arpt", "airport_id", "iata") and txt:
                    code = txt
                elif t in fields and txt:
                    info.setdefault(t, txt)
                else:
                    # Arrival/departure delays nest Min/Max/Trend one level down.
                    for gc in ch:
                        gt, gtxt = name(gc), clean(gc.text or "", 120)
                        if gt in fields and gtxt:
                            info.setdefault(gt, gtxt)
            if not code:
                continue
            delay = info.get("avg") or " to ".join(
                x for x in (info.get("min"), info.get("max")) if x) or " ".join(
                x for x in (info.get("hour"), info.get("minute")) if x)
            if info.get("trend"):
                delay = (delay + " · " + info["trend"]).strip(" · ")
            rows.append({
                "airport": code,
                "kind": kind,
                "reason": info.get("reason", ""),
                "delay": delay.strip(),
                "until": info.get("endtime") or info.get("end_time", ""),
            })

    seen, uniq = set(), []
    for r in rows:
        k = (r["airport"], r["kind"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(r)
    order = {"Ground stop": 0, "Ground delay": 1, "De-icing": 2}
    uniq.sort(key=lambda r: (order.get(r["kind"], 3), r["airport"]))
    return uniq[:24]


def fetch_kev():
    d = get_json(KEV_URL)
    vulns = d.get("vulnerabilities") or []
    cutoff = (NOW - timedelta(days=KEV_DAYS)).date()
    recent = []
    for v in vulns:
        added = parse_date(v.get("dateAdded"))
        if not added or added.date() < cutoff:
            continue
        recent.append({
            "id": clean(v.get("cveID"), 24),
            "vendor": clean(v.get("vendorProject"), 48),
            "product": clean(v.get("product"), 48),
            "name": clean(v.get("vulnerabilityName"), 120),
            "added": clean(v.get("dateAdded"), 12),
            "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
            "due": clean(v.get("dueDate"), 12),
        })
    recent.sort(key=lambda x: x["added"], reverse=True)
    return {"total": d.get("count") or len(vulns),
            "catalog_version": clean(d.get("catalogVersion"), 24),
            "window_days": KEV_DAYS,
            "added": recent[:40]}


def fetch_wire(name, url):
    cutoff = NOW - timedelta(hours=WIRE_HOURS)
    out = []
    for title, link, when in feed_items(get(url)):
        if not link:
            continue
        if when and when < cutoff:
            continue
        out.append({"t": title, "s": name, "u": link,
                    "d": iso(when) if when else ""})
    return out[:16]


# ---------------------------------------------------------------- assembly ---


def run_all(jobs):
    """jobs: list of (key, label, callable). Returns (results, errors)."""
    results, errors = [], []
    with cf.ThreadPoolExecutor(max_workers=12) as pool:
        futs = {pool.submit(fn): (key, label) for key, label, fn in jobs}
        for fut in cf.as_completed(futs, timeout=120):
            key, label = futs[fut]
            try:
                val = fut.result()
                if val:
                    results.append((key, val))
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                    ET.ParseError, ValueError, OSError) as e:
                errors.append("%s: %s" % (label, str(e)[:120]))
            except Exception as e:  # never let one feed kill the run
                errors.append("%s: %s" % (label, str(e)[:120]))
    return results, errors


def build():
    jobs = [("status", n, (lambda n=n, h=h: fetch_statuspage(n, h)))
            for n, h in STATUSPAGE]
    jobs.append(("status", "Google Cloud", fetch_gcp))
    jobs += [("status", n, (lambda n=n, u=u: fetch_status_rss(n, u)))
             for n, u in STATUS_RSS]
    jobs.append(("aviation", "FAA NAS status", fetch_faa))
    jobs.append(("kev", "CISA KEV", fetch_kev))
    jobs += [("wire", n, (lambda n=n, u=u: fetch_wire(n, u))) for n, u in WIRE]

    results, errors = run_all(jobs)

    status, aviation, wire, kev = [], [], [], {}
    for key, val in results:
        if key == "status":
            status.extend(val)
        elif key == "aviation":
            aviation = val
        elif key == "kev":
            kev = val
        elif key == "wire":
            wire.extend(val)

    # Some providers share one Statuspage org (Twilio and SendGrid, say), so the
    # same notice can arrive twice under different names. Keep the first.
    seen_notice, deduped = set(), []
    for r in status:
        k = (r.get("title", "").strip().lower(), r.get("since", ""))
        if k in seen_notice:
            continue
        seen_notice.add(k)
        deduped.append(r)
    status = deduped
    status.sort(key=lambda r: (-SEV_RANK.get(r.get("sev", "minor"), 2),
                               r.get("provider", "")))
    wire.sort(key=lambda x: x.get("d") or "", reverse=True)
    wire = wire[:WIRE_MAX]

    checked = len(jobs)
    signals = {
        "generated": iso(NOW),
        "source": "automated feeds; not verified incidents",
        "checked": checked,
        "failed": len(errors),
        "counts": {
            "status": len(status),
            "status_providers": len({r.get("provider") for r in status}),
            "status_major": sum(1 for r in status
                                if SEV_RANK.get(r.get("sev"), 0) >= 3),
            "aviation": len(aviation),
            "kev_new": len(kev.get("added") or []),
        },
        "status": status[:30],
        "aviation": aviation,
        "kev": kev,
        "errors": sorted(errors),
    }
    wirefile = {"generated": iso(NOW), "items": wire,
                "window_hours": WIRE_HOURS, "errors":
                sorted(e for e in errors if any(e.startswith(n + ":")
                                                for n, _ in WIRE))}
    return signals, wirefile


def fingerprint(payload):
    body = {k: v for k, v in payload.items() if k != "generated"}
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def write_if_useful(path, payload, max_age_min):
    """Write only when the content changed or the old file is stale, so the repo
    doesn't collect a commit every run when nothing is happening."""
    new_fp = fingerprint(payload)
    payload["fingerprint"] = new_fp
    try:
        with open(path, "r", encoding="utf-8") as f:
            old = json.load(f)
        old_fp = old.get("fingerprint")
        old_when = parse_date(old.get("generated"))
        age = (NOW - old_when).total_seconds() / 60 if old_when else 1e9
        if old_fp == new_fp and age < max_age_min:
            return False
    except (OSError, ValueError):
        pass
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
        f.write("\n")
    os.replace(tmp, path)
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="auto")
    ap.add_argument("--max-age-min", type=int, default=60)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    t0 = time.time()
    signals, wire = build()
    w1 = write_if_useful(os.path.join(a.out, "signals.json"), signals, a.max_age_min)
    w2 = write_if_useful(os.path.join(a.out, "wire.json"), wire, a.max_age_min)

    c = signals["counts"]
    print("signals: %d status (%d major), %d aviation, %d new KEV, %d wire; "
          "%d/%d feeds ok in %.1fs; wrote=%s"
          % (c["status"], c["status_major"], c["aviation"], c["kev_new"],
             len(wire["items"]), signals["checked"] - signals["failed"],
             signals["checked"], time.time() - t0, w1 or w2))
    for e in signals["errors"]:
        print("  ! " + e, file=sys.stderr)
    # A run where almost nothing resolved means something is wrong upstream.
    if signals["failed"] >= signals["checked"]:
        print("every feed failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
