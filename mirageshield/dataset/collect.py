"""
collect.py - build the dataset. For every URL it fetches the page HTML (plain HTTP,
NO browser, NO JavaScript is executed), looks up domain/TLS facts with osint.py, and
saves ONE JSON "bundle" per page. Bundles hold the RAW html; cleaning happens later.

Commands
  python -m mirageshield.dataset.collect phish  --count 50              # fresh URLs from the OpenPhish community feed
  python -m mirageshield.dataset.collect benign --count 50              # random normal sites from the Tranco list
  python -m mirageshield.dataset.collect urls --file resources/benign_login_urls.txt --label benign --source manual_login
  python -m mirageshield.dataset.collect summary                        # how many usable pages do we have?

Options worth knowing
  --count N          collect at least N NEW usable pages this run (re-running adds more)
  --feed-file F      use a feed you downloaded yourself (phish);  --tranco-file F (benign)
  --max-per-domain   max attempts per registrable domain (default 2 for phish) so one
                     phishing kit hosted on one domain does not dominate the dataset
  --no-require-input phish pages must contain an <input> by default (drops blank/decoy pages)

SAFETY: run this inside a virtual machine. Never open the saved pages in a browser;
that is why html is stored inside .json files. Keep the data/ folder out of git.
Needs: pip install -e .   (from the repo root; installs requests, tldextract, cryptography)
"""
import argparse
import csv
import hashlib
import io
import json
import random
import re
import threading
import time
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import requests
import urllib3

from mirageshield.stage1_url import osint

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

OPENPHISH_FEED = "https://openphish.com/feed.txt"
TRANCO_ZIP = "https://tranco-list.eu/top-1m.csv.zip"
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
MAX_BYTES = 2_000_000        # never keep more than 2 MB of HTML per page
MIN_TEXT_CHARS = 100         # pages with less visible text are treated as blank/decoy
FETCH_TIMEOUT = 15

# Free hosting platforms: domain age here describes the PLATFORM, not the attacker.
# We only flag them (bundle["free_hosting"]); you decide in analysis whether to drop them.
FREE_HOSTING = {
    "weebly.com", "wixsite.com", "blogspot.com", "github.io", "pages.dev", "workers.dev",
    "netlify.app", "vercel.app", "web.app", "firebaseapp.com", "herokuapp.com",
    "glitch.me", "000webhostapp.com", "godaddysites.com", "square.site", "webflow.io",
    "notion.site", "ipfs.io", "weeblysite.com", "myportfolio.com", "sites.google.com",
}

OSINT_LOCK = threading.Lock()   # RDAP servers rate-limit, and osint caches a file: go one at a time
LOG_LOCK = threading.Lock()


# ---- small helpers ---------------------------------------------------------
def url_id(url):
    return hashlib.sha1(url.encode("utf-8")).hexdigest()[:16]


def defang(url):
    """Make a URL unclickable when printed: http://a.com -> hxxp://a[.]com"""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def site_key(host):
    return host if osint.is_ip(host) else osint.registrable_domain(host)


def is_free_hosting(host):
    return bool(host) and not osint.is_ip(host) and osint.registrable_domain(host) in FREE_HOSTING


def visible_text_length(html):
    """Very rough length of human-readable text (the real cleaner comes later)."""
    text = re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", html)
    text = re.sub(r"(?s)<!--.*?-->", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return len(" ".join(text.split()))


def header_charset(content_type):
    m = re.search(r"charset=([\w.\-]+)", content_type or "", re.I)
    return m.group(1).strip("\"'") if m else None


def meta_charset(body):
    m = re.search(rb"<meta[^>]+charset\s*=\s*[\"']?\s*([\w.\-]+)", body[:4096], re.I)
    return m.group(1).decode("ascii", "ignore") if m else None


def decode_body(body, declared=None):
    """Best-effort text decoding: UTF-8, then the charset declared in the HTTP header or in
    <meta>, then a statistical guess. A wrong guess is rejected (strict decoding)."""
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        pass
    for enc in (declared, meta_charset(body)):
        if enc:
            try:
                return body.decode(enc)
            except (LookupError, UnicodeDecodeError):
                continue
    try:
        from charset_normalizer import from_bytes     # installed together with requests
        best = from_bytes(body[:300000]).best()
        if best is not None:
            return str(best)
    except Exception:
        pass
    return body.decode("windows-1252", errors="replace")


# ---- fetching one page -----------------------------------------------------
def fetch_page(url):
    """Returns (info, html). info always has the same keys, html is None on failure."""
    info = {"status": None, "final_url": None, "content_type": None,
            "bytes": 0, "truncated": False, "error": None}
    html = None
    try:
        with requests.Session() as session:
            session.max_redirects = 5
            with session.get(url, headers={"User-Agent": USER_AGENT,
                                           "Accept": "text/html,*/*;q=0.8"},
                             timeout=FETCH_TIMEOUT, verify=False, stream=True,
                             allow_redirects=True) as r:
                info["status"] = r.status_code
                info["final_url"] = r.url
                info["content_type"] = r.headers.get("Content-Type", "")
                chunks, total = [], 0
                for chunk in r.iter_content(65536):
                    if total + len(chunk) > MAX_BYTES:
                        chunks.append(chunk[:MAX_BYTES - total])
                        info["truncated"] = True
                        total = MAX_BYTES
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                body = b"".join(chunks)
                info["bytes"] = len(body)
                html = decode_body(body, header_charset(info["content_type"]))
    except requests.RequestException as e:
        info["error"] = type(e).__name__
    return info, html


def judge_usable(original_url, info, html, require_input, min_text):
    """Decide if a fetched page belongs in the dataset. Returns (usable, reason)."""
    if info["error"]:
        return False, f"fetch_error:{info['error']}"
    if info["status"] != 200:
        return False, f"http_{info['status']}"
    head = (html or "")[:3000].lower()
    if ("html" not in (info["content_type"] or "").lower()
            and "<html" not in head and "<body" not in head):
        return False, "not_html"
    final = info["final_url"] or original_url
    if site_key(osint.get_host(original_url)) != site_key(osint.get_host(final)):
        return False, "redirected_offsite"
    if visible_text_length(html or "") < min_text:
        return False, "too_little_text"
    if require_input and "<input" not in (html or "").lower():
        return False, "no_input_field"
    return True, "ok"


def process_url(url, label, source, require_input=False, min_text=MIN_TEXT_CHARS):
    """Fetch + judge + (if usable) OSINT. Never raises: problems become reasons."""
    host = osint.get_host(url)
    bundle = {"id": url_id(url), "label": label, "source": source, "url": url,
              "collected_at": datetime.now(timezone.utc).isoformat(),
              "free_hosting": is_free_hosting(host),
              "fetch": {}, "html": None, "osint": None}
    try:
        info, html = fetch_page(url)
        usable, reason = judge_usable(url, info, html, require_input, min_text)
        bundle["fetch"] = {**info, "usable": usable, "reason": reason}
        if usable:
            bundle["html"] = html
            try:
                with OSINT_LOCK:
                    bundle["osint"] = osint.collect_osint(url)
                    time.sleep(0.3)
            except Exception as e:                      # keep the page, mark OSINT as failed
                failed = osint.collect_osint("")        # (all-default typed fields)
                failed["typed"]["rdap_status"] = "error"
                failed["raw"]["error"] = type(e).__name__
                bundle["osint"] = failed
    except Exception as e:
        bundle["fetch"] = {"status": None, "final_url": None, "content_type": None,
                           "bytes": 0, "truncated": False, "error": type(e).__name__,
                           "usable": False, "reason": f"internal_error:{type(e).__name__}"}
    return bundle


# ---- saving and history ------------------------------------------------------
def save_bundle(bundle, data_dir):
    folder = data_dir / "raw" / bundle["label"]
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{bundle['id']}.json").write_text(
        json.dumps(bundle, ensure_ascii=False, indent=1), encoding="utf-8")
    with LOG_LOCK:
        log = data_dir / "collection_log.csv"
        is_new = not log.exists()
        with open(log, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if is_new:
                writer.writerow(["time", "id", "label", "source", "url", "usable", "reason"])
            writer.writerow([bundle["collected_at"], bundle["id"], bundle["label"],
                             bundle["source"], bundle["url"],
                             bundle["fetch"]["usable"], bundle["fetch"]["reason"]])


def load_history(data_dir, label):
    """Ids already attempted (any label) and attempts per domain for this label."""
    ids, counts = set(), Counter()
    for f in (data_dir / "raw").glob("*/*.json"):
        ids.add(f.stem)
    log = data_dir / "collection_log.csv"
    if log.exists():
        with open(log, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                ids.add(row["id"])
                if row["label"] == label:
                    counts[site_key(osint.get_host(row["url"]))] += 1
    return ids, counts


def rejected_ids(data_dir):
    """Ids of pages removed during manual review (see review.py)."""
    path = data_dir / "rejections.csv"
    if not path.exists():
        return set()
    with open(path, encoding="utf-8") as f:
        return {row["id"] for row in csv.DictReader(f)}


def iter_bundles(data_dir, label, usable_only=True):
    """Yield the saved bundles (dicts) of one label. Rejected pages were moved out of
    raw/, so they never show up here."""
    for f in sorted((data_dir / "raw" / label).glob("*.json")):
        bundle = json.loads(f.read_text(encoding="utf-8"))
        if usable_only and not bundle["fetch"]["usable"]:
            continue
        yield bundle


def apply_domain_cap(urls, counts, cap):
    counts = Counter(counts)
    kept = []
    for u in urls:
        key = site_key(osint.get_host(u))
        if counts[key] < cap:
            counts[key] += 1
            kept.append(u)
    return kept


# ---- the collection loop -----------------------------------------------------
def run_collection(candidates, label, source, target, data_dir, workers=6,
                   max_per_domain=2, require_input=False, min_text=MIN_TEXT_CHARS):
    candidates = list(dict.fromkeys(candidates))     # same URL listed twice -> fetch it once
    done_ids, counts = load_history(data_dir, label)
    fresh = [u for u in candidates if url_id(u) not in done_ids]
    fresh = apply_domain_cap(fresh, counts, max_per_domain)
    print(f"{len(candidates)} candidates -> {len(fresh)} new after skipping seen/over-cap. "
          f"Goal: {target} usable.")
    attempted = usable_new = 0
    step = max(1, workers * 2)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i in range(0, len(fresh), step):
            if usable_new >= target:
                break
            chunk = fresh[i:i + step]
            for bundle in pool.map(
                    lambda u: process_url(u, label, source, require_input, min_text), chunk):
                save_bundle(bundle, data_dir)
                attempted += 1
                ok = bundle["fetch"]["usable"]
                usable_new += ok
                print(f"[{usable_new}/{target} usable] {'OK  ' if ok else 'skip'} "
                      f"{bundle['fetch']['reason']:<28} {defang(bundle['url'])[:70]}")
    print(f"Done: {usable_new} usable out of {attempted} attempted.")
    return attempted, usable_new


# ---- candidate sources -------------------------------------------------------
def parse_feed(text):
    urls = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(("http://", "https://")):
            urls.append(line)
    return urls


def save_snapshot(data_dir, name, content):
    folder = data_dir / "feeds"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{name}_{datetime.now(timezone.utc):%Y%m%d_%H%M}"
    path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return path


def get_openphish(data_dir, feed_file=None):
    if feed_file:
        return parse_feed(Path(feed_file).read_text(encoding="utf-8", errors="replace"))
    r = requests.get(OPENPHISH_FEED, headers={"User-Agent": USER_AGENT}, timeout=30)
    r.raise_for_status()
    save_snapshot(data_dir, "openphish.txt", r.text)
    return parse_feed(r.text)


def parse_tranco(zip_bytes):
    """Returns [(rank, domain), ...] from the Tranco zip (csv lines 'rank,domain')."""
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
        name = z.namelist()[0]
        text = z.read(name).decode("utf-8", errors="replace")
    rows = []
    for line in text.splitlines():
        rank, _, domain = line.partition(",")
        if rank.isdigit() and domain:
            rows.append((int(rank), domain.strip()))
    return rows


def sample_tranco(rows, min_rank, max_rank, n, seed):
    pool = [d for rank, d in rows if min_rank <= rank <= max_rank]
    random.Random(seed).shuffle(pool)
    return pool[:n]


def get_tranco(data_dir, tranco_file=None):
    if tranco_file:
        return parse_tranco(Path(tranco_file).read_bytes())
    r = requests.get(TRANCO_ZIP, headers={"User-Agent": USER_AGENT}, timeout=180)
    r.raise_for_status()
    save_snapshot(data_dir, "tranco_top1m.zip", r.content)
    return parse_tranco(r.content)


# ---- summary -----------------------------------------------------------------
def summarize(data_dir, quiet=False):
    log = data_dir / "collection_log.csv"
    if not log.exists():
        print("No data yet.")
        return {}
    with open(log, encoding="utf-8") as f:
        rows = list({r["id"]: r for r in csv.DictReader(f)}.values())   # one row per page
    rejected = rejected_ids(data_dir)
    stats = {}
    for label in sorted({r["label"] for r in rows}):
        sub = [r for r in rows if r["label"] == label]
        good = [r for r in sub if r["usable"] == "True" and r["id"] not in rejected]
        n_rej = sum(r["id"] in rejected for r in sub)
        reasons = Counter(r["reason"] for r in sub if r["usable"] != "True")
        stats[label] = {"attempted": len(sub), "usable": len(good), "rejected": n_rej,
                        "reasons": dict(reasons),
                        "sources": dict(Counter(r["source"] for r in good))}
        if not quiet:
            extra = f"  ({n_rej} rejected in review)" if n_rej else ""
            print(f"{label}: {len(good)} usable / {len(sub)} attempted{extra}   "
                  f"sources: {stats[label]['sources']}")
            for reason, n in reasons.most_common():
                print(f"      {n:4d}  not usable: {reason}")
    return stats


# ---- command line ------------------------------------------------------------
def main(argv=None):
    p = argparse.ArgumentParser(description="Collect phishing/benign pages into JSON bundles.")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--data-dir", default="data")
    common.add_argument("--workers", type=int, default=6)
    common.add_argument("--min-text", type=int, default=MIN_TEXT_CHARS)
    common.add_argument("--seed", type=int, default=1)
    sub = p.add_subparsers(dest="cmd", required=True)

    ph = sub.add_parser("phish", parents=[common])
    ph.add_argument("--count", type=int, default=50)
    ph.add_argument("--feed-file")
    ph.add_argument("--source", default="openphish",
                    help="name stored with each page, e.g. phishdb when using another feed file")
    ph.add_argument("--max-per-domain", type=int, default=2)
    ph.add_argument("--no-require-input", action="store_true")

    be = sub.add_parser("benign", parents=[common])
    be.add_argument("--count", type=int, default=50)
    be.add_argument("--min-rank", type=int, default=1000)
    be.add_argument("--max-rank", type=int, default=100000)
    be.add_argument("--tranco-file")

    ur = sub.add_parser("urls", parents=[common])
    ur.add_argument("--file", required=True)
    ur.add_argument("--label", required=True, choices=["phish", "benign"])
    ur.add_argument("--source", default="manual")
    ur.add_argument("--count", type=int, default=10**9)

    sub.add_parser("summary", parents=[common])
    args = p.parse_args(argv)
    data_dir = Path(args.data_dir)

    if args.cmd == "summary":
        summarize(data_dir)
        return
    if args.cmd == "phish":
        try:
            urls = get_openphish(data_dir, args.feed_file)
        except requests.RequestException as e:
            raise SystemExit(f"Could not download the feed ({type(e).__name__}). Download "
                             f"{OPENPHISH_FEED} in your VM and pass --feed-file feed.txt")
        random.Random(args.seed).shuffle(urls)
        run_collection(urls, "phish", args.source, args.count, data_dir, args.workers,
                       args.max_per_domain, not args.no_require_input, args.min_text)
    elif args.cmd == "benign":
        try:
            rows = get_tranco(data_dir, args.tranco_file)
        except requests.RequestException as e:
            raise SystemExit(f"Could not download Tranco ({type(e).__name__}). Download the "
                             f"list from tranco-list.eu and pass --tranco-file top-1m.csv.zip")
        domains = sample_tranco(rows, args.min_rank, args.max_rank, args.count * 5, args.seed)
        run_collection([f"https://{d}/" for d in domains], "benign", "tranco", args.count,
                       data_dir, args.workers, 1, False, args.min_text)
    elif args.cmd == "urls":
        urls = parse_feed(Path(args.file).read_text(encoding="utf-8"))
        run_collection(urls, args.label, args.source, min(args.count, len(urls)), data_dir,
                       args.workers, 10**6, False, args.min_text)


if __name__ == "__main__":
    main()
