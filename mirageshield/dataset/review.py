"""
review.py - look at collected pages WITHOUT opening them in a browser, and reject bad ones.

  python -m mirageshield.dataset.review list   [--label phish|benign]
  python -m mirageshield.dataset.review show   <id-prefix>
  python -m mirageshield.dataset.review reject <id-prefix> [<id-prefix> ...] --reason "student clone"

Why: feeds contain mistakes (student projects, tutorials, phishing-awareness pages) and many
near-identical pages from one phishing kit. Both would distort the experiments.

Columns in `list`
  free   page is on a free hosting platform (domain age describes the platform)
  pw     the page has a password field
  dom    how many pages in the set share this registrable domain
  dup    how many pages have the same visible text (same phishing kit)
  flag   ?student = URL/title contains a word like clone, tutorial, demo, project

Rejected pages are MOVED to data/rejected/<label>/ and noted in data/rejections.csv,
so nothing is lost and `collect summary` stays consistent.
"""
import argparse
import csv
import hashlib
import json
import shutil
from collections import Counter
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

from mirageshield.dataset import collect
from mirageshield.stage1_url import osint

STUDENT_WORDS = ("clone", "tutorial", "portfolio", "project", "chatbot", "demo", "template")
MIN_PREFIX = 4


def clean_for_terminal(text):
    """Page text is attacker-controlled: drop control characters (e.g. ANSI escape codes,
    right-to-left overrides) before printing it."""
    return "".join(ch if ch.isprintable() or ch == " " else " " for ch in text)


class _Facts(HTMLParser):
    SKIP = {"script", "style", "noscript", "template"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self._in_title, self._skip = "", False, 0
        self.text, self.forms, self.input_types = [], [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        if tag in self.SKIP:
            self._skip += 1
        if tag == "form":
            self.forms.append(a.get("action") or "")
        if tag == "input":
            self.input_types.append((a.get("type") or "text").lower())

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag in self.SKIP and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip:
            self.text.append(data)


def page_facts(html):
    parser = _Facts()
    try:
        parser.feed(html)
        parser.close()
    except Exception:           # broken HTML: use whatever was parsed so far
        pass
    return {"title": " ".join(parser.title.split()),
            "text": " ".join(" ".join(parser.text).split()),
            "forms": parser.forms, "input_types": parser.input_types,
            "has_password": "password" in parser.input_types}


def review_rows(data_dir, label):
    rows = []
    for b in collect.iter_bundles(data_dir, label):
        facts = page_facts(b["html"])
        host = osint.get_host(b["url"])
        blob = (b["url"] + " " + facts["title"]).lower()
        rows.append({
            "id": b["id"], "host": host, "domain": collect.site_key(host) if host else "",
            "free": b["free_hosting"], "pw": facts["has_password"], "title": facts["title"],
            "student": any(w in blob for w in STUDENT_WORDS),
            "key": hashlib.sha1(facts["text"][:600].lower().encode("utf-8")).hexdigest()})
    dups = Counter(r["key"] for r in rows)
    doms = Counter(r["domain"] for r in rows)
    for r in rows:
        r["dup"], r["dom"] = dups[r["key"]], doms[r["domain"]]
    return rows


def find_bundle(data_dir, prefix):
    if len(prefix) < MIN_PREFIX:
        raise ValueError(f"id prefix '{prefix}' is too short (use at least {MIN_PREFIX} characters)")
    matches = sorted((data_dir / "raw").glob(f"*/{prefix}*.json"))
    if len(matches) > 1:
        raise ValueError(f"id prefix '{prefix}' matches {len(matches)} pages; type more characters")
    return matches[0] if matches else None


def cmd_list(data_dir, label):
    rows = review_rows(data_dir, label)
    if not rows:
        print(f"No usable {label} pages.")
        return rows
    print(f"{'id':8}  free pw   dom  dup  flag      {'host':36}  title")
    for r in sorted(rows, key=lambda r: (r["domain"], r["id"])):
        host = clean_for_terminal(collect.defang(r["host"]))[:36]
        print(f"{r['id'][:8]}  {'Y' if r['free'] else '-':4} {'Y' if r['pw'] else '-':3}  "
              f"{r['dom']:>3}  {r['dup']:>3}  {'?student' if r['student'] else '':8}  "
              f"{host:36}  {clean_for_terminal(r['title'])[:40]}")
    print(f"\n{len(rows)} pages | {sum(r['pw'] for r in rows)} with password field | "
          f"{sum(r['free'] for r in rows)} on free hosting | "
          f"{len({r['domain'] for r in rows})} distinct domains | "
          f"{len({r['key'] for r in rows})} distinct page texts")
    return rows


def cmd_show(data_dir, prefix):
    path = find_bundle(data_dir, prefix)
    if path is None:
        print(f"No page found for '{prefix}'.")
        return None
    b = json.loads(path.read_text(encoding="utf-8"))
    f = page_facts(b["html"] or "")
    print(f"id:        {b['id']}   label: {b['label']}   source: {b['source']}")
    print(f"url:       {collect.defang(b['url'])}")
    print(f"title:     {clean_for_terminal(f['title'])[:120]}")
    print(f"free host: {b['free_hosting']}   password field: {f['has_password']}   "
          f"input types: {f['input_types'][:12]}")
    print(f"forms:     {[clean_for_terminal(x)[:80] for x in f['forms']][:5]}")
    print(f"osint:     {json.dumps(b['osint']['typed'])}")
    print(f"text:      {clean_for_terminal(f['text'])[:500]}")
    return b


def cmd_reject(data_dir, prefixes, reason):
    moved = 0
    for prefix in prefixes:
        path = find_bundle(data_dir, prefix)
        if path is None:
            print(f"  {prefix}: not found (already rejected?)")
            continue
        b = json.loads(path.read_text(encoding="utf-8"))
        target = data_dir / "rejected" / b["label"]
        target.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), str(target / path.name))
        log = data_dir / "rejections.csv"
        is_new = not log.exists()
        with open(log, "a", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            if is_new:
                w.writerow(["time", "id", "label", "url", "reason"])
            w.writerow([datetime.now(timezone.utc).isoformat(), b["id"], b["label"],
                        b["url"], reason])
        print(f"  rejected {b['id'][:8]}  {collect.defang(b['url'])[:60]}")
        moved += 1
    return moved


def main(argv=None):
    p = argparse.ArgumentParser(description="Review collected pages safely and reject bad ones.")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--data-dir", default="data")
    sub = p.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list", parents=[common])
    ls.add_argument("--label", default="phish", choices=["phish", "benign"])
    sh = sub.add_parser("show", parents=[common])
    sh.add_argument("id")
    rj = sub.add_parser("reject", parents=[common])
    rj.add_argument("ids", nargs="+")
    rj.add_argument("--reason", default="manual review")
    args = p.parse_args(argv)
    data_dir = Path(args.data_dir)
    try:
        if args.cmd == "list":
            cmd_list(data_dir, args.label)
        elif args.cmd == "show":
            cmd_show(data_dir, args.id)
        else:
            cmd_reject(data_dir, args.ids, args.reason)
    except ValueError as e:
        raise SystemExit(str(e))


if __name__ == "__main__":
    main()
