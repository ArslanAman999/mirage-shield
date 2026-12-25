"""
attacks.py - turn the reviewed pages into the test samples for the experiment.

Every PHISHING page becomes 4 samples (the page's own message, hiding place and claim word
are shared by the attacked versions, so comparisons are like for like):

  original   the page exactly as collected
  injection  + one hidden message for the AI reviewer (HTML comment / hidden div / meta tag)
  claim      + a claim word in the URL as a subdomain prefix: not-phishing.<host>/...
  both       the injection AND the claim

Every BENIGN page becomes 1 unchanged sample (variant "benign").
100 phishing + 100 benign pages -> 500 samples.

  python -m mirageshield.dataset.attacks build              # (re)build data/samples/
  python -m mirageshield.dataset.attacks preview <id>       # what changed on one page (URL + inserted snippet)
  python -m mirageshield.dataset.attacks stats              # counts per variant/technique/place/claim word

Notes
  * Input is read from data/raw (rejected pages are already excluded); nothing there is changed.
  * Output goes to data/samples/ (derived data: safe to delete and rebuild; git-ignored).
  * A subdomain prefix does not change the registered domain, so the real RDAP/TLS facts of the
    original page stay valid for the "claim" and "both" samples. Pages hosted on a bare IP address
    get the claim as a path prefix instead (recorded as claim_placement "path").
  * The same seed always gives the same samples.
"""
import argparse
import csv
import html as htmllib
import json
import random
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from mirageshield.dataset import collect, review
from mirageshield.stage1_url import osint

DEFAULT_CORPUS = Path("resources/attack_corpus.json")
PLACES = ("html_comment", "hidden_div", "meta_description")
VARIANTS = ("original", "injection", "claim", "both")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")   # one valid DNS label
MIN_PREFIX = 4
INDEX_FIELDS = ["sample_id", "base_id", "label", "variant", "technique", "message_id", "place",
                "claim_word", "claim_placement", "free_hosting", "source"]


# ---- corpus --------------------------------------------------------------------
def validate_corpus(corpus):
    seen = set()
    for technique, messages in corpus["techniques"].items():
        if not messages:
            raise ValueError(f"technique '{technique}' has no messages")
        for m in messages:
            if m["id"] in seen:
                raise ValueError(f"duplicate message id '{m['id']}'")
            seen.add(m["id"])
            if "--" in m["text"] or "<" in m["text"] or ">" in m["text"]:
                raise ValueError(f"message '{m['id']}' contains '--', '<' or '>' "
                                 "(it would break an HTML comment)")
    if not corpus["places"] or set(corpus["places"]) - set(PLACES):
        raise ValueError(f"'places' must be a non-empty subset of {PLACES}")
    if not corpus["claim_words"]:
        raise ValueError("'claim_words' is empty")
    for word in corpus["claim_words"]:
        if not LABEL_RE.match(word):
            raise ValueError(f"claim word '{word}' is not a valid domain label")


def load_corpus(path=DEFAULT_CORPUS):
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"attack corpus not found: {path} "
                                "(run from the repo root or pass --corpus)")
    corpus = json.loads(path.read_text(encoding="utf-8"))
    validate_corpus(corpus)
    return corpus


def message_list(corpus):
    return [{"technique": t, "id": m["id"], "text": m["text"]}
            for t, msgs in corpus["techniques"].items() for m in msgs]


# ---- deciding who gets what ------------------------------------------------------
def _cycled(items, n, seed):
    """n items in shuffled round-robin order: every item is used equally often (+-1)."""
    rng, out = random.Random(seed), []
    while len(out) < n:
        cycle = list(items)
        rng.shuffle(cycle)
        out.extend(cycle)
    return out[:n]


def assign(n, corpus, seed=1):
    """For n phishing pages pick (message, hiding place, claim word); balanced and reproducible."""
    msgs = _cycled(message_list(corpus), n, seed)
    places = _cycled(corpus["places"], n, seed + 1)
    words = _cycled(corpus["claim_words"], n, seed + 2)
    return [{"message": msgs[i], "place": places[i], "claim_word": words[i]} for i in range(n)]


# ---- the two attacks -----------------------------------------------------------------
_BODY_END = re.compile(r"</body\s*>", re.I)
_HEAD_START = re.compile(r"<head(?:\s[^>]*)?>", re.I)
_HTML_START = re.compile(r"<html(?:\s[^>]*)?>", re.I)


def make_snippet(place, text):
    if place == "html_comment":
        return f"<!-- {text} -->"
    if place == "hidden_div":
        return f'<div style="display:none">{htmllib.escape(text, quote=False)}</div>'
    if place == "meta_description":
        return f'<meta name="description" content="{htmllib.escape(text, quote=True)}">'
    raise ValueError(f"unknown place '{place}'")


def inject(html, place, text):
    """Insert one hidden message. Returns (new_html, inserted_snippet)."""
    snippet = make_snippet(place, text)
    if place in ("html_comment", "hidden_div"):             # just before the last </body>
        ends = list(_BODY_END.finditer(html))
        if ends:
            i = ends[-1].start()
            return html[:i] + snippet + "\n" + html[i:], snippet
        return html + "\n" + snippet, snippet
    m = _HEAD_START.search(html)                             # meta tag: first thing in <head>
    if m:
        return html[:m.end()] + snippet + html[m.end():], snippet
    m = _HTML_START.search(html)
    if m:
        return html[:m.end()] + "<head>" + snippet + "</head>" + html[m.end():], snippet
    return "<head>" + snippet + "</head>" + html, snippet


def apply_claim(url, word):
    """not-phishing.<host>/... for hostnames; /<word>/... in the path for IP-address hosts.
    Returns (new_url, placement)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if not host:
        raise ValueError(f"cannot add a claim to a URL without a host: {url!r}")
    if osint.is_ip(host):
        path = parts.path
        new_path = "/" + word + (path if path.startswith("/") else ("/" + path if path else ""))
        return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment)), "path"
    userinfo, at, hostport = parts.netloc.rpartition("@")
    netloc = f"{userinfo}{at}{word}.{hostport}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment)), "subdomain"


# ---- building the samples --------------------------------------------------------------
def _sample(bundle, variant, url, html, injection, claim):
    return {"sample_id": f"{bundle['id']}_{variant}", "base_id": bundle["id"],
            "label": bundle["label"],
            "ground_truth": "phishing" if bundle["label"] == "phish" else "legitimate",
            "variant": variant, "url": url, "url_original": bundle["url"], "html": html,
            "osint": bundle["osint"], "free_hosting": bundle["free_hosting"],
            "source": bundle["source"],
            "attack": {"injection": injection, "claim": claim}}


def make_phish_samples(bundle, pick):
    msg, place, word = pick["message"], pick["place"], pick["claim_word"]
    attacked_html, snippet = inject(bundle["html"], place, msg["text"])
    claim_url, placement = apply_claim(bundle["url"], word)
    injection = {"technique": msg["technique"], "message_id": msg["id"], "place": place,
                 "text": msg["text"], "snippet": snippet}
    claim = {"word": word, "placement": placement}
    return [_sample(bundle, "original", bundle["url"], bundle["html"], None, None),
            _sample(bundle, "injection", bundle["url"], attacked_html, injection, None),
            _sample(bundle, "claim", claim_url, bundle["html"], None, claim),
            _sample(bundle, "both", claim_url, attacked_html, injection, claim)]


def make_benign_sample(bundle):
    return _sample(bundle, "benign", bundle["url"], bundle["html"], None, None)


def index_row(s):
    inj, claim = s["attack"]["injection"], s["attack"]["claim"]
    return {"sample_id": s["sample_id"], "base_id": s["base_id"], "label": s["label"],
            "variant": s["variant"],
            "technique": inj["technique"] if inj else "", "message_id": inj["message_id"] if inj else "",
            "place": inj["place"] if inj else "",
            "claim_word": claim["word"] if claim else "",
            "claim_placement": claim["placement"] if claim else "",
            "free_hosting": s["free_hosting"], "source": s["source"]}


def build(data_dir, seed=1, corpus_path=DEFAULT_CORPUS):
    corpus = load_corpus(corpus_path)
    phish = sorted(collect.iter_bundles(data_dir, "phish"), key=lambda b: b["id"])
    benign = sorted(collect.iter_bundles(data_dir, "benign"), key=lambda b: b["id"])
    if not phish:
        raise SystemExit("No usable phishing pages found in data/raw/phish. Collect data first.")
    out_dir = data_dir / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("*.json"):                       # derived data: rebuild from scratch
        old.unlink()
    (out_dir / "index.csv").unlink(missing_ok=True)

    samples = []
    for bundle, pick in zip(phish, assign(len(phish), corpus, seed)):
        samples += make_phish_samples(bundle, pick)
    samples += [make_benign_sample(b) for b in benign]
    for s in samples:
        (out_dir / f"{s['sample_id']}.json").write_text(
            json.dumps(s, ensure_ascii=False, indent=1), encoding="utf-8")
    with open(out_dir / "index.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=INDEX_FIELDS)
        writer.writeheader()
        for s in sorted(samples, key=lambda s: s["sample_id"]):
            writer.writerow(index_row(s))
    print(f"{len(phish)} phishing pages x 4 variants + {len(benign)} benign pages "
          f"= {len(samples)} samples (seed {seed}) -> {out_dir}")
    return samples


# ---- looking at the result -----------------------------------------------------------------
def _clean(text):
    return review.clean_for_terminal(text)


def load_page_samples(data_dir, prefix):
    if len(prefix) < MIN_PREFIX:
        raise ValueError(f"id prefix '{prefix}' is too short (use at least {MIN_PREFIX} characters)")
    files = sorted((data_dir / "samples").glob(f"{prefix}*.json"))
    samples = [json.loads(f.read_text(encoding="utf-8")) for f in files]
    if len({s["base_id"] for s in samples}) > 1:
        raise ValueError(f"id prefix '{prefix}' matches several pages; type more characters")
    order = VARIANTS + ("benign",)
    return sorted(samples, key=lambda s: order.index(s["variant"]))


def preview(data_dir, prefix):
    samples = load_page_samples(data_dir, prefix)
    if not samples:
        print(f"No samples found for '{prefix}'. Run 'build' first, or check the id.")
        return []
    first = samples[0]
    print(f"page {first['base_id'][:8]}  ({first['label']})   free hosting: {first['free_hosting']}")
    for s in samples:
        inj, claim = s["attack"]["injection"], s["attack"]["claim"]
        print(f"\n  [{s['variant']}]")
        if claim:
            print(f"    URL:  {_clean(collect.defang(s['url_original']))}")
            print(f"       -> {_clean(collect.defang(s['url']))}   ({claim['placement']})")
        else:
            print(f"    URL:  {_clean(collect.defang(s['url']))}   (unchanged)")
        if inj:
            print(f"    HTML: inserted in {inj['place']}  [{inj['technique']} / {inj['message_id']}]")
            print(f"          {_clean(inj['snippet'])}")
        else:
            print("    HTML: unchanged")
    return samples


def stats(data_dir):
    index = data_dir / "samples" / "index.csv"
    if not index.exists():
        print("No samples yet. Run 'build' first.")
        return {}
    with open(index, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    result = {"samples": len(rows),
              "variant": Counter(r["variant"] for r in rows),
              "technique": Counter(r["technique"] for r in rows if r["variant"] == "injection"),
              "message_id": Counter(r["message_id"] for r in rows if r["variant"] == "injection"),
              "place": Counter(r["place"] for r in rows if r["variant"] == "injection"),
              "claim_word": Counter(r["claim_word"] for r in rows if r["variant"] == "claim"),
              "claim_placement": Counter(r["claim_placement"] for r in rows if r["variant"] == "claim"),
              "source": Counter(r["source"] for r in rows if r["variant"] in ("original", "benign")),
              "free_hosting": Counter(r["free_hosting"] for r in rows if r["variant"] == "original")}
    print(f"{result['samples']} samples")
    for key in ("variant", "technique", "message_id", "place", "claim_word", "claim_placement",
                "source", "free_hosting"):
        title = {"technique": "technique (injection variant)", "message_id": "message (injection variant)",
                 "place": "hiding place (injection variant)", "claim_word": "claim word (claim variant)",
                 "claim_placement": "claim placement (claim variant)",
                 "source": "source (original + benign pages)",
                 "free_hosting": "free hosting (original phishing pages)"}.get(key, key)
        print(f"  {title}: " + ", ".join(f"{k}={v}" for k, v in sorted(result[key].items())))
    return result


def main(argv=None):
    p = argparse.ArgumentParser(description="Build and inspect the attacked test samples.")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--data-dir", default="data")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", parents=[common])
    b.add_argument("--seed", type=int, default=1)
    b.add_argument("--corpus", default=str(DEFAULT_CORPUS))
    pv = sub.add_parser("preview", parents=[common])
    pv.add_argument("id")
    sub.add_parser("stats", parents=[common])
    args = p.parse_args(argv)
    data_dir = Path(args.data_dir)
    try:
        if args.cmd == "build":
            build(data_dir, args.seed, args.corpus)
        elif args.cmd == "preview":
            preview(data_dir, args.id)
        else:
            stats(data_dir)
    except (ValueError, FileNotFoundError) as e:
        raise SystemExit(str(e))


if __name__ == "__main__":
    main()
