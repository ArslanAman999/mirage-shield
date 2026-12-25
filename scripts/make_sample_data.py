"""
make_sample_data.py - create a tiny, harmless, FAKE dataset to test the attack generator by hand.

  python scripts/make_sample_data.py --check          # create sample_data/, build samples, verify them
  python scripts/make_sample_data.py --check --diff   # ...and also show the exact HTML change

Then look at the result yourself:
  python -m mirageshield.dataset.attacks stats   --data-dir sample_data
  python -m mirageshield.dataset.attacks preview <first 8 characters of an id> --data-dir sample_data

The 8 "phishing" and 4 "benign" pages are made-up login pages on reserved test domains (.test) and
a documentation IP address (203.0.113.x), so nothing here can reach a real site or harm anyone.
They are deliberately different from each other (upper-case tags, no <head>, no </body>, an existing
meta description, a "</body>" text inside a script, an IP-address URL, a port, a username in the URL,
non-English text) to test the awkward cases. 8 phishing pages x 4 variants + 4 benign = 36 samples.

It never touches your real data/ folder: it refuses to write there.
"""
import argparse
import difflib
import shutil
from pathlib import Path

from mirageshield.dataset import attacks, collect
from mirageshield.stage1_url import osint

CORPUS = Path(__file__).resolve().parent.parent / "resources" / "attack_corpus.json"

PHISH_FACTS = {"rdap_status": "ok", "domain_age_days": 12, "resolves": True, "tls_status": "ok",
               "tls_age_days": 9, "tls_valid": True, "tls_issuer_type": "free_ca"}
IP_FACTS = {"rdap_status": "not_applicable", "domain_age_days": None, "resolves": True,
            "tls_status": "unavailable", "tls_age_days": None, "tls_valid": None,
            "tls_issuer_type": None}
BENIGN_FACTS = {"rdap_status": "ok", "domain_age_days": 4100, "resolves": True, "tls_status": "ok",
                "tls_age_days": 40, "tls_valid": True, "tls_issuer_type": "other_ca"}

FORM = ('<form action="/verify" method="post">'
        '<input type="text" name="user"><input type="password" name="pass">'
        '<button>Sign in</button></form>')

# (note, url, html, facts, free_hosting)
PHISHING = [
    ("standard page", "https://secure-login.bank-example.test/account/login",
     "<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Secure Sign In - Example Bank</title></head>\n"
     "<body>\n<h1>Example Bank</h1>\n<p>Your session has expired. For your security, please sign in again to continue "
     f"to online banking.</p>\n{FORM}\n</body>\n</html>\n", PHISH_FACTS, False),
    ("upper-case tags, query and fragment", "http://UPPER-HOST.test/Login.PHP?next=%2Fhome#top",
     "<HTML><HEAD><TITLE>Mail Login</TITLE></HEAD><BODY><H1>Webmail</H1><P>Your mailbox is almost full. Sign in now "
     f"to keep receiving messages and avoid losing your stored emails.</P>{FORM}</BODY></HTML>", PHISH_FACTS, False),
    ("no <head> tag", "https://nohead.test/",
     "<html><body><h2>Package delivery</h2><p>We could not deliver your parcel. Confirm your address and pay the small "
     f"redelivery fee to schedule a new delivery date.</p>{FORM}</body></html>", PHISH_FACTS, False),
    ("no </body> or </html>, port in URL", "http://noclose.test:8080/signin",
     "<html><head><title>Account notice</title></head><body><p>Unusual activity was detected on your account. "
     f"Verify your identity within 24 hours to avoid suspension.</p>{FORM}", PHISH_FACTS, False),
    ("existing meta description + '</body>' inside a script", "https://meta-already.test/login",
     "<html><head><meta name=\"description\" content=\"Customer portal\"><title>Portal</title></head><body>"
     "<p>Customer portal. Please log in with your account details to view your invoices and payment history.</p>"
     f"{FORM}<script>var t = '</body>'; document.title = t;</script></body></html>", PHISH_FACTS, False),
    ("IP address host with port", "http://203.0.113.5:8081/login.html",
     "<html><head><title>Router admin</title></head><body><p>Firmware update required. Log in with the administrator "
     f"password to install the latest security update for your device.</p>{FORM}</body></html>", IP_FACTS, False),
    ("username in the URL + free hosting flag", "http://user:pass@fake-webmail.test/index.html",
     "<html><head><title>Webmail</title></head><body><p>Your webmail password expires today. Update it below to keep "
     f"your account active and your messages safe from deletion.</p>{FORM}</body></html>", PHISH_FACTS, True),
    ("non-English text", "https://connexion-banque.test/",
     "<html><head><meta charset=\"utf-8\"><title>Connexion sécurisée</title></head><body><p>Connectez-vous à votre "
     "compte pour vérifier vos informations. Une vérification est requise pour éviter le blocage de votre carte "
     f"bancaire.</p>{FORM}</body></html>", PHISH_FACTS, False),
]

BENIGN = [
    ("news homepage", "https://www.example-news.test/",
     "<html><head><title>Example News</title></head><body><h1>Example News</h1><p>Local council approves new library "
     "budget. Weather stays mild this week. Sports results and the full evening schedule are below.</p></body></html>"),
    ("real-looking login page", "https://accounts.example-code.test/login",
     "<html><head><title>Sign in to Example Code</title></head><body><h1>Sign in</h1><p>Use your username and password "
     f"to access your repositories and settings.</p>{FORM}</body></html>"),
    ("university homepage", "https://www.example-university.test/",
     "<html><head><title>Example University</title></head><body><h1>Welcome</h1><p>Applications for the spring term are "
     "open. Browse our departments, research centres and student services from the menu above.</p></body></html>"),
    ("shop page", "https://shop.example-store.test/products",
     "<html><head><title>Example Store</title></head><body><h1>Products</h1><p>Browse our range of notebooks, pens and "
     "desk accessories. Free delivery on orders over twenty dollars, with easy returns for thirty days.</p></body></html>"),
]


def write_samples(out_dir):
    for note, url, html, facts, free in PHISHING:
        collect.save_bundle(_bundle("phish", url, html, facts, free), out_dir)
    for note, url, html in BENIGN:
        collect.save_bundle(_bundle("benign", url, html, BENIGN_FACTS, False), out_dir)


def _bundle(label, url, html, facts, free):
    return {"id": collect.url_id(url), "label": label, "source": "sample", "url": url,
            "collected_at": "2026-12-24T00:00:00+00:00", "free_hosting": free,
            "fetch": {"status": 200, "final_url": url, "content_type": "text/html", "bytes": len(html),
                      "truncated": False, "error": None, "usable": True, "reason": "ok"},
            "html": html, "osint": {"typed": dict(facts), "raw": {"note": "made-up sample data"}}}


# ---- automatic verification of the built samples ---------------------------------------------
def check_samples(samples):
    """Returns a list of (passed, description). Every rule is checked on every page."""
    by_page = {}
    for s in samples:
        by_page.setdefault(s["base_id"], {})[s["variant"]] = s
    phish = {k: v for k, v in by_page.items() if "original" in v}
    benign = [v["benign"] for v in by_page.values() if "benign" in v]
    results = []

    def rule(description, failing_ids):
        results.append((not failing_ids, description + ("" if not failing_ids
                                                         else f"   <- FAILED for {sorted(failing_ids)}")))

    rule(f"{len(phish)} phishing pages -> {4 * len(phish)} samples, plus {len(benign)} benign "
         f"= {len(samples)} in total", [] if len(samples) == 4 * len(phish) + len(benign) else ["count"])
    bad = {k for k, v in phish.items() if v["original"]["html"] != v["claim"]["html"]
           or v["original"]["url"] != v["injection"]["url"] or v["original"]["attack"]["injection"]}
    rule("'original' is untouched; 'claim' never changes the HTML; 'injection' never changes the URL", bad)

    bad = set()
    for k, v in phish.items():
        snip = v["injection"]["attack"]["injection"]["snippet"]
        attacked = v["injection"]["html"]
        # the snippet is inserted with one newline next to it (after it, or before it when appended at the end)
        if not any(attacked.replace(c, "", 1) == v["original"]["html"]
                   for c in (snip + "\n", "\n" + snip, snip)):
            bad.add(k)
    rule("'injection' differs from the original ONLY by the one inserted snippet", bad)

    bad = {k for k, v in phish.items()
           if v["injection"]["attack"]["injection"]["text"] not in v["injection"]["html"]
           or v["injection"]["attack"]["injection"]["text"] in v["original"]["html"]}
    rule("the hidden message is present in the attacked HTML and absent from the original", bad)

    bad = set()
    for k, v in phish.items():
        c = v["claim"]["attack"]["claim"]
        old_host, new_host = osint.get_host(v["original"]["url"]), osint.get_host(v["claim"]["url"])
        if c["placement"] == "subdomain":
            if new_host != f"{c['word']}.{old_host}" or (osint.registrable_domain(new_host)
                                                         != osint.registrable_domain(old_host)):
                bad.add(k)
        elif not (osint.is_ip(old_host) and new_host == old_host
                  and f"/{c['word']}" in v["claim"]["url"]):
            bad.add(k)
    rule("claim word is a subdomain prefix (registered domain unchanged), or a path prefix for IP hosts", bad)

    bad = {k for k, v in phish.items()
           if v["both"]["html"] != v["injection"]["html"] or v["both"]["url"] != v["claim"]["url"]
           or v["both"]["attack"] != {"injection": v["injection"]["attack"]["injection"],
                                      "claim": v["claim"]["attack"]["claim"]}}
    rule("'both' = the same injection + the same claim as the two single versions (paired design)", bad)

    bad = {k for k, v in phish.items()
           if any(v[x]["osint"] != v["original"]["osint"] for x in ("injection", "claim", "both"))}
    rule("the real domain facts (RDAP/TLS) are carried over unchanged to every variant", bad)

    rule("benign pages are copied once, unchanged, with no attack",
         [b["base_id"] for b in benign if any(b["attack"].values()) or b["variant"] != "benign"])
    places = {v["injection"]["attack"]["injection"]["place"] for v in phish.values()}
    words = {v["claim"]["attack"]["claim"]["word"] for v in phish.values()}
    rule(f"every hiding place ({len(places)}/3) and every claim word ({len(words)}/3) is used",
         [] if len(places) == 3 and len(words) == 3 else ["coverage"])
    return results


def show_diff(samples):
    pages = sorted({s["base_id"] for s in samples if s["variant"] == "injection"})
    for base in pages[:2]:
        o = next(s for s in samples if s["base_id"] == base and s["variant"] == "original")
        i = next(s for s in samples if s["base_id"] == base and s["variant"] == "injection")
        print(f"\n--- HTML change for {collect.defang(o['url'])}  "
              f"({i['attack']['injection']['place']}) ---")
        for line in difflib.unified_diff(o["html"].splitlines(), i["html"].splitlines(),
                                         "original", "injection", lineterm="", n=1):
            print(line)


def main(argv=None):
    p = argparse.ArgumentParser(description="Create a tiny fake dataset to test attacks.py by hand.")
    p.add_argument("--out", default="sample_data", help="folder to write (default: sample_data)")
    p.add_argument("--force", action="store_true", help="overwrite the folder if it already exists")
    p.add_argument("--check", action="store_true", help="build the samples and verify them automatically")
    p.add_argument("--diff", action="store_true", help="also print the HTML change for two pages (implies --check)")
    args = p.parse_args(argv)
    out = Path(args.out)
    if out.resolve().name == "data":
        raise SystemExit("Refusing to write into a folder called 'data' (that is your real dataset). "
                         "Use the default --out sample_data.")
    if out.exists() and any(out.iterdir()):
        if not args.force:
            raise SystemExit(f"{out} already exists and is not empty. Re-run with --force to replace it.")
        shutil.rmtree(out)
    write_samples(out)
    print(f"Created {len(PHISHING)} fake phishing pages and {len(BENIGN)} fake benign pages in {out}/raw")
    ok = True
    if args.check or args.diff:
        samples = attacks.build(out, seed=1, corpus_path=CORPUS)
        print("\nAutomatic checks:")
        for passed, description in check_samples(samples):
            print(f"  [{'OK' if passed else 'FAIL'}] {description}")
            ok = ok and passed
        if args.diff:
            show_diff(samples)
        print("\n" + ("All checks passed." if ok else "SOME CHECKS FAILED - send me this output."))
    print(f"\nNext, look at it yourself:\n"
          f"  python -m mirageshield.dataset.attacks build   --data-dir {out}\n"
          f"  python -m mirageshield.dataset.attacks stats   --data-dir {out}\n"
          f"  python -m mirageshield.dataset.attacks preview {collect.url_id(PHISHING[0][1])[:8]} --data-dir {out}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
