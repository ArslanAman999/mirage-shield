# Mirage Shield

**Dual PhishingGuard for LLM**: a student research project on defending LLM-based phishing detection against two attacks:

1. **URL self-claims.** Attackers put reassuring words such as `not-phishing`, `official` or `verified` in a domain name to sway the LLM's verdict.
2. **Hidden prompt injection.** Attackers hide instructions in a page's HTML (comments, meta tags, hidden elements) that the LLM reads but a human visitor never sees.

Mirage Shield puts two sanitizing layers in front of the LLM. The LLM then judges only clean, structured evidence.

```
URL  ──► Stage 1: mask claim words + independent facts (RDAP, DNS, TLS) ──┐
                                                                          ├──► LLM ──► verdict + report
HTML ──► Stage 2: remove hidden content, extract visible text + form facts ┘
```

Based on two 2026 papers:

- Koide, Nakano, Chiba. *Clouding the Mirror: Stealthy Prompt Injection Attacks Targeting LLM-based Phishing Detection.* [arXiv:2602.05484](https://arxiv.org/abs/2602.05484)
- Chiba, Nakano, Koide. *ClaimMirage: When Self-Claims in Domain Names Change LLM Threat Judgments.* [arXiv:2609.29130](https://arxiv.org/abs/2609.29130)

> Course project (Cybersecurity, 5th semester), team of 3. Work in progress.

## Status

- [x] `stage1_url/osint.py`: RDAP + DNS + TLS lookups
- [x] `dataset/collect.py`: dataset collector
- [x] `dataset/review.py`: inspect pages safely and reject mislabeled or duplicate ones
- [ ] `stage1_url/claims.py`: detect and mask URL claim words
- [ ] `stage2_html/cleaner.py`: remove hidden content, extract visible text and form facts
- [ ] `dataset/attacks.py`: generate attacked versions of pages
- [ ] `llm/`: system prompt and free-model client
- [ ] `pipeline.py` and `cli.py`: connect the stages, scan a URL from the command line
- [ ] `evaluate/`: run experiments (4 configurations) and compare results
- [ ] Project report

## Repository layout

```
mirage-shield/
├── mirageshield/
│   ├── stage1_url/
│   │   ├── osint.py            RDAP + DNS + TLS facts                    [done]
│   │   └── claims.py           claim-word detection and masking          [todo]
│   ├── stage2_html/
│   │   └── cleaner.py          hidden-content remover, visible text      [todo]
│   ├── dataset/
│   │   ├── collect.py          collector                                 [done]
│   │   ├── review.py           safe page review + reject                 [done]
│   │   └── attacks.py          attack generator                          [todo]
│   ├── llm/                    system prompt + model client              [todo]
│   ├── evaluate/               run experiments, comparison tables/charts [todo]
│   ├── pipeline.py             joins the stages (4 configurations)       [todo]
│   └── cli.py                  scan a URL from the command line          [todo]
├── tests/                      one test file per module
├── resources/                  benign_login_urls.txt, word lists
├── data/                       collected pages (git-ignored, never commit)
├── results/                    tables and charts (safe to commit)
└── docs/                       project report and notes
```

## Setup

Python 3.10+ is recommended.

```bash
git clone https://github.com/<your-username>/mirage-shield.git
cd mirage-shield
python -m venv .venv
.venv\Scripts\Activate.ps1        # Windows PowerShell   (Linux/macOS: source .venv/bin/activate)
pip install -e .
python tests/test_osint.py        # 10 tests, no internet needed
python tests/test_collect.py      # 9 tests, uses a local test server
python tests/test_review.py       # 7 tests
```

Both test files should end with `All N tests passed.` (If you use pytest, `python -m pytest` runs all 26.)

API keys go in a `.env` file (copy `.env.example`). Never commit `.env`.

## Stage 1: RDAP and TLS facts (`stage1_url/osint.py`)

For a URL, `osint.py` gathers independent evidence about its domain that the attacker cannot fake by choosing words in the URL.

```bash
python -m mirageshield.stage1_url.osint https://letsencrypt.org
```

```json
{
  "rdap_status": "ok",
  "domain_age_days": 4548,
  "resolves": true,
  "tls_status": "ok",
  "tls_age_days": 12,
  "tls_valid": true,
  "tls_issuer_type": "free_ca"
}
```

(Example output. Ages change every day.)

As a library:

```python
from mirageshield.stage1_url.osint import collect_osint

result = collect_osint("https://example.com/login")
result["typed"]   # small, safe values -> the ONLY part sent to the LLM
result["raw"]     # full RDAP JSON + certificate text -> saved, never sent to the LLM
```

### Why RDAP and not WHOIS?

RDAP is the official replacement for WHOIS. It returns the same registration facts as structured JSON instead of free text. Since 28 January 2025, RDAP is the authoritative source for generic top-level domains (.com, .net and so on), and the old WHOIS services are being phased out. `osint.py` finds the right registry server through the IANA bootstrap file (`https://data.iana.org/rdap/dns.json`, cached for 24 hours in `rdap_bootstrap_cache.json`) and falls back to `rdap.org` if that download fails.

### Why only "typed" fields go to the LLM

Certificates and registration records contain text the attacker writes (organization names, registrant fields). If pasted into a prompt, that text becomes a **new prompt-injection channel**. So `typed` contains only numbers, booleans and short fixed labels. Anything free-form stays in `raw`, which is stored for reproducibility and the forensic report but never given to the model.

### Output fields (`typed`)

| Field | Values | Meaning |
|---|---|---|
| `rdap_status` | `ok`, `not_found`, `no_rdap_for_tld`, `error`, `not_applicable` | Result of the RDAP lookup. `not_applicable` means the host is an IP address |
| `domain_age_days` | integer or `null` | Days since the registration date in RDAP |
| `resolves` | `true` / `false` | Whether the hostname has a DNS answer |
| `tls_status` | `ok`, `unavailable` | Whether a certificate could be read on port 443 |
| `tls_age_days` | integer or `null` | Days since the certificate's "not before" date |
| `tls_valid` | `true`, `false`, `null` | Whether the certificate passes normal validation (trusted chain, hostname, not expired) |
| `tls_issuer_type` | `free_ca`, `other_ca`, `self_signed`, `null` | `free_ca` = Let's Encrypt or ZeroSSL only |

### How to read the results

- **`null` means unknown, not suspicious.** Some country-code domains (for example `.pk`) have no RDAP service, so `domain_age_days` is `null` and `rdap_status` is `no_rdap_for_tld`.
- **`not_found` on a dead domain is expected.** Many phishing domains are taken down or deleted soon after discovery. This correlates with the phishing label in our data, so it is discussed as a limitation.
- **A free or valid HTTPS certificate is not a safety signal.** Phishing sites commonly use free certificates.
- **Certificates are read even when invalid.** Phishing sites often have bad certificates; `osint.py` still extracts their dates and issuer and sets `tls_valid` to `false`.

## Dataset collector (`dataset/collect.py`)

Fetches pages with plain HTTP (no browser, no JavaScript is executed), runs `osint.py`, and saves one JSON bundle per page under `data/raw/<label>/`. Bundles contain the **raw** HTML; cleaning happens later so the experiments can compare raw vs cleaned input.

```bash
python -m mirageshield.dataset.collect benign --count 50
python -m mirageshield.dataset.collect urls --file resources/benign_login_urls.txt --label benign --source manual_login
python -m mirageshield.dataset.collect phish --count 50      # read the safety note first
python -m mirageshield.dataset.collect summary               # usable pages so far, and why others were dropped
```

Useful options: `--feed-file` / `--tranco-file` (use a file you downloaded yourself), `--source` (label stored with each page, e.g. `phishdb` when using another feed), `--max-per-domain`, `--no-require-input`, `--workers`, `--data-dir`.

The OpenPhish community feed only lists a few hundred recent URLs and refreshes about every 12 hours, so it runs dry after a few runs. A second source is the MIT-licensed [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) (`phishing-links-ACTIVE-today.txt`):

```bash
curl -L -o phishdb_today.txt https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE-today.txt
python -m mirageshield.dataset.collect phish --feed-file phishdb_today.txt --source phishdb --count 15 --max-per-domain 4
```

Every attempt is logged in `data/collection_log.csv`. A page is *usable* only if it returns HTTP 200, is HTML, does not redirect to a different site, and has some visible text (phishing pages must also contain an `<input>`).

### Safety

- **Run `collect ... phish` inside a virtual machine** (VirtualBox, or Windows Sandbox on Windows Pro), ideally on a network you are comfortable exposing. You are contacting real attacker servers.
- **Never open saved pages in a browser.** HTML is stored inside `.json` files on purpose.
- **Never commit `data/`** to git (see `.gitignore`). It contains live phishing URLs and pages.
- Data sources have their own terms: the OpenPhish community feed is for non-commercial use, and Tranco and any other dataset have their own licenses.

## Reviewing the data (`dataset/review.py`)

Feeds contain mistakes (student projects, tutorials, phishing-awareness pages) and many near-identical pages from one phishing kit. Check the data before freezing it. Page text is printed with control characters removed, and URLs are defanged, so this is safe to run in a terminal.

```bash
python -m mirageshield.dataset.review list --label phish     # table: password field, free hosting, duplicates, ?student flag
python -m mirageshield.dataset.review show a1b2c3d4          # title, text snippet, forms, OSINT facts for one page
python -m mirageshield.dataset.review reject a1b2c3d4 e5f6a7b8 --reason "student clone"
```

Rejected pages are moved to `data/rejected/` and noted in `data/rejections.csv`; `collect summary` counts them separately and the collector never re-fetches them. Later stages read pages with `collect.iter_bundles(data_dir, label)`.

## Known limitations

- Pages are fetched without a browser, so JavaScript-built pages (common on large benign sites) may look nearly empty and be dropped. Phishing kits are mostly static HTML, which can bias the benign/phishing balance.
- Free hosting platforms (Weebly, GitHub Pages and similar) are flagged `free_hosting: true`, because their domain age describes the platform, not the attacker.
- Some phishing sites show a blank or decoy page to non-browser visitors (cloaking), and Cloudflare-hosted pages (`pages.dev`, `workers.dev`) often answer 403; both are dropped, so these platforms are under-represented.
- Feeds contain label noise and near-duplicates from the same kit. Use the review tool and cap pages per domain or kit.
- Domain age comes from RDAP at collection time. Domains without RDAP service return `null`.

## Team workflow

Keep `main` always working. Each member works on their own branch (for example `stage1-claims`, `stage2-cleaner`, `llm-runner`) and opens a pull request once their tests pass.

## License

TODO: choose a license. If you reuse code from the InjectDefuser repository, note that it is GPL-3.0.
