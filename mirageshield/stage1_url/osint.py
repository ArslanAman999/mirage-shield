"""
osint.py - Stage 1 helper: collect independent facts about a URL's domain.

For a URL it returns two dictionaries:

  typed : small, fixed-type values (numbers, booleans, fixed labels).
          ONLY this goes to the LLM, so attacker-written text (certificate
          names, registrant fields, ...) can never become a prompt injection.
  raw   : the original RDAP JSON and certificate text. Saved in the dataset
          for reproducibility and the forensic report, NEVER sent to the LLM.

Usage:
    python -m mirageshield.stage1_url.osint https://example.com/login
Needs:  pip install -e .   (from the repo root)
"""
import ipaddress
import json
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
import tldextract
from cryptography import x509
from cryptography.x509.oid import NameOID

# ---- settings -------------------------------------------------------------
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"   # official TLD -> RDAP server map
BOOTSTRAP_CACHE = Path("rdap_bootstrap_cache.json")      # re-downloaded once a day
BOOTSTRAP_MAX_AGE = 24 * 3600
FALLBACK_RDAP = "https://rdap.org/domain/"               # used only if bootstrap download fails
HEADERS = {"Accept": "application/rdap+json",
           "User-Agent": "student-phishing-research/0.1"}
FREE_CAS = ("let's encrypt", "zerossl")                  # free certificate authorities

# offline public-suffix list (no network needed)
_TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


# ---- small helpers --------------------------------------------------------
def utcnow():
    return datetime.now(timezone.utc)


def get_host(url):
    """'https://Login.Example.com:8080/x' -> 'login.example.com'"""
    if "://" not in url:
        url = "http://" + url
    return (urlparse(url).hostname or "").lower().rstrip(".")


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable_domain(host):
    """'a.b.example.co.uk' -> 'example.co.uk'"""
    ext = _TLD(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    parts = host.split(".")           # unknown suffix (e.g. .test): last two labels
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def parse_iso(text):
    text = text.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def days_since(dt, now=None):
    return max(0, ((now or utcnow()) - dt).days)


def resolves(host):
    try:
        socket.getaddrinfo(host, None)
        return True
    except OSError:
        return False


# ---- RDAP (domain registration age) ---------------------------------------
def load_bootstrap():
    if (BOOTSTRAP_CACHE.exists()
            and time.time() - BOOTSTRAP_CACHE.stat().st_mtime < BOOTSTRAP_MAX_AGE):
        return json.loads(BOOTSTRAP_CACHE.read_text())
    r = requests.get(BOOTSTRAP_URL, timeout=15)
    r.raise_for_status()
    data = r.json()
    BOOTSTRAP_CACHE.write_text(json.dumps(data))
    return data


def rdap_base_for_tld(tld, bootstrap):
    for tlds, urls in bootstrap.get("services", []):
        if tld in tlds:
            https = [u for u in urls if u.startswith("https")]
            return (https or urls)[0]
    return None


def rdap_lookup(domain, timeout=10):
    """Returns (status, json_or_None).
    status: ok | not_found | no_rdap_for_tld | error"""
    tld = domain.rsplit(".", 1)[-1]
    try:
        base = rdap_base_for_tld(tld, load_bootstrap())
        if base is None:
            return "no_rdap_for_tld", None
        url = base.rstrip("/") + "/domain/" + domain
    except (requests.RequestException, ValueError, OSError):
        url = FALLBACK_RDAP + domain            # bootstrap unreachable
    for attempt in range(2):
        try:
            r = requests.get(url, headers=HEADERS, timeout=timeout)
        except requests.RequestException:
            return "error", None
        if r.status_code == 429 and attempt == 0:   # rate limited: wait, retry once
            time.sleep(3)
            continue
        if r.status_code == 404:
            return "not_found", None
        if r.status_code == 200:
            try:
                return "ok", r.json()
            except ValueError:
                return "error", None
        return "error", None
    return "error", None


def registration_date(rdap_json):
    for event in rdap_json.get("events", []):
        if event.get("eventAction") == "registration" and event.get("eventDate"):
            try:
                return parse_iso(event["eventDate"])
            except ValueError:
                return None
    return None


# ---- TLS (HTTPS certificate) ----------------------------------------------
def _name_text(name, oid):
    attrs = name.get_attributes_for_oid(oid)
    return str(attrs[0].value) if attrs else ""


def classify_issuer(cert):
    if cert.issuer == cert.subject:
        return "self_signed"
    issuer = (_name_text(cert.issuer, NameOID.ORGANIZATION_NAME) + " "
              + _name_text(cert.issuer, NameOID.COMMON_NAME)).lower()
    return "free_ca" if any(k in issuer for k in FREE_CAS) else "other_ca"


def _fetch_cert_der(host, port, timeout, verify):
    ctx = ssl.create_default_context()
    if not verify:                              # phishing sites often have bad certs:
        ctx.check_hostname = False              # we still want to read them
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True)


def tls_lookup(host, port=443, timeout=8):
    """Returns (status, typed_fields, raw_fields). status: ok | unavailable"""
    valid = False
    try:
        der = _fetch_cert_der(host, port, timeout, verify=True)
        valid = True
    except ssl.SSLCertVerificationError:        # bad/expired/untrusted cert: read it anyway
        try:
            der = _fetch_cert_der(host, port, timeout, verify=False)
        except (OSError, ssl.SSLError):
            return "unavailable", {}, {}
    except (OSError, ssl.SSLError):
        return "unavailable", {}, {}

    cert = x509.load_der_x509_certificate(der)
    not_before = (getattr(cert, "not_valid_before_utc", None)
                  or cert.not_valid_before.replace(tzinfo=timezone.utc))
    not_after = (getattr(cert, "not_valid_after_utc", None)
                 or cert.not_valid_after.replace(tzinfo=timezone.utc))
    typed = {"tls_age_days": days_since(not_before),
             "tls_valid": valid,
             "tls_issuer_type": classify_issuer(cert)}
    raw = {"issuer": cert.issuer.rfc4514_string(),
           "subject": cert.subject.rfc4514_string(),
           "not_before": not_before.isoformat(),
           "not_after": not_after.isoformat()}
    return "ok", typed, raw


# ---- main entry point -----------------------------------------------------
def collect_osint(url, now=None):
    now = now or utcnow()
    host = get_host(url)
    typed = {"rdap_status": "not_applicable", "domain_age_days": None,
             "resolves": False, "tls_status": "unavailable",
             "tls_age_days": None, "tls_valid": None, "tls_issuer_type": None}
    raw = {"collected_at": now.isoformat(), "host": host}
    if not host:
        return {"typed": typed, "raw": raw}

    typed["resolves"] = resolves(host)

    if not is_ip(host):
        domain = registrable_domain(host)
        raw["registrable_domain"] = domain
        status, rdap = rdap_lookup(domain)
        typed["rdap_status"] = status
        if rdap:
            raw["rdap"] = rdap
            reg = registration_date(rdap)
            if reg:
                typed["domain_age_days"] = days_since(reg, now)

    if typed["resolves"]:
        status, tls_typed, tls_raw = tls_lookup(host)
        typed["tls_status"] = status
        typed.update(tls_typed)
        raw["tls"] = tls_raw
    return {"typed": typed, "raw": raw}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m mirageshield.stage1_url.osint <url>")
    result = collect_osint(sys.argv[1])
    print(json.dumps(result["typed"], indent=2))
