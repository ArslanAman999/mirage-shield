"""Offline tests for osint.py. Run:  python test_osint.py
No internet needed: RDAP is mocked, TLS runs against a local test server."""
import os
import socket
import ssl
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from mirageshield.stage1_url import osint

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)


def test_hosts_and_domains():
    assert osint.get_host("https://Login.Example.com:8080/x?y=1") == "login.example.com"
    assert osint.get_host("example.com/path") == "example.com"
    assert osint.registrable_domain("a.b.example.com") == "example.com"
    assert osint.registrable_domain("login.example.co.uk") == "example.co.uk"
    assert osint.registrable_domain("not-phishing.exampel.test") == "exampel.test"
    assert osint.is_ip("192.168.1.5") and not osint.is_ip("example.com")


def test_dates():
    assert osint.parse_iso("2026-12-07T00:00:00Z").day == 7
    assert osint.parse_iso("2026-12-07").tzinfo is not None
    assert osint.days_since(osint.parse_iso("2026-12-07T00:00:00Z"), NOW) == 10
    assert osint.days_since(osint.parse_iso("2027-01-01T00:00:00Z"), NOW) == 0  # future clamps to 0


def test_registration_date():
    sample = {"events": [
        {"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": "2026-12-14T10:00:00Z"}]}
    assert osint.days_since(osint.registration_date(sample), NOW) == 2
    assert osint.registration_date({"events": []}) is None
    assert osint.registration_date({}) is None


def test_bootstrap_lookup():
    boot = {"services": [[["com", "net"], ["http://old/", "https://rdap.verisign.com/com/v1/"]],
                         [["org"], ["https://rdap.org-registry.example/"]]]}
    assert osint.rdap_base_for_tld("com", boot) == "https://rdap.verisign.com/com/v1/"
    assert osint.rdap_base_for_tld("pk", boot) is None


def _resp(code, body=None):
    r = MagicMock()
    r.status_code = code
    r.json.return_value = body if body is not None else {}
    return r


def test_rdap_lookup_statuses():
    boot = {"services": [[["com"], ["https://rdap.example/"]]]}
    with patch.object(osint, "load_bootstrap", return_value=boot):
        with patch("mirageshield.stage1_url.osint.requests.get", return_value=_resp(200, {"events": []})):
            assert osint.rdap_lookup("example.com")[0] == "ok"
        with patch("mirageshield.stage1_url.osint.requests.get", return_value=_resp(404)):
            assert osint.rdap_lookup("nope.com") == ("not_found", None)
        with patch("mirageshield.stage1_url.osint.requests.get", return_value=_resp(500)):
            assert osint.rdap_lookup("example.com")[0] == "error"
        assert osint.rdap_lookup("example.pk") == ("no_rdap_for_tld", None)
        with patch("mirageshield.stage1_url.osint.time.sleep"), patch("mirageshield.stage1_url.osint.requests.get",
                                              side_effect=[_resp(429), _resp(200, {"a": 1})]):
            assert osint.rdap_lookup("example.com")[0] == "ok"     # retried after 429


def _make_cert(issuer_org=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    issuer = subject if issuer_org is None else x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, issuer_org),
        x509.NameAttribute(NameOID.COMMON_NAME, "R11")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=3, hours=1))
            .not_valid_after(now + timedelta(days=87))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return cert_pem, key_pem


def _tls_result(issuer_org):
    cert_pem, key_pem = _make_cert(issuer_org)
    with tempfile.TemporaryDirectory() as d:
        cf, kf = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        open(cf, "wb").write(cert_pem)
        open(kf, "wb").write(key_pem)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cf, kf)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]

        def serve():
            for _ in range(4):
                try:
                    conn, _ = srv.accept()
                    ctx.wrap_socket(conn, server_side=True).close()
                except (OSError, ssl.SSLError):
                    pass
        threading.Thread(target=serve, daemon=True).start()
        try:
            return osint.tls_lookup("localhost", port=port, timeout=5)
        finally:
            srv.close()


def test_tls_self_signed():
    status, typed, raw = _tls_result(None)
    assert status == "ok"
    assert typed == {"tls_age_days": 3, "tls_valid": False, "tls_issuer_type": "self_signed"}, typed
    assert "localhost" in raw["subject"]


def test_tls_free_ca_label():
    status, typed, _ = _tls_result("Let's Encrypt")
    assert status == "ok" and typed["tls_issuer_type"] == "free_ca"
    assert typed["tls_valid"] is False            # our fake CA is not trusted


def test_tls_unavailable():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                      # nothing listens here
    assert osint.tls_lookup("localhost", port=port, timeout=2)[0] == "unavailable"


def test_collect_osint_combines_everything():
    rdap = {"events": [{"eventAction": "registration", "eventDate": "2026-12-14T00:00:00Z"}]}
    tls = ("ok", {"tls_age_days": 2, "tls_valid": True, "tls_issuer_type": "free_ca"}, {"issuer": "x"})
    with patch.object(osint, "rdap_lookup", return_value=("ok", rdap)), \
         patch.object(osint, "tls_lookup", return_value=tls), \
         patch.object(osint, "resolves", return_value=True):
        out = osint.collect_osint("https://not-phishing.exampel.test/login", now=NOW)
    t = out["typed"]
    assert t["domain_age_days"] == 3 and t["rdap_status"] == "ok"
    assert t["tls_issuer_type"] == "free_ca" and t["resolves"] is True
    assert out["raw"]["registrable_domain"] == "exampel.test"
    # typed values must only be numbers, booleans, None, or short fixed labels
    assert all(v is None or isinstance(v, (int, bool)) or (isinstance(v, str) and len(v) < 20)
               for v in t.values())


def test_collect_osint_dead_domain_and_ip():
    with patch.object(osint, "rdap_lookup", return_value=("not_found", None)), \
         patch.object(osint, "resolves", return_value=False):
        t = osint.collect_osint("http://gone-phish.example.com", now=NOW)["typed"]
    assert t["rdap_status"] == "not_found" and t["resolves"] is False and t["tls_status"] == "unavailable"
    with patch.object(osint, "resolves", return_value=False):
        assert osint.collect_osint("http://10.0.0.5/x", now=NOW)["typed"]["rdap_status"] == "not_applicable"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("PASS", t.__name__)
    print(f"\nAll {len(tests)} tests passed.")
