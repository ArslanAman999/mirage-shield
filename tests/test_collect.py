"""Offline tests for collect.py. Run:  python test_collect.py
A tiny local web server plays the role of 'the internet'; OSINT is mocked."""
import io
import json
import os
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

os.environ["NO_PROXY"] = "localhost,127.0.0.1"   # keep local test traffic off any proxy

from mirageshield.dataset import collect

LONG_TEXT = "Please sign in to your account to continue. " * 5
PAGES = {
    "/login": ("text/html; charset=utf-8",
               f"<html><body><p>{LONG_TEXT} café</p><input name=u></body></html>".encode()),
    "/login2": ("text/html", f"<html><body><p>{LONG_TEXT}</p><input name=p></body></html>".encode()),
    "/noinput": ("text/html", f"<html><body><p>{LONG_TEXT}</p></body></html>".encode()),
    "/tiny": ("text/html", b"<html><body>hi</body></html>"),
    "/data.json": ("application/json", b'{"a": 1}'),
    "/big": ("text/html", b"<html><body><input>" + b"A word. " * 5000 + b"</body></html>"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/redir":                       # redirects to a different 'site'
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/login")
            self.end_headers()
        elif self.path in PAGES:
            ctype, body = PAGES[self.path]
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


def start_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


FAKE_OSINT = {"typed": {"rdap_status": "ok", "domain_age_days": 5, "resolves": True,
                        "tls_status": "unavailable", "tls_age_days": None,
                        "tls_valid": None, "tls_issuer_type": None},
              "raw": {"host": "x"}}


def fake_collect_osint(url, now=None):
    return json.loads(json.dumps(FAKE_OSINT)) if url else {
        "typed": {**FAKE_OSINT["typed"], "rdap_status": "not_applicable"}, "raw": {}}


def test_helpers():
    assert collect.defang("http://evil.com/a") == "hxxp://evil[.]com/a"
    assert len(collect.url_id("http://a.com")) == 16
    assert collect.url_id("http://a.com") == collect.url_id("http://a.com")
    assert collect.is_free_hosting("foo.weebly.com") and not collect.is_free_hosting("example.com")
    assert collect.site_key("127.0.0.1") == "127.0.0.1"
    assert collect.visible_text_length("<script>var a=1;</script><p>Hello  there</p><!-- x -->") == 11
    assert collect.parse_feed("# c\n\nhttp://a.com/x\nftp://no\n https://b.org \n") == [
        "http://a.com/x", "https://b.org"]


def test_decode():
    assert collect.decode_body("café".encode("utf-8"), None) == "café"
    assert collect.decode_body("café".encode("windows-1252"), "windows-1252") == "café"
    arabic = "مرحبا بالعالم"
    meta_page = f'<html><head><meta charset="windows-1256"></head><body>{arabic}</body></html>'
    assert arabic in collect.decode_body(meta_page.encode("windows-1256"), None)      # <meta> charset
    assert arabic in collect.decode_body(arabic.encode("windows-1256"), "windows-1256")  # header
    assert collect.header_charset("text/html; charset=Windows-1256") == "Windows-1256"
    assert collect.header_charset("text/html") is None
    assert isinstance(collect.decode_body(bytes(range(128, 256)), None), str)          # never crashes


def test_process_url_cases():
    srv = start_server()
    base = f"http://localhost:{srv.server_port}"
    with patch.object(collect.osint, "collect_osint", side_effect=fake_collect_osint):
        run = lambda path, **kw: collect.process_url(base + path, "phish", "test", **kw)
        ok = run("/login", require_input=True)
        assert ok["fetch"]["usable"] and ok["fetch"]["reason"] == "ok"
        assert "café" in ok["html"] and ok["osint"]["typed"]["domain_age_days"] == 5
        assert run("/noinput", require_input=True)["fetch"]["reason"] == "no_input_field"
        assert run("/noinput", require_input=False)["fetch"]["usable"]
        assert run("/tiny")["fetch"]["reason"] == "too_little_text"
        assert run("/data.json")["fetch"]["reason"] == "not_html"
        assert run("/missing")["fetch"]["reason"] == "http_404"
        assert run("/redir")["fetch"]["reason"] == "redirected_offsite"
        dead = collect.process_url("http://localhost:1/x", "phish", "test")
        assert not dead["fetch"]["usable"] and dead["fetch"]["reason"].startswith("fetch_error")
        assert dead["html"] is None and dead["osint"] is None
        with patch.object(collect, "MAX_BYTES", 5000):
            big = run("/big")
            assert big["fetch"]["truncated"] and big["fetch"]["bytes"] == 5000
    srv.shutdown()


def test_osint_failure_keeps_page():
    srv = start_server()
    url = f"http://localhost:{srv.server_port}/login"
    with patch.object(collect.osint, "collect_osint", side_effect=[RuntimeError("boom"), {
            "typed": dict(FAKE_OSINT["typed"], rdap_status="not_applicable"), "raw": {}}]):
        b = collect.process_url(url, "phish", "test")
    assert b["fetch"]["usable"] and b["osint"]["typed"]["rdap_status"] == "error"
    srv.shutdown()


def test_domain_cap():
    urls = ["http://a.com/1", "http://a.com/2", "http://b.a.com/3", "http://c.org/1"]
    assert collect.apply_domain_cap(urls, {}, 2) == ["http://a.com/1", "http://a.com/2",
                                                     "http://c.org/1"]
    assert collect.apply_domain_cap(urls, {"a.com": 1}, 2) == ["http://a.com/1", "http://c.org/1"]


def test_tranco_parsing_and_sampling():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("top-1m.csv", "\n".join(f"{i},site{i}.com" for i in range(1, 501)))
    rows = collect.parse_tranco(buf.getvalue())
    assert rows[0] == (1, "site1.com") and len(rows) == 500
    a = collect.sample_tranco(rows, 100, 200, 10, seed=7)
    assert a == collect.sample_tranco(rows, 100, 200, 10, seed=7)           # reproducible
    assert len(a) == 10 and all(100 <= int(d[4:-4]) <= 200 for d in a)


def test_run_collection_resume_and_summary():
    srv = start_server()
    base = f"http://localhost:{srv.server_port}"
    cands = [base + p for p in ("/missing", "/tiny", "/login", "/login2", "/noinput", "/data.json")]
    with tempfile.TemporaryDirectory() as d, \
            patch.object(collect.osint, "collect_osint", side_effect=fake_collect_osint), \
            patch.object(collect.time, "sleep"):
        data = Path(d)
        attempted, usable = collect.run_collection(
            cands, "phish", "test", target=2, data_dir=data, workers=2,
            max_per_domain=999, require_input=True)
        assert usable >= 2 and attempted <= len(cands)
        files = list((data / "raw" / "phish").glob("*.json"))
        assert len(files) == attempted
        bundle = json.loads(files[0].read_text(encoding="utf-8"))
        assert {"id", "label", "source", "url", "fetch", "html", "osint", "free_hosting"} <= set(bundle)
        # second run: everything already seen is skipped, nothing is fetched twice
        a2, u2 = collect.run_collection(cands, "phish", "test", target=50, data_dir=data,
                                        workers=2, max_per_domain=999, require_input=True)
        assert a2 == len(cands) - attempted and attempted + a2 == len(cands)
        stats = collect.summarize(data, quiet=True)["phish"]
        assert stats["attempted"] == len(cands)
        assert stats["usable"] == 2          # only /login and /login2 pass with require_input
        assert stats["reasons"]["http_404"] == 1
    srv.shutdown()


def test_cli_urls_command():
    srv = start_server()
    base = f"http://localhost:{srv.server_port}"
    with tempfile.TemporaryDirectory() as d, \
            patch.object(collect.osint, "collect_osint", side_effect=fake_collect_osint), \
            patch.object(collect.time, "sleep"):
        listing = Path(d) / "urls.txt"
        listing.write_text(f"# my list\n{base}/login\n{base}/login2\n", encoding="utf-8")
        collect.main(["urls", "--file", str(listing), "--label", "benign",
                      "--source", "manual_login", "--data-dir", str(Path(d) / "data"),
                      "--workers", "2"])
        assert len(list((Path(d) / "data" / "raw" / "benign").glob("*.json"))) == 2
    srv.shutdown()


def test_duplicate_candidates_and_log_rows_are_counted_once():
    srv = start_server()
    base = f"http://localhost:{srv.server_port}"
    with tempfile.TemporaryDirectory() as d, \
            patch.object(collect.osint, "collect_osint", side_effect=fake_collect_osint), \
            patch.object(collect.time, "sleep"):
        data = Path(d)
        cands = [base + "/login", base + "/login", base + "/login2"]   # /login listed twice
        attempted, usable = collect.run_collection(
            cands, "benign", "t", target=10, data_dir=data, workers=2, max_per_domain=999)
        assert (attempted, usable) == (2, 2)
        log = data / "collection_log.csv"                  # simulate an old log with a repeated row
        lines = log.read_text(encoding="utf-8").splitlines()
        log.write_text("\n".join(lines + [lines[1]]) + "\n", encoding="utf-8")
        stats = collect.summarize(data, quiet=True)["benign"]
        assert stats["attempted"] == 2 and stats["usable"] == 2
    srv.shutdown()


def test_cli_phish_with_feed_file_and_source():
    srv = start_server()
    base = f"http://localhost:{srv.server_port}"
    with tempfile.TemporaryDirectory() as d, \
            patch.object(collect.osint, "collect_osint", side_effect=fake_collect_osint), \
            patch.object(collect.time, "sleep"):
        feed = Path(d) / "feed.txt"
        feed.write_text(f"{base}/login\n{base}/noinput\n{base}/login2\n", encoding="utf-8")
        data = Path(d) / "data"
        collect.main(["phish", "--feed-file", str(feed), "--source", "phishdb", "--count", "5",
                      "--max-per-domain", "5", "--data-dir", str(data), "--workers", "2"])
        stats = collect.summarize(data, quiet=True)["phish"]
        assert stats["usable"] == 2 and stats["sources"] == {"phishdb": 2}
        assert stats["reasons"] == {"no_input_field": 1}
    srv.shutdown()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("PASS", t.__name__)
    print(f"\nAll {len(tests)} tests passed.")
