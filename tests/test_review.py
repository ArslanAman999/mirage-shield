"""Offline tests for review.py. Run:  python tests/test_review.py"""
import contextlib
import io
import tempfile
from pathlib import Path

from mirageshield.dataset import collect, review

TEXT = "Please sign in to your account to continue using the service. " * 3


def page(title, body_extra="", text=TEXT):
    return (f"<html><head><title>{title}</title><script>var secret=1;</script></head>"
            f"<body><p>{text}</p>{body_extra}</body></html>")


def add(data, label, url, html, free=False):
    bundle = {"id": collect.url_id(url), "label": label, "source": "test", "url": url,
              "collected_at": "2026-12-20T00:00:00+00:00", "free_hosting": free,
              "fetch": {"usable": True, "reason": "ok"}, "html": html,
              "osint": {"typed": {"rdap_status": "ok", "domain_age_days": 5}, "raw": {}}}
    collect.save_bundle(bundle, data)
    return bundle


def capture(fn, *args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = fn(*args)
    return result, buf.getvalue()


def test_page_facts():
    f = review.page_facts(page("My Title", '<form action="/post"><input type="password"></form>'))
    assert f["title"] == "My Title" and f["has_password"] and f["forms"] == ["/post"]
    assert "secret" not in f["text"] and "sign in" in f["text"]
    assert review.page_facts("<html><body><p>broken <b>")["text"].startswith("broken")


def test_terminal_cleaning():
    dirty = "\x1b[31mred\x1b[0m\u202e evil\n"
    out = review.clean_for_terminal(dirty)
    assert "\x1b" not in out and "\u202e" not in out and "\n" not in out and "red" in out


def test_rows_flags_and_duplicates():
    with tempfile.TemporaryDirectory() as d:
        data = Path(d)
        add(data, "phish", "http://a.weebly.com/x", page("Mail Login", "<input type=password>"), free=True)
        add(data, "phish", "http://b.weebly.com/y", page("Mail Login", "<input type=password>"), free=True)
        add(data, "phish", "http://real-bank-login.com/", page("Bank", "<input type=password>", "Other text. " * 20))
        add(data, "phish", "https://x.github.io/insta-clone", page("Instagram", "", "Different words here. " * 20))
        rows = {r["host"]: r for r in review.review_rows(data, "phish")}
        assert rows["a.weebly.com"]["dup"] == 2 and rows["a.weebly.com"]["dom"] == 2
        assert rows["real-bank-login.com"]["dup"] == 1 and rows["real-bank-login.com"]["pw"]
        assert rows["x.github.io"]["student"] and not rows["real-bank-login.com"]["student"]


def test_list_and_show_output():
    with tempfile.TemporaryDirectory() as d:
        data = Path(d)
        b = add(data, "phish", "http://evil.example.com/login", page("Sign in", "<input type=password>"))
        rows, out = capture(review.cmd_list, data, "phish")
        assert len(rows) == 1 and "hxxp" not in out and "evil[.]example[.]com" in out
        assert "1 pages | 1 with password field" in out
        shown, out = capture(review.cmd_show, data, b["id"][:8])
        assert shown["id"] == b["id"] and "Sign in" in out and "<form" not in out and "<html" not in out
        assert capture(review.cmd_show, data, "ffffffff")[0] is None


def test_reject_moves_page_and_updates_summary():
    with tempfile.TemporaryDirectory() as d:
        data = Path(d)
        keep = add(data, "phish", "http://keep.example.com/", page("Keep"))
        drop = add(data, "phish", "http://drop.example.com/", page("Drop"))
        assert collect.summarize(data, quiet=True)["phish"]["usable"] == 2
        moved, _ = capture(review.cmd_reject, data, [drop["id"][:8], "ffffffff"], "student clone")
        assert moved == 1
        assert [b["id"] for b in collect.iter_bundles(data, "phish")] == [keep["id"]]
        assert (data / "rejected" / "phish" / f"{drop['id']}.json").exists()
        assert "student clone" in (data / "rejections.csv").read_text(encoding="utf-8")
        stats = collect.summarize(data, quiet=True)["phish"]
        assert stats["usable"] == 1 and stats["rejected"] == 1 and stats["attempted"] == 2
        ids, _ = collect.load_history(data, "phish")
        assert drop["id"] in ids                      # never re-collected


def test_short_prefix_is_refused():
    with tempfile.TemporaryDirectory() as d:
        try:
            review.find_bundle(Path(d), "ab")
        except ValueError:
            return
        raise AssertionError("short prefix should be refused")


def test_cli_entry_point():
    with tempfile.TemporaryDirectory() as d:
        add(Path(d), "benign", "http://ok.example.com/", page("Fine"))
        _, out = capture(review.main, ["list", "--label", "benign", "--data-dir", d])
        assert "1 pages" in out


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("PASS", t.__name__)
    print(f"\nAll {len(tests)} tests passed.")
