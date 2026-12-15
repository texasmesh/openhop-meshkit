"""meshkit/webhook.py: URL rules, payloads, budgets, delivery and secrecy. Ported from
OpenBot's tests/test_webhook.py (the parts that do not depend on OpenBot's notifier)."""

from __future__ import annotations

import asyncio
import http.server
import json
import logging
import threading

import pytest

from meshkit import webhook
from meshkit.webhook import (
    WebhookWorker,
    build_payload,
    check_url,
    markdown_escape_discord,
)

SECRET = "TOKEN-s3cr3t-abc123"
DISCORD = "https://discord.com/api/webhooks/123/" + SECRET
SLACK = "https://hooks.slack.com/services/T0/B0/" + SECRET
GENERIC = "https://hooks.example.net/in/" + SECRET


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------- check_url

@pytest.mark.parametrize("url,fmt", [
    (DISCORD, "discord"), ("https://discordapp.com/api/webhooks/1/x", "discord"),
    (DISCORD + "?thread_id=5", "discord"), (SLACK, "slack"),
    (GENERIC, "generic"), (DISCORD, "generic"), ("https://example.net:8443/x", "generic"),
    ("  " + GENERIC + "  ", "generic"),
])
def test_urls_accepted(url, fmt):
    assert check_url(url, fmt) == url.strip()


def test_check_url_default_format_is_generic():
    assert check_url(GENERIC) == GENERIC


@pytest.mark.parametrize("url,fmt", [
    ("http://discord.com/api/webhooks/1/" + SECRET, "discord"),
    ("https://discord.com.evil.example/api/webhooks/1/x", "discord"),
    ("https://evil.example/api/webhooks/1/x", "discord"),
    ("https://discord.com./api/webhooks/1/x", "discord"),
    ("https://cdn.discord.com/api/webhooks/1/x", "discord"),
    ("https://discord.com/api/webhook/1/x", "discord"),
    ("https://discord.com/api/webhooks/", "discord"),
    ("https://discord.com/", "discord"),
    ("https://discord.com:8443/api/webhooks/1/x", "discord"),
    ("https://x@discord.com/api/webhooks/1/x", "discord"),
    (SLACK, "discord"),
    ("https://hooks.slack.com.evil.example/services/x", "slack"),
    ("https://slack.com/services/x", "slack"),
    ("https://hooks.slack.com/", "slack"),
    ("https://hooks.slack.com:444/services/x", "slack"),
    (DISCORD, "slack"),
    ("http://hooks.example.net/x", "generic"),
    ("https:///api/webhooks/1/" + SECRET, "generic"),
    ("https://user:" + SECRET + "@example.net/x", "generic"),
    ("https://" + SECRET + "@example.net/x", "generic"),
    ("https://@example.net/x", "generic"),
    ("https://example.net/" + "a" * 500 + SECRET, "generic"),
    ("https://example.net/x#frag", "generic"),
    ("https://example.net:99999/x", "generic"),
    ("https://example.net/a b", "generic"),
    ("https://example.net/a\x00b", "generic"),
    ("ftp://example.net/x/" + SECRET, "generic"),
    ("", "generic"), (None, "generic"), (5, "generic"),
    (GENERIC, "teams"), (GENERIC, None),
])
def test_urls_rejected(url, fmt):
    assert check_url(url, fmt) is None


# ---------------------------------------------------------------- payloads

def test_discord_payload():
    d = json.loads(build_payload("discord", "hi @everyone [x](https://e.v) # h", "relay",
                                 username="Mesh Bridge"))
    assert d == {"content": "hi @everyone \\[x\\]\\(https://e.v\\) \\# h",
                 "allowed_mentions": {"parse": []}, "flags": 4, "username": "Mesh Bridge"}
    d = json.loads(build_payload("discord", "x", "e"))
    assert "username" not in d and "avatar_url" not in d
    assert d["flags"] == 4 and d["allowed_mentions"] == {"parse": []}


def test_discord_embed_payload():
    embed = {"title": "#bot", "author": "**alice** @everyone", "color": 0x5865F2,
             "description": "hi [x](https://e.v) <@123>\n\n\n\n# h\x07",
             "footer": "Mesh Bridge · #bot", "fields": [{"name": "Seen", "value": "2 h"}]}
    d = json.loads(build_payload("discord", "fallback", "relay", username="Mesh Bridge",
                                 embed=embed))
    assert set(d) == {"embeds", "allowed_mentions", "username"}  # no content, no flags
    assert d["allowed_mentions"] == {"parse": []}
    (e,) = d["embeds"]
    assert e == {
        "title": "\\#bot",
        "author": {"name": "**alice** @everyone"},  # plain text on Discord: cleaned only
        "description": "hi \\[x\\]\\(https://e.v\\) <@123\\>\n\n\\# h",
        "color": 0x5865F2,
        "footer": {"text": "Mesh Bridge · #bot"},
        "fields": [{"name": "Seen", "value": "2 h", "inline": False}]}
    # Nothing that makes Discord fetch an address, whatever the caller passed.
    assert not {"url", "image", "thumbnail", "video", "provider"} & set(e)
    assert "icon_url" not in e["author"] and "icon_url" not in e["footer"]


def test_embed_is_discord_only_and_text_still_goes_elsewhere():
    embed = {"title": "t"}
    assert "embeds" not in json.loads(build_payload("slack", "x", "e", embed=embed))
    g = json.loads(build_payload("generic", "x", "e", embed=embed))
    assert g == {"text": "x", "event": "e"}


@pytest.mark.parametrize("embed, exc", [
    ("x", TypeError),
    ({}, ValueError),
    ({"color": 1}, ValueError),                      # nothing to show
    ({"title": "t", "url": "https://e.v"}, ValueError),
    ({"title": "t", "image": {"url": "https://e.v"}}, ValueError),
    ({"title": 1}, ValueError),
    ({"title": "t", "color": -1}, ValueError),
    ({"title": "t", "color": 0x1000000}, ValueError),
    ({"title": "t", "color": True}, ValueError),
    ({"fields": [{"name": "n"}]}, ValueError),
    ({"fields": [{"name": "n", "value": "v", "inline": 1}]}, ValueError),
    ({"fields": [{"name": "n", "value": "v", "url": "u"}]}, ValueError),
    ({"fields": [{"name": "n", "value": "v"}] * 26}, ValueError),
])
def test_bad_embeds(embed, exc):
    for fmt in ("discord", "slack", "generic"):
        with pytest.raises(exc):
            build_payload(fmt, "x", "e", embed=embed)


def test_embed_limits():
    # Full-size title, author and footer, a capped description: only fields are dropped.
    e = json.loads(build_payload("discord", "x", "e", embed={
        "title": "t" * 300, "description": "d" * 5000, "author": "a" * 300,
        "footer": "f" * 3000, "fields": [{"name": "n", "value": "v" * 2000}]}))["embeds"][0]
    assert "fields" not in e
    e = json.loads(build_payload("discord", "x", "e", embed={
        "title": "*" * 300, "description": "-" * 1000, "author": "a" * 300,
        "footer": "f" * 3000,
        "fields": [{"name": "n" * 300, "value": "v" * 2000}] * 25}))["embeds"][0]
    assert len(e["title"]) <= 256 and e["title"].endswith("\\*")
    assert len(e["description"]) == 2000 and len(e["author"]["name"]) <= 256
    assert 1 <= len(e["fields"]) < 25
    assert len(e["footer"]["text"]) <= 1024
    assert all(len(f["name"]) <= 256 and len(f["value"]) <= 1024 for f in e["fields"])
    total = (len(e["title"]) + len(e["description"]) + len(e["author"]["name"])
             + len(e["footer"]["text"]) + sum(len(f["name"]) + len(f["value"])
                                               for f in e["fields"]))
    assert total <= 6000


def test_embed_empty_field_values_become_zero_width():
    e = json.loads(build_payload("discord", "x", "e", embed={
        "fields": [{"name": "\x07", "value": "", "inline": True}]}))["embeds"][0]
    assert e["fields"] == [{"name": "​", "value": "​", "inline": True}]


@pytest.mark.parametrize("embed", [
    {"title": "\u200e"}, {"description": " \n \n"}, {"title": "\ufeff", "description": "\x07"}])
def test_embed_with_nothing_visible_falls_back_to_content(embed):
    d = json.loads(build_payload("discord", "plain *x*", "e", embed=embed))
    assert d == {"content": "plain \\*x\\*", "allowed_mentions": {"parse": []}, "flags": 4}


def test_embed_drops_empty_parts_and_blanks_invisible_fields():
    e = json.loads(build_payload("discord", "x", "e", embed={
        "title": "\u200e", "description": "d",
        "fields": [{"name": "n", "value": "\ufeff"}]}))["embeds"][0]
    assert e == {"description": "d",
                 "fields": [{"name": "n", "value": "\u200b", "inline": False}]}


def test_embed_is_copied_at_enqueue_and_delivered(server):
    w, _, _ = _worker()
    embed = {"title": "t", "fields": [{"name": "n", "value": "v"}]}
    w.enqueue({"url": GENERIC}, "x", "relay", embed=embed)
    embed["title"] = "changed"
    embed["fields"][0]["value"] = "changed"
    assert _queued(w)[0]["embed"] == {"title": "t",
                                      "fields": [{"name": "n", "value": "v", "inline": False}]}
    run(_run_one(server + "/d", fmt="discord", embed={"title": "hello"}))
    body = json.loads(Handler.log[-1][2])
    assert body["embeds"] == [{"title": "hello"}] and "content" not in body


def test_markdown_escape_discord():
    assert markdown_escape_discord("\\*_~`|>[]()#-") == \
        "\\\\\\*\\_\\~\\`\\|\\>\\[\\]\\(\\)\\#\\-"
    assert markdown_escape_discord("plain text 123") == "plain text 123"
    assert markdown_escape_discord("||spoiler|| ```code```") == \
        "\\|\\|spoiler\\|\\| \\`\\`\\`code\\`\\`\\`"


def test_discord_cap_never_splits_an_escape():
    for n in (1999, 2000, 2001, 5000):
        content = json.loads(build_payload("discord", "a" * (n - 1) + "*" * 50, "e"))["content"]
        assert len(content) <= 2000
        stripped = content.rstrip("\\*")
        tail = content[len(stripped):]
        assert len(tail) % 2 == 0  # only whole "\*" pairs
    assert len(json.loads(build_payload("discord", "*" * 5000, "e"))["content"]) == 2000


def test_slack_payload():
    s = json.loads(build_payload("slack", "a & <!channel> > b", "e", username="ignored"))
    assert s == {"text": "a &amp; &lt;!channel&gt; &gt; b", "unfurl_links": False,
                 "unfurl_media": False}
    assert len(json.loads(build_payload("slack", "&" * 5000, "e"))["text"]) == 2000


def test_generic_payload():
    g = json.loads(build_payload("generic", "[#bot] alice: hé @everyone @@x", "relay",
                                 username="Mesh Bridge",
                                 fields={"channel": "#bot", "sender": "alice",
                                         "message": "hé @everyone", "snr": 5.5, "n": 3,
                                         "ok": True, "none": None}))
    assert g == {"text": "[#bot] alice: hé @‍everyone @‍@‍x", "event": "relay",
                 "source": "Mesh Bridge", "channel": "#bot", "sender": "alice",
                 "message": "hé @everyone", "snr": 5.5, "n": 3, "ok": True, "none": None}
    assert json.loads(build_payload("generic", "x", "update")) == {"text": "x",
                                                                   "event": "update"}


@pytest.mark.parametrize("fields,exc", [
    ({"text": "x"}, ValueError), ({"event": "x"}, ValueError), ({"source": "x"}, ValueError),
    ({"": 1}, ValueError), ({"k" * 33: 1}, ValueError), ({1: 1}, ValueError),
    ({"k": [1]}, ValueError), ({"k": {"a": 1}}, ValueError), ({"k": b"x"}, ValueError),
    ({"k": float("nan")}, ValueError), (["k"], TypeError),
])
def test_bad_fields(fields, exc):
    with pytest.raises(exc):
        build_payload("generic", "x", "e", fields=fields)


def test_bad_payload_args():
    with pytest.raises(ValueError):
        build_payload("teams", "x", "e")
    with pytest.raises(TypeError):
        build_payload("generic", None, "e")
    with pytest.raises(ValueError):
        build_payload("discord", "x", "e", username="‮")


# ---------------------------------------------------------------- configure

def test_configure_validates_without_echoing_urls():
    w = WebhookWorker()
    problems = w.configure([
        {"url": DISCORD, "name": "  ops‮  ", "format": "discord"},
        {"url": SLACK, "format": "slack"},
        {"url": SLACK, "name": "slack2", "format": "discord"},  # wrong host for format
        {"url": DISCORD, "name": "dup", "format": "discord"},
        {"url": GENERIC, "name": "x" * 50, "format": "teams"},
        {"url": "http://example.net/" + SECRET, "name": "plain"},
        {"url": GENERIC, "name": "gen", "kind": "webhook"},
    ])
    assert [r["name"] for r in w.summary()] == ["ops", "webhook 2", "gen"]
    assert [r["host"] for r in w.summary()] == ["discord.com", "hooks.slack.com",
                                                "hooks.example.net"]
    assert len(problems) == 4
    assert any("slack2" in p for p in problems) and any("dup" in p for p in problems)
    assert any("plain" in p for p in problems) and any("unknown format" in p for p in problems)
    for text in (json.dumps(problems), json.dumps(w.summary()), repr(w)):
        assert SECRET not in text and "/api/webhooks" not in text


def test_reconfigure_keeps_counts_for_a_kept_url():
    w = WebhookWorker()
    w.configure([{"url": GENERIC, "name": "a"}])
    w.enqueue({"url": GENERIC}, "x")
    w._stats[GENERIC]["sent"] = 3
    w.configure([{"url": GENERIC, "name": "renamed"}, {"url": DISCORD, "format": "discord"}])
    rows = w.summary()
    assert rows[0]["name"] == "renamed" and rows[0]["sent"] == 3
    w.configure([])
    assert w.summary() == [] and w._recent == {}


# ---------------------------------------------------------------- budgets

def _worker(**kw):
    t = [1000.0]
    notices = []

    def on_paused(name, budget, dropped):
        notices.append((name, budget, dropped))
        return f"{budget} paused, {dropped} dropped"

    w = WebhookWorker(clock=lambda: t[0], on_paused=on_paused, **kw)
    w.configure([{"url": GENERIC, "name": "a"}, {"url": DISCORD, "name": "b",
                                                  "format": "discord"}])
    return w, t, notices


def _queued(w):
    return [w._queue.get_nowait() for _ in range(w._queue.qsize())]


def test_relay_budget_does_not_block_events():
    w, t, notices = _worker(caps={"relay": 3, "event": 2}, queue_max=500)
    a = {"url": GENERIC}
    assert [w.enqueue(a, "r", "relay") for _ in range(3)] == [None] * 3
    assert w.enqueue(a, "r", "relay") == "webhook hourly cap"
    assert w.enqueue(a, "e") is None and w.enqueue(a, "e", "event") is None
    assert w.enqueue(a, "e") == "webhook hourly cap"
    assert w.enqueue({"url": DISCORD}, "r", "relay") is None  # per target
    row = w.summary()[0]
    assert row["capped"] == {"event": 1, "relay": 1}
    t[0] += 3600
    assert w.enqueue(a, "r", "relay") is None and w.enqueue(a, "e") is None


def test_one_paused_notice_per_target_per_hour():
    w, t, notices = _worker(caps={"relay": 2}, queue_max=500)
    a = {"url": GENERIC}
    for _ in range(2):
        w.enqueue(a, "msg", "relay")
    for _ in range(5):
        assert w.enqueue(a, "msg", "relay") == "webhook hourly cap"
    assert notices == [("a", "relay", 1)]
    items = _queued(w)
    assert [i["text"] for i in items] == ["msg", "msg", "relay paused, 1 dropped"]
    assert items[-1]["event"] == "paused"
    t[0] += 1800
    w.enqueue(a, "msg", "relay")
    assert len(notices) == 1  # still within the hour
    t[0] += 1800  # the window rolled: budget back, then exhausted again
    for _ in range(3):
        w.enqueue(a, "msg", "relay")
    assert notices[-1] == ("a", "relay", 5 + 1)  # 4 + 1 unreported earlier, + this one
    assert len(notices) == 2


def test_paused_notice_callback_may_decline_or_fail():
    for result in (None, "", 5):
        w = WebhookWorker(caps={"relay": 0}, on_paused=lambda *a, r=result: r)
        w.configure([{"url": GENERIC}])
        assert w.enqueue({"url": GENERIC}, "x", "relay") == "webhook hourly cap"
        assert w._queue.qsize() == 0

    def boom(*a):
        raise RuntimeError(SECRET)

    w = WebhookWorker(caps={"relay": 0}, on_paused=boom)
    w.configure([{"url": GENERIC}])
    assert w.enqueue({"url": GENERIC}, "x", "relay") == "webhook hourly cap"


def test_no_callback_no_notice():
    w = WebhookWorker(caps={"relay": 1})
    w.configure([{"url": GENERIC}])
    w.enqueue({"url": GENERIC}, "x", "relay")
    w.enqueue({"url": GENERIC}, "x", "relay")
    assert w._queue.qsize() == 1


def test_default_caps():
    assert webhook.DEFAULT_CAPS == {"event": 10, "relay": 30}
    w = WebhookWorker(queue_max=500)
    w.configure([{"url": GENERIC}])
    assert sum(w.enqueue({"url": GENERIC}, "x", "relay") is None for _ in range(40)) == 30
    assert sum(w.enqueue({"url": GENERIC}, "x") is None for _ in range(40)) == 10


@pytest.mark.parametrize("caps", [{"relay": -1}, {"relay": 1.5}, {"chat": 3},
                                  {"event": True}])
def test_bad_caps(caps):
    with pytest.raises(ValueError):
        WebhookWorker(caps=caps)


def test_enqueue_refuses_unknown_targets_and_bad_args():
    w, _, _ = _worker()
    assert w.enqueue({"url": GENERIC + "x"}, "x") == "webhook not configured"
    assert w.enqueue({}, "x") == "webhook not configured"
    assert w.enqueue(None, "x") == "webhook not configured"
    with pytest.raises(ValueError):
        w.enqueue({"url": GENERIC}, "x", "started")  # not a budget
    with pytest.raises(TypeError):
        w.enqueue({"url": GENERIC}, None)
    with pytest.raises(TypeError):
        w.enqueue({"url": GENERIC}, "x", event=5)
    with pytest.raises(ValueError):
        w.enqueue({"url": GENERIC}, "x", fields={"text": "x"})
    assert w._queue.qsize() == 0


def test_queue_full_drops_counts_and_spares_the_budget():
    w = WebhookWorker(queue_max=2, caps={"event": 3})  # no worker running
    w.configure([{"url": GENERIC, "name": "n"}])
    t = {"url": GENERIC}
    assert w.enqueue(t, "1") is None and w.enqueue(t, "2") is None
    assert w.enqueue(t, "3") == "webhook queue full"
    assert w.summary()[0]["dropped"] == 1
    w._queue.get_nowait()
    assert w.enqueue(t, "4") is None  # the dropped one did not use budget


def test_fields_are_copied_at_enqueue():
    w, _, _ = _worker()
    fields = {"sender": "alice"}
    w.enqueue({"url": GENERIC}, "x", "relay", fields=fields)
    fields["sender"] = "mallory"
    assert _queued(w)[0]["fields"] == {"sender": "alice"}


# ---------------------------------------------------------------- local server

class Handler(http.server.BaseHTTPRequestHandler):
    log: list = []
    hits: dict = {}

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        Handler.log.append((self.path, dict(self.headers), body))
        n = Handler.hits[self.path] = Handler.hits.get(self.path, 0) + 1
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/landed")
            self.end_headers()
        elif self.path == "/slow":
            threading.Event().wait(1.0)
            self.send_response(200)
            self.end_headers()
        elif self.path == "/500":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"boom" * 5000)
        elif self.path.startswith("/429"):
            retry = {"/429-once": "2", "/429-always": "1", "/429-long": "61",
                     "/429-date": "Wed, 21 Oct 2015 07:28:00 GMT", "/429-none": None,
                     "/429-float": "0.5", "/429-neg": "-1"}[self.path]
            if self.path == "/429-once" and n > 1:
                self.send_response(204)
                self.end_headers()
                return
            self.send_response(429)
            if retry is not None:
                self.send_header("Retry-After", retry)
            self.end_headers()
        else:
            self.send_response(204)
            self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    Handler.log, Handler.hits = [], {}
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def slept(monkeypatch):
    delays = []

    async def fake_sleep(delay):
        delays.append(delay)

    monkeypatch.setattr(webhook, "_sleep", fake_sleep)
    return delays


async def _run_one(url, timeout=10.0, fmt="generic", username=None, budget="event",
                   fields=None, embed=None):
    w = WebhookWorker(allow_http=True, timeout=timeout, username=username)
    assert w.configure([{"url": url, "name": "local", "format": fmt}]) == []
    task = asyncio.create_task(w.run())
    assert w.enqueue({"url": url}, "hello", budget, fields=fields, embed=embed) is None
    await w.drain()
    task.cancel()
    return w.summary()[0]


def test_2xx_is_ok(server):
    row = run(_run_one(server + "/ok/" + SECRET, username="Mesh Bridge", budget="relay",
                       fields={"channel": "#bot"}))
    assert row["sent"] == 1 and row["failed"] == 0 and row["last_ok"] is not None
    path, headers, body = Handler.log[0]
    assert headers["Content-Type"] == "application/json"
    assert headers["User-Agent"].startswith("meshkit/")
    assert json.loads(body) == {"text": "hello", "event": "relay", "source": "Mesh Bridge",
                                "channel": "#bot"}


def test_discord_format_over_http_in_tests(server):
    run(_run_one(server + "/d", fmt="discord"))
    assert json.loads(Handler.log[0][2])["flags"] == 4


def test_500_is_an_error_with_status(server):
    row = run(_run_one(server + "/500"))
    assert row["failed"] == 1 and row["sent"] == 0
    assert row["last_error"] == "HTTP 500" and row["last_error_at"] is not None


def test_timeout(server):
    row = run(_run_one(server + "/slow", timeout=0.2))
    assert row["failed"] == 1 and row["last_error"] == "timed out"


def test_redirect_not_followed(server):
    row = run(_run_one(server + "/redirect"))
    assert row["last_error"] == "HTTP 302" and row["sent"] == 0
    assert [p for p, *_ in Handler.log] == ["/redirect"]


def test_connection_refused_hides_url():
    row = run(_run_one("http://127.0.0.1:1/" + SECRET))
    assert row["failed"] == 1 and SECRET not in json.dumps(row)


def test_429_retried_once_after_retry_after(server, slept):
    row = run(_run_one(server + "/429-once"))
    assert row["sent"] == 1 and row["failed"] == 0 and row["retried"] == 1
    assert Handler.hits["/429-once"] == 2 and slept == [2.0]


def test_429_twice_is_a_failure_not_a_storm(server, slept):
    row = run(_run_one(server + "/429-always"))
    assert row["failed"] == 1 and row["last_error"] == "HTTP 429" and row["retried"] == 1
    assert Handler.hits["/429-always"] == 2 and slept == [1.0]


def test_fractional_retry_after(server, slept):
    run(_run_one(server + "/429-float"))
    assert slept == [0.5]


@pytest.mark.parametrize("path", ["/429-long", "/429-date", "/429-none", "/429-neg"])
def test_429_without_usable_retry_after_is_not_retried(server, slept, path):
    row = run(_run_one(server + path))
    assert row["failed"] == 1 and row["last_error"] == "HTTP 429" and row["retried"] == 0
    assert Handler.hits[path] == 1 and slept == []


def test_https_required_outside_tests():
    w = WebhookWorker()
    w._targets["http://127.0.0.1:1/x"] = {"url": "http://127.0.0.1:1/x", "name": "n",
                                          "format": "generic"}
    w._stats["http://127.0.0.1:1/x"] = webhook._blank("n", "http://127.0.0.1:1/x", "generic")

    async def go():
        task = asyncio.create_task(w.run())
        w.enqueue({"url": "http://127.0.0.1:1/x"}, "x")
        await w.drain()
        task.cancel()

    run(go())
    assert w.summary()[0]["last_error"] == "not an https address"
    assert WebhookWorker().configure([{"url": "http://127.0.0.1:1/x"}])  # refused up front


def test_paused_notice_is_delivered_and_formatted(server):
    url = server + "/hook"

    async def go():
        w = WebhookWorker(allow_http=True, caps={"relay": 1},
                          on_paused=lambda n, b, d: f"{b} paused, {d} dropped")
        w.configure([{"url": url, "name": "local", "format": "discord"}])
        task = asyncio.create_task(w.run())
        w.enqueue({"url": url}, "first", "relay")
        w.enqueue({"url": url}, "second", "relay")
        await w.drain()
        task.cancel()
        return w.summary()[0]

    row = run(go())
    assert row["sent"] == 2
    assert [json.loads(b)["content"] for _, _, b in Handler.log] == [
        "first", "relay paused, 1 dropped"]


def test_logs_never_carry_the_url(server, slept, caplog):
    caplog.set_level(logging.DEBUG)
    for path in ("/500", "/redirect", "/429-always", "/ok"):
        run(_run_one(server + path + "/" + SECRET if path == "/ok" else server + path))
    run(_run_one("http://127.0.0.1:1/" + SECRET))
    assert caplog.records  # failures were logged...
    assert SECRET not in caplog.text and "127.0.0.1:" not in caplog.text  # ...by name/host
    assert "local (127.0.0.1)" in caplog.text
