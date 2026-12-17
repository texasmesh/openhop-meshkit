# meshkit

A small shared library for openHop Repeater plugins (Mesh Bridge, Channel Archive, and
Mesh Lens later). It holds the parts that are easy to get subtly wrong and costly when
they are wrong: the openHop API client that carries an administrator-equivalent token,
the token file, channel decryption, webhook delivery, and sanitising mesh text, and reading packet headers and region codes.

**Not on PyPI, by design.** Each plugin vendors a pinned copy into its own package, so a
plugin wheel has no meshkit dependency to resolve, two plugins can't fight over versions
in openHop's environment, and every change reaches a plugin only by an explicit re-vendor
that shows up in that plugin's diff. The one real dependency, `openhop-core>=1.1.1,<2`,
stays a normal dependency that the plugin lists itself.

## Modules

| module | what it is |
|---|---|
| `meshkit.openhop` | Read-only openHop HTTP client: `X-API-Key` only, GET only, a per-plugin path allowlist (never `/api/auth/*`), loopback-only URL and socket, no proxies or redirects, one 10 s deadline, an 8 MiB cap, and the token kept out of every error, repr and traceback. `adverts()`, `stats()`, `group_text_packets()`, and `iter_group_text()`, which pages backwards so a burst of more than 1000 packets is never skipped. |
| `meshkit.token` | The token at rest: `<data>/openhop_token`, mode 0600, written atomically via `O_EXCL\|O_NOFOLLOW`, read with `O_NOFOLLOW`, and refused if it's a symlink, the wrong owner or mode, or malformed. `token_like_in()` finds a token pasted into config. |
| `meshkit.channels` | MeshCore group channels: `hashtag_secret()`, `channel_hash_byte()`, `decrypt_group_text()` → `GroupText(timestamp, sender, text)`. |
| `meshkit.webhook` | Discord, Slack and generic JSON webhooks: per-format URL rules, payloads hardened for hostile text (Discord markdown escaped, no mentions, no link previews, optional rich embeds that never carry a URL or image; Slack escaped, no unfurls; generic `@` defused), a bounded queue, hourly budgets per target and class (`event`, `relay`), one honoured 429 retry, and URLs kept out of logs. |
| `meshkit.frames` | Packet headers and regions: `decode_header()` (route, transport codes, payload type and version, hash size 1-3, path, payload; None on short or malformed input, never raises), `region_key()`, `transport_code()` and `region_matches()`, to tell which regions a packet was scoped to. |
| `meshkit.sanitize` | `clean_name()`, `clean_text()`, `relay_text()` and `defang_urls()`. |

Every module docstring states its rules in full; the tests pin them.

## Using it in a plugin

Import the vendored copy, never a top-level `meshkit`:

```python
from myplugin._vendor.meshkit import channels, openhop, sanitize, webhook

client = openhop.OpenHopClient("http://127.0.0.1:8000", token,
                               allowed_paths=[openhop.STATS_PATH, openhop.FILTERED_PACKETS_PATH])
for page in openhop.iter_group_text(client, since_ts, pause_s=1.0):
    for row in page:                      # oldest first
        msg = channels.decrypt_group_text(secret, bytes.fromhex(row["payload"]))
        if msg:
            sender = sanitize.clean_name(msg.sender)
            text = sanitize.clean_text(msg.text)
# next since_ts = newest row timestamp - 1.0, and drop packet_hash values already seen
```

## Vendoring workflow

1. Change meshkit here, run the checks (below), and commit.
2. From this repo, vendor into the plugin:

   ```sh
   .venv/bin/python scripts/vendor_into.py ../openhop-meshbridge-plugin meshbridge
   ```

   This replaces `meshbridge/_vendor/meshkit/` with `meshkit/*.py`, creates
   `meshbridge/_vendor/__init__.py` if it's missing, and writes
   `_vendor/meshkit/VENDORED.json` (`version`, `source_commit`, and a sha256 for each
   file). It refuses to run if this repo has uncommitted or untracked changes, so every
   vendored copy maps to a commit. `--allow-dirty` overrides that for local experiments,
   and records the commit with a `-dirty` suffix.
3. In the plugin, list `openhop-core>=1.1.1,<2` as a dependency, make sure the wheel
   includes `_vendor/` (and `VENDORED.json` as package data if you want it shipped), run
   the plugin's tests, and commit the vendored copy as its own commit.

Don't edit a vendored copy in place. Fix it here and re-vendor. A plugin's CI can
compare the files against the hashes in `VENDORED.json` to catch local edits.

Every module imports its siblings relatively (`from .token import ...`), which is what
lets the copy work as `<pkg>._vendor.meshkit`. `tests/test_vendoring.py` enforces this.

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
.venv/bin/ruff check .
python3 tests/check_openbot_parity.py      # needs ../openhop-openbot-plugin and its .venv
```

`tests/vectors/group_text.json` holds real GRP_TXT payloads made with openhop_core's
encrypt path (`tests/vectors/make_group_text.py` regenerates them, deterministically).
meshkit's tests run against these vectors, and `check_openbot_parity.py` runs OpenBot's
decoder over the same ones, so drift between the two shows up. That check is run by hand
because it needs both repos. There is one intended difference: meshkit rejects a payload
whose channel hash byte doesn't match before it tries the MAC, and OpenBot doesn't check
that byte.

## Support

If meshkit is useful to you, you can [buy me a coffee](https://buymeacoffee.com/zfouts).
