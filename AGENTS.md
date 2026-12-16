# AGENTS.md

Instructions for AI coding agents (Claude Code, Codex, Copilot and others)
working in this repository. People are welcome to read it too.

Follow [CONTRIBUTING.md](https://github.com/texasmesh/.github/blob/main/CONTRIBUTING.md).
The rules below are the ones agents most often get wrong.

## Setup and checks

```sh
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
```

Both must pass before you say the work is done. CI runs the same
commands on Python 3.10, 3.11 and 3.13. Report what you ran
and the result; don't say tests pass without running them.

## Standards to follow

Read these before changing code, and follow them. They are the project's
standards, not suggestions; where they differ from your habits, they win.

- **The README and each module's docstring** state its rules in full, and the
  tests pin them. Read the module's docstring before changing it, and update
  the docstring and tests with any rule change.
- **Its safety properties don't get weaker.** In particular:
  - `openhop`: read-only, GET only, the path allowlist, loopback only, no
    proxies or redirects, the deadline and size cap, and the token kept out
    of every error, repr and traceback.
  - `token`: mode 0600, atomic write, `O_NOFOLLOW`, refusing symlinks and
    the wrong owner or mode.
  - `webhook` and `sanitize`: hostile mesh text stays defused, budgets hold,
    and URLs stay out of logs.
  - `frames`: malformed input returns None and never raises.

  A change that loosens any of these starts with an issue.
- **Vendored, not published.** Plugins copy a pinned meshkit in with
  `scripts/vendor_into.py`. Don't add dependencies: the only one is
  `openhop-core`.
- **The [openHop plugin facts](https://github.com/texasmesh/openhop-plugin-starter/blob/main/docs/GUIDE.md)**
  (the starter's `docs/GUIDE.md`) apply to the code that uses meshkit; point 7
  (API tokens are administrator-equivalent) is why `openhop` and `token` are
  strict.
- **Match the code around you:** its naming, structure, error handling and
  test style.

## Tests are required

- Every behaviour change gets a test. A bug fix gets a test that fails
  without the fix: run it before the fix and see it fail.
- Tests run offline and give the same result every time. Fake the network
  and the clock; never call real services or a real radio.
- Never delete, skip, or loosen a test (`xfail`, wider tolerances, weaker
  asserts) to make the suite pass. If a test is wrong, say so and explain.
- Parsing code needs tests for malformed and truncated packets, not just
  good ones.

## Scope

- Change only what the task needs. No drive-by refactors, renames or
  reformatting.
- Don't add dependencies without asking.
- Don't bump the version in `pyproject.toml`. meshkit has no CHANGELOG and
  no releases: describe the change, and which plugins need re-vendoring, in
  the PR.
- meshkit is a library the plugins depend on. Keep public functions
  backwards compatible, or say clearly in the PR which plugins need changes.

## Data and secrets

- Never commit or print secrets, keys, or real mesh data (node names,
  positions, messages).
- In examples and tests, use the callsign `N0CALL` and made-up node names.

## Pull requests

Fill in the PR template, including the **AI use** section. The person who
opens the PR answers for it, so make the description say what changed, why,
and exactly how it was tested.
