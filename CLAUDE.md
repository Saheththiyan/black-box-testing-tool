# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

KTScan: a PySide6 desktop app (Kali/Ubuntu/Debian only) that crawls web targets, each in a scan of its own, and reports issues with evidence, fix, CWE and a CVSS 4.0 score.

## Status and workflow

The agreed plan has five phases: 1 folders, 2 screenshots, 3 the web app (KTScan Hub), 4 upload from the desktop app to the hub, 5 internal hosting. Phases 1 to 3 and the optional extra tools are done and on `dev`. **Phase 4 is next.**

- Work on `dev`. `main` is what users install, so merge into it only when a release is wanted.
- Commit and push only when asked.

## Commands

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m ktscan                                     # run the app from source
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest           # all tests
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest tests/test_core.py::test_name   # one test
python3 tests/demo_site.py                                     # an insecure site to scan, on ports 8000 and 8443
```

Run from source, the app opens the user's real scans and settings. Set `XDG_DATA_HOME` and `XDG_CONFIG_HOME` to other folders to try things without touching them.

KTScan Hub, the web app in `server/`, has its own small environment without Qt:

```bash
python3 -m venv .venv-hub && .venv-hub/bin/pip install -r server/requirements.txt
.venv-hub/bin/python server/manage.py test hub
.venv-hub/bin/python server/manage.py test hub.tests.HubTest.test_name    # one test
.venv-hub/bin/python server/manage.py makemigrations --check     # CI fails if a model change has no migration
export KTSCAN_HUB_DEV=1                                          # to try it without HTTPS, on your own computer only
.venv-hub/bin/python server/manage.py migrate
.venv-hub/bin/python server/manage.py createsuperuser            # the first administrator
.venv-hub/bin/python server/manage.py load_report NAME report.json --folder Client 2026    # a JSON export
.venv-hub/bin/python server/manage.py runserver
```

The hub is set up through the environment: `KTSCAN_HUB_DATA` (folder for the database and secret key, default `~/.local/share/ktscan-hub`), `KTSCAN_HUB_HOSTS` (host names it answers to) and `KTSCAN_HUB_DEV=1` (trial mode: cookies work without HTTPS, and Django serves the static files). Point `KTSCAN_HUB_DATA` at another folder to try things without touching real reports.

`./install.sh` builds a venv in `~/.local/share/ktscan/venv` (asks first; `--yes` skips the prompt but not the separate one for the optional tools, `--tools` includes those, `--uninstall` removes it) and links `/usr/local/bin/ktscan` to `run.sh`, which runs that venv. Users install with `curl … | bash`: the script then has no repository around it, so it downloads the tip of `main` into `~/.local/share/ktscan/app`. **Every push to `main` is what users get.** It also carries over data from the app's old name, `black-box-testing-tool`. CI (`.github/workflows/`) runs the real installer with `--tools`, then pytest, in a `kalilinux/kali-rolling` container, and the hub's tests in a second job. Dependencies in `requirements.txt` are pinned exactly.

## Architecture

Flow: `ui/window.py` → `runner.ChecksJob` (a `ThreadJob` on a daemon thread; `Runner` queues one job at a time) → builds a `checks.Context` → runs each entry of `checks.CHECKS` in order → findings, technologies, pages and logs go back to the UI as Qt signals → stored in SQLite by `db.Database`.

- **`net.py`**: `parse_target` turns user input into a `Target`, and `parse_targets` a list of at most `MAX_TARGETS`, for which the window queues one `ChecksJob` each (status `queued` until it starts; the hub never sees that status). A login is refused for a list with several hosts, because it must reach only its own site; `Client` is the only HTTP path for checks. It enforces same-host scope (`OutOfScope`), the rate limit, the body cap (`MAX_BODY`) and the Stop button (`Stopped`). `response.history` holds the redirects it followed, because they can set cookies too. `Session` holds the pasted cookie/header and `redact()`s it out of any text.
- **`checks/__init__.py`**: `Context` lazily caches `home`, `pages` (from `crawl.crawl`) and `scripts` (same-host JS) so checks share one crawl. The crawl also fills `apis` (addresses that answer with JSON), and in a logged-in scan keeps each page's answer without the login as `page.without_login`. `ctx.report(kind, url, evidence)` redacts the session and builds a `Finding` via `issues.make`. `each_page(check)` adapts a per-page generator yielding `(kind, evidence, param)` and groups repeats across pages into one issue.
- **`issues.py`**: `RULES` holds the title, fix, CWE and default CVSS vector for every `kind`. A check reports a kind, never free-form wording. An empty vector means informational.
- **`scoring.py`**: CVSS 4.0 vector → score/severity (via the `cvss` package). Users can edit vectors in the UI, and `db` re-scores them.
- **`db.py`**: SQLite storage. New `scans` columns go in `SCAN_COLUMNS`, which `_upgrade` adds to existing user databases on start. Each scan has a `uid` (stable across machines), a `status` (`STATUS`) and an optional folder. Deleting a folder moves its contents up a level and must never delete scans. Methods raise `ValueError` with text fit for the UI.
- **`lookup.py`**: end-of-life data (endoflife.date) and CVEs (NVD). It sends only product and version, never the target.
- **`screenshots.py`**: at most one PNG per finding, taken after the checks in `ChecksJob` (so not of what the extra tools find) or by `ScreenshotJob` (Retake). Playwright drives a real, headed system Chromium or Chrome on a private Xvfb screen, and `_photo` reads the whole window from Xvfb's framebuffer file. `_Camera.shoot` maps each kind to proof: `_window` (the page, or its source with the text selected and framed) or `_headers` (the real response, with the absent header marked). An image must add proof beyond the written evidence; if there is none, return `None`. Never draw imitation browser UI.
  - Network: `_fetch` answers the browser's requests through `ctx.client`, or for other hosts through a client without the pasted login. `_lockdown` blocks what routing misses (preconnect, WebRTC). On HTTPS the main page connects directly to the target, so that the address bar tells the truth. Only GET is allowed, and a public target cannot load private addresses.
  - Screenshots deliberately show secrets the site exposes, because the client must see them, but never the tester's own login.
- **`report.py`**: HTML/JSON export, with screenshots embedded. `tool_results` lists what each extra tool found, by the `source` of the findings, for the report, the Tools page and the hub. Each report ends with a coverage section built from the `coverage` the job emits: what was checked, what was skipped (`ctx.skipped`, with reasons from `crawl.py`) and `ctx.gaps`, and a fixed "test by hand" list.
- **`zap.py`**: the optional deep scan (off by default, needs the `zaproxy` package; its tick is cleared when the address changes, because it can change data). It launches OWASP ZAP as a daemon and drives it over its API to send active attacks and submit forms, then turns ZAP's alerts into `zap-<pluginId>` findings (built directly, not via `issues.make`, so these kinds are not in `RULES`). ZAP sends its own requests, so the scope lock, rate limit and skip-list are re-applied inside ZAP in `_prepare`. Failure is logged, never raised, so the normal results still stand. Findings redact the session like every other check.
- **`tools.py`**: the optional extra tools (port scan with RustScan and nmap, wafw00f, sslscan, nuclei, WPScan, ffuf; they run in the order of `TOOLS`), run inside a scan by `ChecksJob._run_tool` if they are ticked next to Scan, after the screenshots and before the deep scan. Their settings and results are on the Tools page (`ui/tools_page.py`). The user does not want permission ticks or confirmations before scans. No Qt. They send their own requests, so `commands` sets the scope and rate for each tool, `parse_flags` accepts only the flags in `TOOLS`, `read_words` drops risky words, and `stays_on_site` picks the nuclei templates, because nuclei itself lets a template contact other hosts or ports. `_execute` starts a tool with an empty environment and ends it on Stop or a crash. A login goes only into a private file. `_check_found` requests every guessed address again before it is listed, and leaves out those in `ctx.known`. `fit` leaves out nuclei's templates for the `SYSTEMS` that the site does not run. The user wants no repetition between tools: `runner._as_known` adds what a tool says about an exposed file to the issue that KTScan already has, and nuclei's exposure templates are one finding for each address. nuclei and WPScan have homes of their own in `DATA_DIR`. dirb was removed because it repeats ffuf; only its package is installed, for the wordlist. `nuclei-<template id>` kinds are not in `RULES`.
- Exposed files (`checks/disclosure.py`) are looked for in the folders of every page found, at most `MAX_FOLDERS`; the rest is noted as a gap.
- Page discovery (`crawl.py`): address variations count as separate pages while their content keeps changing; addresses named in the site's own scripts are read too. If the entered address is an OpenAPI or Swagger description, `in_description` reads the addresses from it. In a logged-in scan, `_Crawl._access` also fetches each page without the login and records how it looks (`db.ACCESS`).
- A check that fails with a request/scope/OS error is logged and the scan carries on (`ChecksJob.work`). Any other exception fails the job.

## Web app (`server/hub`)

Django 5.2 with SQLite. It stores and shows reports; it never scans, and the desktop app works without it.

Models: `Report` (one scan, with its owner and folder path), `Issue` (one finding, with its screenshot as a PNG in the database, status and notes) and `Token`. `Report.load` checks everything first, then saves the report and its issues together or not at all.

- Look up reports only through `Report.visible_to(user)`: administrators (`is_staff`) see all, members their own, and anything else answers 404. `LoginRequiredMiddleware` guards every page.
- `Report.load` reads the desktop app's JSON export (`report.to_json`). `report.py` renders both exports and parts of the pages, so `report`, `db` and `scoring` must stay free of Qt.
- Folders are a list of names on each report. They are arranged on the desktop, not here. Status and notes are edited here only, and false positives are left out of the HTML export.
- Scanned text is hostile and screenshots hold live secrets: pages have no JavaScript, a strict CSP and `no-store`. The one exception is `copy.js`, allowed only on the page that shows a new token.
- The dashboard answers "which sites need work now": each site once, by its latest finished scan, compared with the one before. A site is one address scanned by one person. Older reports must not count there. Nothing about it is stored.
- `DEBUG` stays off, also with `KTSCAN_HUB_DEV=1`. Every missing or forbidden page, admin pages included, gives the same 404, which says nothing about why. Errors go to the console.
- `annotate(Count(...))` drops the model's usual order, so such a query needs its own `order_by`.
- Looks: plain CSS in `hub.css` with the desktop app's colours (`ui/theme.py`), in light and dark. Icons are in `templatetags/hub.py`, and forms are drawn by `fields.html`. Things open and close with `<details>`, because there are no scripts. Check changes in light, dark and at phone width.
- Accounts are disabled, never deleted. Upload tokens are stored as hashes, and are shown once.

Still open:
- Phase 4: nothing accepts tokens yet. The upload is one way, over HTTPS, and a token can do nothing else. Uploading a report again must keep the hub's statuses and notes, so reports need the desktop's scan `uid` here. `report.to_json` leaves out both the `uid` and the folder. Limit the size of uploads. `Report.load` does not check the shape of `coverage`, `technologies` and `pages`, which `report.py` relies on; `coverage` can also hold only `tools`. The README and Settings say that scans stay on this computer, which must then be changed.
- Statuses and notes do not carry over to the next scan of the same site, so a false positive comes back as open.
- Phase 5: Docker Compose behind Caddy, backups, VPN and certificate, a limit on password guessing, HSTS, and the static files. The database is not encrypted.

## Adding a check

1. Add the kind to `RULES` in `issues.py`.
2. Write `def x(ctx)` (calls `ctx.report`), or `def x(page)` that yields tuples and is wrapped in `each_page`, under `checks/`.
3. Register it in `CHECKS`.
4. Say how to prove it in `_Camera.shoot` in `screenshots.py`: add the kind to `ON_PAGE` if opening the address shows it.
5. Test that it fires on the `Weak` handler in `tests/test_core.py` and stays silent on `Strict`.

Rules:
- Requests go only through `ctx.client`. The exceptions are the TLS check, which contacts only `ctx.target.host`, outside content for screenshots, the deep scan and the extra tools.
- Addresses written by a site can be malformed: use `net.join`, not `urljoin`.
- Never change data on the target, submit forms, or brute-force. Only the deep scan may do the first two. nuclei's templates may send POST requests, but those that are known to change something are left out.
- Never put secret values in evidence text (screenshots may show them): name the variable or cookie, not its value.
- A status code alone is not evidence, because many sites answer every path with 200.
- Do not score an issue above its real impact.

## Tests

- `tests/test_screenshots.py` and one test in `test_ui.py` need Xvfb, and Chromium or Google Chrome. Without them they fail, they are not skipped.
- `tests/test_tools.py` uses small stand-ins that print output like that of the real tools. The WPScan one was written from its source, not saved from a run. Each real tool also has a test, which is skipped if it is not installed.
- Tests start local `http.server` handlers and never touch the internet.
- `tests/conftest.py` autouse fixture redirects `db.DATA_DIR` to tmp and makes `lookup.requests.get` raise, so lookups are offline.
- `tests/demo_site.py` is the insecure site that users run to try the app. It must trigger every kind in `RULES`, apart from the few listed in its test.
- Test fixtures build fake secrets at run time (e.g. `"sk_" + "live_" + ...`) so secret scanners do not flag them. Keep that pattern.
- Use DVWA, Juice Shop or `example.com`, never real targets, in code, tests or screenshots.
