# KTScan

A desktop app for black-box web testing on Kali Linux. Enter a URL, and it lists the issues it finds, from informational to critical, each with evidence, a fix and a CVSS 4.0 score.

> **Only test systems you own or have written permission to test.** Scanning without permission is illegal in many countries. You are responsible for how you use this tool.

![Overview after scanning DVWA, a deliberately vulnerable test app](docs/overview.png)

![Issues list with evidence and fix for the selected issue, in the dark theme](docs/issues.png)

## Install (Kali Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/Saheththiyan/ktscan/main/install.sh | bash
```

Then type `ktscan` in any terminal, or start KTScan from the applications menu.

The installer shows what it will do and asks first. Run the same command again to update; your scans and settings are kept. To remove the app, run `~/.local/share/ktscan/app/install.sh --uninstall`. Run `install.sh` as your normal user, without `sudo`.

If you used this tool under its old name, Black Box Testing Tool, close it first. The installer moves your scans and settings over.

It also runs on Ubuntu 24.04, and should run on Debian. Windows and macOS are not supported.

## Use

1. Enter a URL and tick **I am authorised to test this**.
2. Press **Scan**. The app follows links on the same host and checks each page it finds, 30 by default (change this in **Settings**). It never submits forms, and it skips links that look like they log out or delete something.
3. Open **Issues**, select a row to see evidence and the fix, and edit its CVSS vector if the default does not fit.
4. At the end of a scan, KTScan takes a screenshot for each issue that can be shown. You can view, retake or remove it.
5. Press **Export report** to save the scan, with its screenshots, as HTML (print it from a browser to get a PDF) or JSON.
6. Scans are saved automatically. In **History**, sort them into folders and subfolders by dragging them or with **Move to**. Deleting a folder moves its contents up a level and never deletes scans.

**Logged-in scan** (optional): paste a cookie or `Authorization` header, then press **Test session**. It is sent only to the target host and is never saved. Use a test account.

## Try it safely

KTScan comes with a deliberately insecure demo site that only your own computer can open. Start it in one terminal, then scan `http://127.0.0.1:8000` and `https://127.0.0.1:8443`:

```bash
python3 ~/.local/share/ktscan/app/tests/demo_site.py
```

## What it checks

- **Whole site:** follows the site's own links and checks every page it finds
- **Headers and cookies:** missing or weak security headers, cookie flags, cross-origin access
- **Information disclosure:** software banners, error details, comments, `robots.txt`, directory listings, exposed `.git` and `.env`
- **Leaked keys:** well-known API key formats in pages and the site's own JavaScript
- **Encryption:** certificate, old TLS versions, passwords or content sent over HTTP
- **Versions:** detected technologies, unsupported versions and known CVEs
- **Coverage:** every report ends with what was checked, what was skipped (and why), and what still needs testing by hand

In a **logged-in scan**, each page is also fetched without the login, and the report groups pages into those that are public, those that differ when logged in, and those that open only with the login.

## Deep scan (optional, off by default)

Tick **Deep scan** to also run [OWASP ZAP](https://www.zaproxy.org/), which sends real test attacks (SQL injection, cross-site scripting, path traversal and more) and fills in and submits the site's forms. This can find flaws the passive checks cannot, but it **can change or delete data, send emails or slow the site down**, so KTScan asks you to confirm each time.

- Only run it with the client's separate written permission, on a system that can take it.
- It stays inside the target's own host, obeys the same request limit, and skips addresses that look like they log out or change data.
- Install it first: `sudo apt install zaproxy`. KTScan tells you if it is missing.
- Its findings are marked **Found by OWASP ZAP** and, like all automated results, should be confirmed by hand.

## Screenshots

KTScan opens the site in a real Chromium or Chrome window on an invisible screen and takes a picture of the whole window, with the time below it.

![A browser window showing jquery.min.js with the text jQuery v1.7.0 framed in red, from a demo site](docs/evidence.png)

- **Pages:** error pages, directory listings and exposed files such as `.env` are shown as a visitor sees them.
- **Versions, leaked keys and code:** the file or page source that contains the text is opened, with the text selected and framed in red.
- **Headers and cookies:** the server's request and response are listed, with the weak or missing header marked.
- **No picture:** issues that a browser cannot show, such as an old TLS version, or a version whose source is not found again, have written evidence only.

**Screenshots show real passwords and keys that the site exposes, and logged-in pages can show personal data. Send reports only to the owner of the site, over a secure channel.** Your own pasted login is not sent to other sites, and it is hidden if a page repeats it.

**Screenshots show real passwords and keys that the site exposes, and logged-in pages can show personal data. Send reports only to the owner of the site, over a secure channel.** Your own pasted login is hidden.

Pages load content from other sites, such as fonts and scripts, as they would for a visitor. Requests that could change data, such as form submissions, are blocked. Screenshots need Xvfb and Chromium or Google Chrome, which `install.sh` adds, and do not work when the app runs as root. You can turn them off in **Settings**.

## Privacy

There is no telemetry. Version lookups send only product names and versions to [endoflife.date](https://endoflife.date) and the [NVD](https://nvd.nist.gov), never the target address. Scans and screenshots are stored only on your computer, in `~/.local/share/ktscan`.

This product uses the NVD API but is not endorsed or certified by the NVD.

## Limits

An automated scan cannot reliably find business-logic or access-control flaws, even with the deep scan on. "No issues found" does not mean a site is secure. Read the coverage section of each report and confirm important findings by hand.

## Development

```bash
git clone https://github.com/Saheththiyan/ktscan.git && cd ktscan
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest
```

## Licence

[GPL-3.0](LICENSE)
