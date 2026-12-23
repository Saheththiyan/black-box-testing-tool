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
4. Each issue gets a screenshot with its address and the time, taken at the end of the scan. You can view, retake or remove it.
5. Press **Export report** to save the scan, with its screenshots, as HTML (print it from a browser to get a PDF) or JSON.
6. Scans are saved automatically. In **History**, sort them into folders and subfolders by dragging them or with **Move to**. Deleting a folder moves its contents up a level and never deletes scans.

**Logged-in scan** (optional): paste a cookie or `Authorization` header, then press **Test session**. It is sent only to the target host and is never saved. Use a test account.

## What it checks

- **Whole site:** follows the site's own links and checks every page it finds
- **Headers and cookies:** missing or weak security headers, cookie flags, cross-origin access
- **Information disclosure:** software banners, error details, comments, `robots.txt`, directory listings, exposed `.git` and `.env`
- **Leaked keys:** well-known API key formats in pages and the site's own JavaScript
- **Encryption:** certificate, old TLS versions, passwords or content sent over HTTP
- **Versions:** detected technologies, unsupported versions and known CVEs

## Screenshots

Problems you can see on a page, such as an error, a directory listing or an exposed `.env` file, get a picture of the page. Headers, cookies and versions get a picture of the server's response with the important line highlighted. Leaked keys are shown where they stand in the file.

**Screenshots show real passwords and keys that the site exposes, and logged-in pages can show personal data. Send reports only to the owner of the site, over a secure channel.** Your own pasted login is hidden.

Pages load content from other sites, such as fonts and scripts, as they would for a visitor. Your pasted login is never sent there. Requests that could change data, such as form submissions, are blocked. Screenshots need Chromium or Google Chrome, which `install.sh` adds, and do not work when the app runs as root. You can turn them off in **Settings**.

## Privacy

There is no telemetry. Version lookups send only product names and versions to [endoflife.date](https://endoflife.date) and the [NVD](https://nvd.nist.gov), never the target address. Scans and screenshots are stored only on your computer, in `~/.local/share/ktscan`.

This product uses the NVD API but is not endorsed or certified by the NVD.

## Limits

An automated scan cannot reliably find business-logic or access-control flaws. "No issues found" does not mean a site is secure.

## Development

```bash
git clone https://github.com/Saheththiyan/ktscan.git && cd ktscan
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest
```

## Licence

[GPL-3.0](LICENSE)
