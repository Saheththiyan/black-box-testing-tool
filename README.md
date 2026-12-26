# KTScan

A desktop app for black-box web testing on Kali Linux. Enter a URL, and it lists the issues it finds, from informational to critical, each with evidence, a fix and a CVSS 4.0 score.

> **Only test systems you own or have written permission to test.** Scanning without permission is illegal in many countries. You are responsible for how you use this tool.

![Overview after scanning the demo site with three of the extra tools ticked](docs/overview.png)

![Issues list with evidence and fix for the selected issue, in the dark theme](docs/issues.png)

## Install (Kali Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/Saheththiyan/ktscan/main/install.sh | bash
```

Then type `ktscan` in any terminal, or start KTScan from the applications menu.

The installer shows what it will do and asks first. Run the same command again to update; your scans and settings are kept. To remove the app, run `~/.local/share/ktscan/app/install.sh --uninstall`. Run `install.sh` as your normal user, without `sudo`.

It also asks whether to install the optional [extra tools](#extra-tools-optional). To include them without being asked, end the command with `| bash -s -- --tools`.

If you used this tool under its old name, Black Box Testing Tool, close it first. The installer moves your scans and settings over.

It also runs on Ubuntu 24.04, and should run on Debian. Windows and macOS are not supported.

## Use

1. Enter a URL, or up to 5 with spaces between them, each starting with `http://` or `https://`. They are scanned one after another, and each gets its own results and report. To run more in the same scan, tick any of the [extra tools](#extra-tools-optional) or the [deep scan](#deep-scan-optional-off-by-default).
2. Press **Scan**. The app follows links on the same host and checks each page it finds, up to 100 by default (change this in **Settings**). Unless you turn on the deep scan, it never submits forms. It skips links that look like they log out or delete something.
   To test an API, enter the address of its OpenAPI or Swagger description in JSON, such as `https://example.com/openapi.json`. KTScan then requests the addresses in it that need no values and do not look like they change something.
3. Open **Issues**, select a row to see evidence and the fix, and edit its CVSS vector if the default does not fit.
4. At the end of a scan, KTScan takes a screenshot for each issue that can be shown. You can view, retake or remove it.
5. Press **Export report** to save the scan, with its screenshots, as HTML (print it from a browser to get a PDF) or JSON.
6. Scans are saved automatically. In **History**, sort them into folders and subfolders by dragging them or with **Move to**. Hold Ctrl or Shift to select several scans and delete them together. Deleting a folder moves its contents up a level and never deletes scans.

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

Tick **Deep scan** to also run [OWASP ZAP](https://www.zaproxy.org/), which sends real test attacks (SQL injection, cross-site scripting, path traversal and more) and fills in and submits the site's forms. This can find flaws the passive checks cannot, but it **can change or delete data, send emails or slow the site down**, so it is unticked again whenever you enter another address. It can take up to an hour.

- Only run it if your agreement with the client covers test attacks, on a system that can take it.
- It stays on the target, obeys the same request limit, and skips addresses that look like they log out, delete something or change a password. Attacks that could crash the server are left out.
- Install it first: `sudo apt install zaproxy`. KTScan tells you if it is missing.
- Its findings have written evidence but no screenshot. They are marked **Found by OWASP ZAP** and, like all automated results, should be confirmed by hand.

## Extra tools (optional)

KTScan can run well-known command-line tools as part of a scan. Tick the ones you want below the URL. None of them runs unless it is ticked.

| Tool | What it does |
| --- | --- |
| **Port scan** | [RustScan](https://github.com/RustScan/RustScan) finds open ports and [nmap](https://nmap.org) names the software behind them, which is then checked for known CVEs. Without RustScan, nmap does both. |
| **[wafw00f](https://github.com/EnableSecurity/wafw00f)** | Looks for a firewall in front of the site, which can block the other tools and make a scan look cleaner than it is. |
| **[sslscan](https://github.com/rbsec/sslscan)** | Tests an `https://` site for weak ciphers, very old SSL versions, weak keys and Heartbleed. |
| **[nuclei](https://github.com/projectdiscovery/nuclei)** | Tests for thousands of known flaws with templates from its community. |
| **[WPScan](https://wpscan.com)** | Looks for outdated plugins and themes, forgotten backups and other known problems of WordPress. It stops at once on any other site. |
| **[ffuf](https://github.com/ffuf/ffuf)** | Guesses the names of files and folders from a wordlist, and lists only those that the rest of the scan did not find. |

1. Tick the tools and press **Scan**. They run one after another, after the normal checks. KTScan remembers the ticks. **Stop** ends the whole scan and keeps what was found.
2. See what each tool found on the **Tools** page and under **Tool results** in the report. It is also listed in **Issues**.
3. To change how a tool runs, edit its settings on the **Tools** page before you scan. The exact command is shown there. **Restore defaults** resets the settings.

- **They are louder than a normal scan.** The owner's monitoring can notice them, and they can slow the site down. nuclei sends real test attacks, and although KTScan leaves out the templates known to change data, it cannot promise to recognise all of them.
- They stay on the host of the scan. nuclei, WPScan, sslscan and ffuf obey the request limit from **Settings**; the port scan has its own speed, and wafw00f sends only about seven requests. If a site is behind a CDN, a port scan reaches the CDN's servers.
- **More flags** accepts only flags that cannot change the target, write files or lift the limits.
- **Wordlists:** choose one from `/usr/share/wordlists`, `/usr/share/dirb` or `/usr/share/seclists` (`sudo apt install seclists`, about 1.9 GB), or your own. Words that could log out or delete something are left out.
- KTScan requests each address that ffuf finds again, and leaves it out if a made-up address gets the same answer.
- nuclei runs without its callback server, and without templates known to change data, guess passwords, overload the server or contact other sites. Its templates are downloaded once, from GitHub; press **Update templates** to refresh them.
- **WPScan** needs an API key to know which plugins and themes have known flaws. A free one from [wpscan.com](https://wpscan.com/register) allows 25 lookups a day. Paste it on the **Tools** page; it is stored in the app's settings file. WPScan's licence allows its use in penetration tests, but not as part of a product that you sell.
- If a tool reports an exposed file that KTScan already found, such as `.env`, it is added to that issue instead of listed again.
- **Any kind of site:** nuclei leaves out its templates for WordPress, Joomla, Drupal, Magento and PrestaShop if the site shows no sign of them, WPScan stops if the site does not run WordPress, and sslscan needs an `https://` site. The report says what was left out.
- If the port scan finds other web servers on the host, it lists their addresses, so that you can paste them into the URL box and scan them too.
- In a logged-in scan, ffuf and nuclei use the login. The others run logged out.
- Ubuntu does not package RustScan, nuclei and WPScan. KTScan shows which tools are missing and how to install them.

## Screenshots

KTScan opens the site in a real Chromium or Chrome window on an invisible screen and takes a picture of the whole window, with the time below it.

![A browser window showing jquery.min.js with the text jQuery v1.7.0 framed in red, from a demo site](docs/evidence.png)

- **Pages:** error pages, directory listings and exposed files such as `.env` are shown as a visitor sees them.
- **Versions, leaked keys and code:** the file or page source that contains the text is opened, with the text selected and framed in red.
- **Headers and cookies:** the server's request and response are listed, with the weak or missing header marked.
- **No picture:** issues that a browser cannot show, such as an old TLS version, or a version whose source is not found again, have written evidence only.

**Screenshots show real passwords and keys that the site exposes, and logged-in pages can show personal data. Send reports only to the owner of the site, over a secure channel.** Your own pasted login is not sent to other sites, and it is hidden if a page repeats it.

Pages load content from other sites, such as fonts and scripts, as they would for a visitor. Requests that could change data, such as form submissions, are blocked. Screenshots need Xvfb and Chromium or Google Chrome, which `install.sh` adds, and do not work when the app runs as root. You can turn them off in **Settings**.

## Privacy

There is no telemetry. Version lookups send only product names and versions to [endoflife.date](https://endoflife.date) and the [NVD](https://nvd.nist.gov), never the target address. The templates of nuclei come from GitHub. WPScan, if you use it, downloads its data from wpscan.org, and with an API key it sends the names of the plugins and themes it saw to wpscan.com. Scans and screenshots are stored only on your computer, in `~/.local/share/ktscan`.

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
