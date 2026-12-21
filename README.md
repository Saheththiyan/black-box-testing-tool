# Black Box Testing Tool

A desktop app for black-box web testing on Kali Linux. Enter a URL, and it lists the issues it finds, from informational to critical, each with evidence, a fix and a CVSS 4.0 score.

> **Only test systems you own or have written permission to test.** Scanning without permission is illegal in many countries. You are responsible for how you use this tool.

![Overview after scanning DVWA, a deliberately vulnerable test app](docs/overview.png)

![Issues list with evidence and fix for the selected issue, in the dark theme](docs/issues.png)

**Status: in development.** See [Progress](#progress) for what works today.

## Install (Kali Linux)

```bash
git clone https://github.com/Saheththiyan/black-box-testing-tool.git
cd black-box-testing-tool
./install.sh
./run.sh
```

`install.sh` shows what it will install and asks first. To remove the app, run `./install.sh --uninstall`.

Ubuntu and Debian should also run the app, but scanners missing from their repositories stay disabled. Windows and macOS are not supported.

## Use

1. Enter a URL and tick **I am authorised to test this**.
2. Press **Scan**. The app follows links on the same host and checks each page it finds, 30 by default (change this in **Settings**). It never submits forms, and it skips links that look like they log out or delete something.
3. Open **Issues**, select a row to see evidence and the fix, and edit its CVSS vector if the default does not fit.
4. Press **Export report** to save the scan as HTML (print it from a browser to get a PDF) or JSON.

**Logged-in scan** (optional): paste a cookie or `Authorization` header, then press **Test session**. It is sent only to the target host and is never saved. Use a test account.

## Progress

- [x] Phase 1: app window, headers, cookies, CORS, information disclosure, TLS, CVSS 4.0 scoring
- [x] Phase 2: technologies and versions, deprecated versions, known CVEs
- [ ] Phase 3: nmap, RustScan, ffuf, dirb
- [ ] Phase 4: nikto, whatweb, nuclei, sqlmap, parameter tampering
- [x] Leaked API keys in the page and the site's own JavaScript
- [x] Whole-site scan: follows the site's own links and checks every page
- [x] Reports: HTML and JSON export
- [ ] Phase 5: "Run all", first release

## Privacy

There is no telemetry. Version lookups send only product names and versions to [endoflife.date](https://endoflife.date) and the [NVD](https://nvd.nist.gov), never the target address. Scans are stored only on your computer, in `~/.local/share/black-box-testing-tool`.

This product uses the NVD API but is not endorsed or certified by the NVD.

## Limits

An automated scan cannot reliably find business-logic or access-control flaws. "No issues found" does not mean a site is secure.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) to add a check, and [SECURITY.md](SECURITY.md) to report a flaw in this tool.

## Licence

[GPL-3.0](LICENSE)
