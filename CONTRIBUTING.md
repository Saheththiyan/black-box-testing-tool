# Contributing

Bug reports, fixes and new checks are welcome. For a large change, open an issue first so we can agree on the approach.

## Set up

```bash
git clone https://github.com/Saheththiyan/black-box-testing-tool.git
cd black-box-testing-tool
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m blackbox
```

Run the tests with:

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest
```

The tests start their own small web servers and never contact the internet. GitHub also runs them in a clean Kali container for every push and pull request.

## How the code is organised

- `blackbox/net.py`: target parsing, login details and the HTTP client that stays on the target host
- `blackbox/checks/`: the Python checks
- `blackbox/issues.py`: the wording, fix, CWE and default CVSS vector of each issue type
- `blackbox/lookup.py`: end-of-support dates and known CVEs
- `blackbox/runner.py`: background jobs
- `blackbox/db.py`, `scoring.py`, `report.py`: storage, CVSS scores and exports
- `blackbox/ui/`: the window

## Add a check

1. Add the issue type to `RULES` in `blackbox/issues.py`. Leave the vector empty if the issue is informational.
2. Write a function that takes `ctx` in a file under `blackbox/checks/`:

   ```python
   def example(ctx):
       response = ctx.client.get("/example")
       if "problem" in response.text:
           ctx.report("example-issue", response.url, "What was seen, in a few lines")
   ```

   For a check that looks at every page, take `page` instead and yield `(issue, evidence, item)`. Wrap it in `each_page(...)` in the next step, and repeats are grouped into one issue:

   ```python
   def example(page):
       if "problem" in page.text:
           yield "example-issue", "What was seen", ""
   ```

3. Add it to `CHECKS` in `blackbox/checks/__init__.py`.
4. Add a test showing that it finds the problem on a badly configured site and stays silent on a good one. `Weak` and `Strict` in `tests/test_core.py` are there for this.

## Rules for checks

- Send requests only through `ctx.client`. It enforces the target scope, the request limit and the Stop button. If you cannot use it, as in the TLS check, contact only `ctx.target.host`.
- Do not change data on the target, guess passwords, or overload it.
- Do not put secret values in evidence. Name the variable or cookie, not its value.
- Confirm what you see. Many sites answer every address with "200 OK", so a status code alone is not evidence.
- Do not score an issue higher than its real impact.

## Before you open a pull request

- Run the tests.
- Remove real target names, scan results, cookies and keys from code, tests and screenshots. Use DVWA, Juice Shop or `example.com`.
- Contributions are licensed under [GPL-3.0](LICENSE).

To report a security flaw in this tool, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
