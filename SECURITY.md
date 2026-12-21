# Security policy

This policy covers flaws in Black Box Testing Tool itself. If the tool found a flaw in a website, report it to that website's owner, not here.

## Report a flaw

Please do not describe the flaw in a public issue.

1. Open the repository's [Security tab](https://github.com/Saheththiyan/black-box-testing-tool/security) and choose **Report a vulnerability**.
2. If that button is not there, open an issue that says only that you have a security report and need a private way to send it.

Include the version or commit, the steps to reproduce it, and what an attacker could do. Remove any real target names, cookies and scan data.

## What matters most

- A scanned website running code on the tester's computer, in the app or in an exported report
- Requests from the Python checks going to a host other than the target
- Pasted cookies or login headers being saved, logged, exported or sent to another host
- The target's address being sent to the version lookup services

## Supported versions

Only the latest code on the `main` branch gets security fixes.
