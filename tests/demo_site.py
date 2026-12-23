#!/usr/bin/env python3
"""A deliberately insecure website for trying KTScan. Everything in it is fake, and only this computer can open it.

Run: python3 demo_site.py    Then scan http://127.0.0.1:8000 and https://127.0.0.1:8443
"""
import http.server
import ssl
import subprocess
import sys
import tempfile
import threading
import warnings

# Joined at run time so that secret scanners do not mistake these for real leaks.
STRIPE = "sk_" + "live_" + "4kTz9QwXy7LmN2bVc8RpD3sF"
GOOGLE = "AI" + "za" + "SyD3m0K7sQx9ZpLw2Rt5Vb8Nc4Mf6Hj1GuY"
STYLE = """<style>body{font:17px/1.6 sans-serif;margin:0;color:#2b2118}header{background:#7a3e1d;color:#fff;padding:18px 40px}
header a{color:#ffe1c4;margin-right:18px}main{padding:28px 40px;max-width:760px}input{display:block;margin:6px 0 14px;
padding:8px;width:260px}</style>"""
MENU = '<a href="/">Home</a><a href="/menu">Menu</a><a href="/blog">Blog</a><a href="/login">Staff login</a>'
SIGNATURE = "<hr><address>Apache/2.4.49 (Unix) Server at 127.0.0.1</address>"


def page(title, body, head=""):
    return (f'<!DOCTYPE html>\n<html lang="en">\n<head>\n<title>{title} - Corner Bakery</title>\n'
            f'<meta name="generator" content="WordPress 5.8.1">\n{head}\n{STYLE}\n</head>\n<body>\n'
            f"<header><h1>Corner Bakery</h1>{MENU}</header>\n<main><h2>{title}</h2>\n{body}\n</main>\n</body>\n</html>")


PAGES = {
    "/": page("Fresh bread every morning", "<p>Baked by hand since 1987. Come and say hello.</p>",
              '<script src="/static/jquery.min.js"></script>\n<script src="/static/shop.js"></script>\n'
              "<!-- TODO: remove the staging password bakery123 before launch -->"),
    "/menu": page("Menu", '<p>Sourdough, rye and cinnamon buns.</p><img src="http://127.0.0.1:8000/static/bun.png" alt="">',
                  '<script src="https://code.jquery.com/jquery-1.7.0.min.js"></script>'),
    "/blog": page("Blog", "<p>Our oven is back! Thank you for your patience.</p>"),
    "/login": page("Staff login", '<form method="post" action="http://127.0.0.1:8000/session"><label>Name<input name="user">'
                   '</label><label>Password<input name="password" type="password"></label><button>Sign in</button></form>'),
    "/phpinfo.php": "<!DOCTYPE html><title>PHP 5.6.40 - phpinfo()</title><h1>PHP Version 5.6.40</h1><table border=1>"
                    "<tr><td>System</td><td>Linux bakery-web-01</td></tr><tr><td>DB_PASSWORD</td><td>bakery123</td></tr>"
                    "</table>",
    "/static/": "<!DOCTYPE html><title>Index of /static</title><h1>Index of /static</h1><pre>"
                '<a href="jquery.min.js">jquery.min.js</a>\n<a href="shop.js">shop.js</a>\n'
                f'<a href="backup-2026.sql">backup-2026.sql</a></pre>{SIGNATURE}',
}
FILES = {
    "/robots.txt": "User-agent: *\nDisallow: /admin\nDisallow: /old-backups\n",
    "/.git/HEAD": "ref: refs/heads/main\n",
    "/.env": f"APP_ENV=production\nDB_HOST=10.0.0.5\nDB_PASSWORD=bakery123\nSTRIPE_KEY={STRIPE}\n",
    "/static/jquery.min.js": "/*! jQuery v1.7.0 jquery.com | jquery.org/license */\n(function(w){w.demo=true})(window);\n",
    "/static/shop.js": f'// Corner Bakery shop\nconst payments = "{STRIPE}";\nconst maps = "{GOOGLE}";\n',
}
TRACE = ("<h1>Fatal error</h1><pre>Traceback (most recent call last):\n  File \"/var/www/bakery/shop.py\", line 42, in find\n"
         "    db.execute(\"SELECT * FROM products WHERE id = '\" + id + \"'\")\n"
         "sqlite3.OperationalError: unrecognized token: \"'\"\n</pre>")


class Bakery(http.server.BaseHTTPRequestHandler):
    server_version, sys_version = "Apache/2.4.49 (Unix)", ""

    def do_GET(self):
        path, _, query = self.path.partition("?")
        status, kind = 200, "text/html; charset=utf-8"
        if path in PAGES:
            body = PAGES[path]
        elif path in FILES:
            body, kind = FILES[path], "application/javascript" if path.endswith(".js") else "text/plain"
        elif "'" in query or "%27" in query:
            status, body = 500, TRACE
        else:
            status, body = 404, f"<!DOCTYPE html><title>404 Not Found</title><h1>Not Found</h1>{SIGNATURE}"
        secure = isinstance(self.connection, ssl.SSLSocket)
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("X-Powered-By", "PHP/5.6.40")
        self.send_header("Set-Cookie", "session=demo-value; Path=/")
        if path == "/blog":
            self.send_header("Content-Security-Policy", "script-src * 'unsafe-inline' 'unsafe-eval'")
            self.send_header("Strict-Transport-Security", "max-age=300")
        # The two addresses show the two kinds of cross-origin problem.
        if secure:
            self.send_header("Access-Control-Allow-Origin", "*")
        elif self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


def certificate():
    """A self-signed certificate, on a server that still accepts TLS 1.0."""
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "5", "-subj", "/CN=bakery",
                        "-keyout", f"{folder}/key", "-out", f"{folder}/cert"], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"{folder}/cert", f"{folder}/key")
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = ssl.TLSVersion.TLSv1
    return context


if __name__ == "__main__":
    try:
        plain = http.server.ThreadingHTTPServer(("127.0.0.1", 8000), Bakery)
        secure = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), Bakery)
    except OSError as problem:
        sys.exit(f"Could not start: {problem.strerror}. Is the demo already running?")
    secure.socket = certificate().wrap_socket(secure.socket, server_side=True)
    threading.Thread(target=secure.serve_forever, daemon=True).start()
    print("The demo bakery is open. Scan these two addresses in KTScan:\n  http://127.0.0.1:8000\n"
          "  https://127.0.0.1:8443\nPress Ctrl+C to stop.")
    try:
        plain.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
