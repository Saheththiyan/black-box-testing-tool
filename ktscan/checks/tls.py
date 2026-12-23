import socket
import ssl
import time
import warnings

from ..net import OutOfScope


def _handshake(ctx, context):
    if ctx.client.stop.is_set():
        return None
    with socket.create_connection((ctx.target.host, ctx.target.port), timeout=8) as sock:
        with context.wrap_socket(sock, server_hostname=ctx.target.host) as tls:
            return tls.getpeercert()


def encryption(ctx):
    if ctx.target.scheme == "http":
        final = ctx.home.url
        location = ctx.home.headers.get("Location", "")
        if final.startswith("http:") and not location.startswith("https:"):
            ctx.report("no-https", ctx.target.origin + "/", f"{ctx.target.url} is served over plain HTTP.")
        else:
            ctx.log("HTTP redirects to HTTPS. Scan the https:// address to check its certificate.")
        return

    try:
        certificate = _handshake(ctx, ssl.create_default_context())
        if certificate:
            days = int((ssl.cert_time_to_seconds(certificate["notAfter"]) - time.time()) // 86400)
            ctx.log(f"Certificate is valid for {days} more days.")
            if days < 21:
                ctx.report("cert-expiring", ctx.target.origin + "/", f"Expires on {certificate['notAfter']}.")
    except ssl.SSLCertVerificationError as error:
        ctx.report("cert-invalid", ctx.target.origin + "/", error.verify_message)

    for name, version in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                context.minimum_version = context.maximum_version = version
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
            _handshake(ctx, context)
        except (ssl.SSLError, OSError, ValueError) as error:
            reason = getattr(error, "reason", "") or ""
            if "NO_PROTOCOLS_AVAILABLE" in reason or isinstance(error, ValueError):
                ctx.gap(f"{name} could not be tested: this machine's OpenSSL does not support it.")
            continue
        ctx.report("tls-old", ctx.target.origin + "/", f"The server completed a {name} handshake.", param=name)

    if ctx.target.port == 443:
        try:
            response = ctx.client.get(f"http://{ctx.target.netloc}/", login=False, redirects=0)
        except (OSError, OutOfScope):
            return ctx.log("Port 80 does not answer, so there is no HTTP version to redirect.")
        if not response.headers.get("Location", "").startswith("https:") and response.status_code < 400:
            ctx.report("http-no-redirect", ctx.target.origin + "/",
                       f"http://{ctx.target.netloc}/ answered {response.status_code} without redirecting to HTTPS.")
