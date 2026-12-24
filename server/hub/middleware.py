# Badges have their colours in a style attribute, as in exported reports. Pages have no scripts.
POLICY = ("default-src 'none'; img-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; "
          "frame-ancestors 'none'; base-uri 'none'")


def private_pages(get_response):
    """Reports hold text from hostile sites and live passwords: run no scripts, and keep no copies."""
    def respond(request):
        response = get_response(request)
        response.setdefault("Content-Security-Policy", POLICY)
        response["Permissions-Policy"] = "camera=(), geolocation=(), microphone=()"
        response["Cache-Control"] = "no-store"
        return response
    return respond
