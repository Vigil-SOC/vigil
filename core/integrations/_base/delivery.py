"""What a send tool's transport error says about whether the message went out."""

import httpx


def unsent(exc: Exception, service: str) -> dict:
    """``{error, delivery}`` for a send that raised. ``failed``: it never went out;
    ``unknown``: it may have. The reason is fixed words: an httpx message can
    carry the request URL, and a webhook address is a credential."""
    if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
        return {"error": f"Vigil could not connect to {service}", "delivery": "failed"}
    if isinstance(exc, (httpx.InvalidURL, httpx.UnsupportedProtocol)):
        return {
            "error": f"the saved {service} address is not valid",
            "delivery": "failed",
        }
    if isinstance(exc, httpx.TimeoutException):
        return {"error": f"{service} did not answer in time", "delivery": "unknown"}
    if isinstance(exc, httpx.TransportError):
        return {
            "error": f"the connection to {service} was lost",
            "delivery": "unknown",
        }
    return {
        "error": f"unexpected error sending to {service} ({type(exc).__name__})",
        "delivery": "unknown",
    }
