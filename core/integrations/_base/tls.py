"""Per-integration TLS trust: a private CA scoped to one integration's clients.

``SSL_CERT_FILE`` trusts a CA for the whole process, so an installer-generated
root (a Wazuh indexer ships one) could vouch for every host Vigil calls. A
``ca_cert_path`` on the integration instead builds a context for that
integration's own clients only; every other client keeps the default store.
"""

from __future__ import annotations

import ssl
from typing import Optional, Union

# The form's help for a card's ``ca_cert_path`` field.
CA_CERT_HELP = (
    "PEM trusted for this integration only, in place of the default store: the "
    "private CA that signed the server certificate. A path on the Vigil backend "
    "host; mount it into the container. Leave blank for the default store. "
    "Ignored when SSL verification is off."
)


def tls_verify(
    verify_ssl: bool, ca_cert_path: Optional[str] = None
) -> Union[bool, ssl.SSLContext]:
    """The ``verify=`` value for an integration's httpx client.

    ``verify_ssl=False`` wins over a path. A blank path means the default
    store, which ``SSL_CERT_FILE`` still controls. A path replaces the store
    for this client, trusting only the CAs in that PEM. Call it where the
    client is built, not at service construction, so an unusable file fails
    the request that needs it rather than reading as "not configured".
    """
    if not verify_ssl:
        return False
    if not ca_cert_path:
        return True
    try:
        return ssl.create_default_context(cafile=ca_cert_path)
    except OSError as exc:  # ssl.SSLError is an OSError too
        # ssl reports "No such file or directory" without the path.
        raise OSError(f"CA certificate {ca_cert_path!r} not usable: {exc}") from exc


def tls_client(
    verify_ssl: bool,
    ca_cert_path: Optional[str] = None,
    client_cert_path: Optional[str] = None,
    client_key_path: Optional[str] = None,
) -> Union[bool, ssl.SSLContext]:
    """``tls_verify`` that also presents a client certificate (mTLS), for an
    endpoint that authenticates Vigil by its certificate rather than a token.
    No certificate path: exactly ``tls_verify``. The key may sit in the
    certificate's PEM, so its path is optional."""
    if not client_cert_path:
        return tls_verify(verify_ssl, ca_cert_path)
    verify = tls_verify(verify_ssl, ca_cert_path)
    if isinstance(verify, ssl.SSLContext):
        ctx = verify
    else:
        # httpx's own default store when verifying, so a certificate changes no trust.
        try:
            import certifi

            ctx = ssl.create_default_context(cafile=certifi.where() if verify else None)
        except ImportError:
            ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.load_cert_chain(client_cert_path, client_key_path or None)
    except OSError as exc:
        raise OSError(
            f"client certificate {client_cert_path!r} not usable: {exc}"
        ) from exc
    return ctx
