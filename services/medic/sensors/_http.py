"""Bounded HTTP reads and connection errors shared by Medic sensors."""

import socket
import ssl

import httpx

from services.medic.sensors.base import ReadError


def _cause(exc: BaseException, kind: type[BaseException]) -> bool:
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, kind):
            return True
        seen = seen.__cause__ or seen.__context__
    return False


class TooLarge(Exception):
    pass


async def read_capped(response: httpx.Response, cap: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_bytes():
        size += len(chunk)
        if size > cap:
            raise TooLarge
        chunks.append(chunk)
    return b"".join(chunks)


def connect_error(exc: httpx.ConnectError) -> ReadError:
    if _cause(exc, ConnectionRefusedError):
        return ReadError("refused")
    if _cause(exc, socket.gaierror):
        return ReadError("dns")
    if _cause(exc, ssl.SSLError):
        return ReadError("tls")
    return ReadError("other", detail=type(exc).__name__)
