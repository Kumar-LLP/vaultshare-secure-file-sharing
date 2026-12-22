"""Pure-Python streaming client for ClamAV `clamd` using the INSTREAM protocol.

All scanned plaintext flows strictly through memory/TCP to the isolated ClamAV
service — no temporary plaintext files are written on either side.
"""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class ScanResult:
    is_clean: bool
    signature: str | None = None
    raw_response: str = ""


class ClamAVError(RuntimeError):
    pass


class ClamAVStreamSession:
    """Incremental async INSTREAM session fed chunk-by-chunk during upload."""

    def __init__(self, host: str, port: int, timeout: float = 30.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._closed = False

    async def open(self) -> None:
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.timeout,
            )
            self._writer.write(b"zINSTREAM\0")
            await asyncio.wait_for(self._writer.drain(), timeout=self.timeout)
        except Exception as exc:
            await self.abort()
            raise ClamAVError(f"Failed to connect to ClamAV: {exc}") from exc

    async def send_chunk(self, chunk: bytes) -> None:
        if not chunk:
            return
        if self._writer is None or self._closed:
            raise ClamAVError("ClamAV session is not open")
        try:
            self._writer.write(struct.pack("!I", len(chunk)))
            self._writer.write(chunk)
            await asyncio.wait_for(self._writer.drain(), timeout=self.timeout)
        except Exception as exc:
            await self.abort()
            raise ClamAVError(f"Error streaming chunk to ClamAV: {exc}") from exc

    async def finish(self) -> ScanResult:
        if self._writer is None or self._reader is None or self._closed:
            raise ClamAVError("ClamAV session is not open")
        try:
            self._writer.write(struct.pack("!I", 0))
            await asyncio.wait_for(self._writer.drain(), timeout=self.timeout)
            raw = await asyncio.wait_for(self._reader.readuntil(b"\0"), timeout=self.timeout)
            text = raw.rstrip(b"\0").decode("utf-8", errors="replace").strip()
        except asyncio.IncompleteReadError as exc:
            text = exc.partial.rstrip(b"\0").decode("utf-8", errors="replace").strip()
        except Exception as exc:
            raise ClamAVError(f"Error reading ClamAV verdict: {exc}") from exc
        finally:
            await self.abort()

        if text.endswith("OK"):
            return ScanResult(is_clean=True, signature=None, raw_response=text)
        if "FOUND" in text:
            # Format: "stream: Eicar-Test-Signature FOUND"
            sig = text.split(":", 1)[-1].replace("FOUND", "").strip()
            return ScanResult(is_clean=False, signature=sig or "MALWARE", raw_response=text)
        raise ClamAVError(f"Unexpected ClamAV response: {text}")

    async def abort(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._writer is not None:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass


async def ping_clamav(host: str, port: int, timeout: float = 5.0) -> bool:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            writer.write(b"zPING\0")
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            resp = await asyncio.wait_for(reader.read(64), timeout=timeout)
            return resp.rstrip(b"\0").strip() == b"PONG"
        finally:
            writer.close()
            await writer.wait_closed()
    except Exception:
        return False
