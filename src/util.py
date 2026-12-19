import logging
import hashlib
from typing import Any, BinaryIO, Dict


LOG_FORMAT = "[%(asctime)s][%(levelname)s] %(message)s"
LOG_DATEFMT = "%Y-%m-%d %H:%M:%S"


def setup_logging(level=logging.INFO) -> None:
    logging.basicConfig(level=level, format=LOG_FORMAT, datefmt=LOG_DATEFMT)


def mquery_version() -> str:
    return "1.6.0"


def make_sha256_tag(filename: str) -> Dict[str, Any]:
    sha256_hash = hashlib.sha256()
    with open(filename, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return {"display_text": sha256_hash.hexdigest(), "hidden": True}


def read_bytes_with_context(
    file: BinaryIO, offset: int, length: int, context: int = 32
) -> tuple[bytes, bytes, bytes]:
    """Return the matching bytes and up to `context` bytes on each side."""
    start = max(0, offset - context)
    match_start = offset - start
    match_end = match_start + length
    file.seek(start)
    data = file.read(match_end + context)
    return data[:match_start], data[match_start:match_end], data[match_end:]
