from io import BytesIO
from unittest.mock import patch

from util import read_bytes_with_context


def test_match_context_reads_only_the_requested_range() -> None:
    with BytesIO(bytes(range(128))) as file:
        with patch.object(file, "read", wraps=file.read) as read:
            assert read_bytes_with_context(file, 64, 3) == (
                bytes(range(32, 64)),
                bytes(range(64, 67)),
                bytes(range(67, 99)),
            )
            read.assert_called_once_with(67)


def test_match_context_clips_at_both_file_boundaries() -> None:
    with BytesIO(b"abcdefgh") as file:
        assert read_bytes_with_context(file, 0, 3) == (b"", b"abc", b"defgh")
        assert read_bytes_with_context(file, 6, 2) == (b"abcdef", b"gh", b"")
