"""Unit-tests for the ursadb library."""

import sys
import pytest  # type: ignore
import json
import zmq  # type: ignore
import threading
from typing import Dict, Any

sys.path = [".."] + sys.path
from lib.ursadb import UrsaDb, escape  # noqa


class UrsadbTestContext:
    def __init__(self, socket: zmq.Socket, ursadb: UrsaDb):
        self.socket = socket
        self.ursadb = ursadb

    def expect(self, request: str, response: Dict[str, Any]):
        def server_side():
            assert self.socket.recv_string() == request
            self.socket.send_string(json.dumps(response))

        threading.Thread(target=server_side).start()


@pytest.fixture(scope="session", autouse=True)
def db_context(request):
    IPC = "ipc:///tmp/ursadb-test"
    context = zmq.Context()
    socket = context.socket(zmq.REP)
    socket.bind(IPC)
    return UrsadbTestContext(socket, UrsaDb(IPC))


def test_successful_iterator_pop(db_context: UrsadbTestContext):
    db_context.expect(
        'iterator "iter_id" pop 3;',
        {
            "result": {
                "files": ["hmm", "xyz", "www"],
                "iterator_position": 3,
                "total_files": 100,
            }
        },
    )

    result = db_context.ursadb.pop("iter_id", 3)
    assert not result.iterator_empty
    assert result.files == ["hmm", "xyz", "www"]
    assert not result.was_locked


def test_incomplete_iterator_pop(db_context: UrsadbTestContext):
    db_context.expect(
        'iterator "iter_id" pop 3;',
        {
            "result": {
                "files": ["hmm"],
                "iterator_position": 3,
                "total_files": 100,
            }
        },
    )

    result = db_context.ursadb.pop("iter_id", 3)
    assert not result.iterator_empty
    assert result.files == ["hmm"]
    assert not result.was_locked


def test_iterator_pop_error(db_context: UrsadbTestContext):
    db_context.expect(
        'iterator "iter_id" pop 3;',
        {"error": {"message": "something didn't work"}},
    )

    result = db_context.ursadb.pop("iter_id", 3)
    assert result.iterator_empty
    assert result.files == []
    assert not result.was_locked


def test_locked_iterator(db_context: UrsadbTestContext):
    db_context.expect(
        'iterator "iter_id" pop 3;',
        {"error": {"message": "something didn't work", "retry": True}},
    )

    result = db_context.ursadb.pop("iter_id", 3)
    assert not result.iterator_empty
    assert result.files == []
    assert result.was_locked


@pytest.mark.parametrize(
    "raw,escaped",
    [
        ("/samples/plain.exe", '"/samples/plain.exe"'),
        ('/samples/a"b', '"/samples/a\\"b"'),
        # A literal backslash must not start an escape sequence in ursadb.
        (
            "/lib/systemd/system-systemd\\x2dcryptsetup.slice",
            '"/lib/systemd/system-systemd\\\\x2dcryptsetup.slice"',
        ),
        # Ursadb only accepts printable ASCII, the rest is hex-escaped.
        ("/samples/Müller.dll", '"/samples/M\\xc3\\xbcller.dll"'),
        ("/samples/日本.txt", '"/samples/\\xe6\\x97\\xa5\\xe6\\x9c\\xac.txt"'),
        ("/samples/tab\there", '"/samples/tab\\x09here"'),
        # Undecodable bytes from the filesystem (surrogateescape).
        ("/samples/bad\udcff.bin", '"/samples/bad\\xff.bin"'),
    ],
)
def test_escape(raw: str, escaped: str):
    assert escape(raw) == escaped


def test_index_escapes_paths(db_context: UrsadbTestContext):
    db_context.expect(
        'index "/samples/M\\xc3\\xbcller.dll" "/samples/a\\\\b" '
        'with [gram3] with taints ["t\\"ag"]  nocheck;',
        {"result": {"status": "ok"}},
    )

    db_context.ursadb.index(
        ["/samples/Müller.dll", "/samples/a\\b"],
        index_types=["gram3"],
        tags=['t"ag'],
        verify_duplicates=False,
    )
