import json
import time
import zmq  # type: ignore
import logging
from typing import Dict, Any, List, Optional


Json = Dict[str, Any]


def escape(string: str) -> str:
    """Quote and escape a string for use as an ursadb string literal.

    Ursadb only accepts printable ASCII (0x20-0x7e) inside a string literal,
    everything else must be escaped. Backslashes start an escape sequence, so
    they must be escaped too, otherwise a path like "a\\x2db" is silently read
    as "a-b". Non-ASCII bytes (for example UTF-8 file names) are written as
    \\xNN, so ursadb gets the original bytes back. Strings that came from the
    filesystem with undecodable bytes (surrogateescape) are handled as well.
    """
    out = []
    for byte in string.encode("utf-8", errors="surrogateescape"):
        if byte == ord("\\"):
            out.append("\\\\")
        elif byte == ord('"'):
            out.append('\\"')
        elif 0x20 <= byte <= 0x7E:
            out.append(chr(byte))
        else:
            out.append("\\x" + format(byte, "02x"))
    return '"' + "".join(out) + '"'


class PopResult:
    def __init__(
        self,
        was_locked: bool,
        files: List[str],
        iterator_pos: int,
        total_files: int,
    ) -> None:
        self.was_locked = was_locked
        self.files = files
        self.iterator_pos = iterator_pos
        self.total_files = total_files

    @property
    def iterator_empty(self) -> bool:
        """Is it safe to remove the iterator after this operation?"""
        if self.was_locked:
            return False
        return self.iterator_pos >= self.total_files

    def __str__(self) -> str:
        """Pretty-print iterator showing all important information."""
        tag = "[locked] " if self.was_locked else ""
        pos = f"{self.iterator_pos}/{self.total_files}"
        return f"iterator {tag}with {len(self.files)} files ({pos})"


class UrsaDb:
    def __init__(self, backend: str) -> None:
        self.backend = backend

    def __execute(self, command: str, recv_timeout: int = 2000) -> Json:
        logging.debug("Ursadb command: %s", command)
        context = zmq.Context()
        socket = context.socket(zmq.REQ)
        try:
            socket.setsockopt(zmq.LINGER, 0)
            socket.setsockopt(zmq.RCVTIMEO, recv_timeout)
            socket.connect(self.backend)
            socket.send_string(command)
            return json.loads(socket.recv_string())
        finally:
            socket.close()

    def query(
        self,
        query: str,
        taints: List[str] | None = None,
        dataset: Optional[str] = None,
    ) -> Json:
        command = "select "
        if taints:
            taints_str = '", "'.join(taints)
            taints_whole_str = f'["{taints_str}"]'
            command += f"with taints {taints_whole_str} "
        if dataset:
            command += f'with datasets ["{dataset}"] '
        command += f"into iterator {query};"

        start = time.perf_counter()
        res = self.__execute(command, recv_timeout=-1)
        end = time.perf_counter()

        if "error" in res:
            error = res.get("error", {}).get("message", "(no message)")
            return {"error": f"ursadb failed: {error}"}

        return {
            "time": (end - start),
            "iterator": res["result"]["iterator"],
            "file_count": res["result"]["file_count"],
        }

    def pop(self, iterator: str, count: int) -> PopResult:
        res = self.__execute(f'iterator "{iterator}" pop {count};', -1)

        if "error" in res:
            if res["error"].get("retry", False):
                # iterator locked, try again in a sec
                return PopResult(True, [], 0, 0)
            # return empty file set - this will clear the job from the db!
            return PopResult(False, [], 0, 0)

        res = res["result"]
        iterator_pos = res["iterator_position"]
        total_files = res["total_files"]
        return PopResult(False, res["files"], iterator_pos, total_files)

    def status(self) -> Json:
        return self.__execute("status;")

    def topology(self) -> Json:
        result = self.__execute("topology;")

        if "error" in result:
            raise RuntimeError(result["error"])

        return result["result"]

    def datasets(self) -> Json:
        return self.topology()["datasets"]

    def execute_command(self, command: str) -> Json:
        return self.__execute(command, -1)

    def index(
        self,
        paths: list[str],
        *,
        index_types: list[str],
        tags: list[str] = [],
        verify_duplicates=True,
    ):
        quoted_paths = [escape(path) for path in paths]

        file_list = " ".join(quoted_paths)
        with_specifier = "with [" + ", ".join(index_types) + "]"
        tags_specifier = (
            "with taints [" + ", ".join(escape(t) for t in tags) + "]"
        )
        nocheck = "" if verify_duplicates else " nocheck"

        command = " ".join(
            [
                "index",
                file_list,
                with_specifier,
                tags_specifier,
                nocheck,
            ]
        )
        self.execute_command(command + ";")
