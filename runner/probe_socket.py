import argparse
import json
import os
import signal
import socket
import struct
from pathlib import Path
from socketserver import StreamRequestHandler, ThreadingMixIn, UnixStreamServer

from app.incident_store import Evidence
from runner.read_tools import ReadOnlyRunner

REQUEST_LIMIT = 512
RESPONSE_LIMIT = 16384


class ProbeClient:
    def __init__(self, path, timeout):
        self.path = path
        self.timeout = timeout

    def run(self, probe_id):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(self.timeout)
            connection.connect(str(self.path))
            connection.sendall(json.dumps({"probe_id": probe_id}).encode() + b"\n")
            with connection.makefile("rb") as stream:
                line = stream.readline(RESPONSE_LIMIT + 1)
        if not line.endswith(b"\n") or len(line) > RESPONSE_LIMIT:
            raise ValueError("Invalid probe response frame")
        response = json.loads(line)
        if not isinstance(response, dict) or set(response) != {"result"}:
            raise ValueError("Probe request rejected")
        return Evidence.from_record(response["result"])


class ProbeHandler(StreamRequestHandler):
    timeout = 3

    def handle(self):
        try:
            credentials = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, uid, _ = struct.unpack("3i", credentials)
            if uid not in self.server.allowed_uids:
                raise ValueError("Unexpected probe peer UID")
            line = self.rfile.readline(REQUEST_LIMIT + 1)
            if not line.endswith(b"\n") or len(line) > REQUEST_LIMIT:
                raise ValueError("Invalid request frame")
            request = json.loads(line)
            if (not isinstance(request, dict) or set(request) != {"probe_id"}
                    or not isinstance(request["probe_id"], str)):
                raise ValueError("Expected only one probe ID")
            response = {"result": self.server.runner.run(request["probe_id"]).record()}
        except (TimeoutError, ValueError):
            response = {"error": "invalid_probe_request"}
        try:
            self.wfile.write(json.dumps(response).encode() + b"\n")
        except (BrokenPipeError, ConnectionResetError):
            return


class ProbeServer(ThreadingMixIn, UnixStreamServer):
    request_queue_size = 32

    def __init__(self, path, runner, allowed_uids=None, socket_gid=None):
        self.runner = runner
        self.allowed_uids = {os.getuid()} if allowed_uids is None else frozenset(allowed_uids)
        mask = os.umask(0o177)
        try:
            super().__init__(str(path), ProbeHandler)
        finally:
            os.umask(mask)
        try:
            if socket_gid is not None:
                os.chown(path, -1, socket_gid)
                os.chmod(path, 0o660)
        except OSError:
            self.server_close()
            path.unlink(missing_ok=True)
            raise


def stop_server(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description="Serve allowlisted host probes over a local Unix socket.")
    parser.add_argument("--lab", required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--client-uid", type=int, action="append")
    parser.add_argument("--socket-gid", type=int)
    args = parser.parse_args()
    path = args.socket.resolve()
    with ProbeServer(path, ReadOnlyRunner(args.lab), args.client_uid, args.socket_gid) as server:
        signal.signal(signal.SIGTERM, stop_server)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
