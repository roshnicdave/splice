import base64
import concurrent.futures
import contextlib
import http.server
import json
import pathlib
import re
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import urllib.request


class HTTP(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        first = self.request.recv(1)
        if first == b"H":
            chunks = []
            while data := self.request.recv(4096):
                chunks.append(data)
            self.request.sendall(b"reply:" + b"".join(chunks))
            return
        self.request.sendall(first)
        while data := self.request.recv(4096):
            self.request.sendall(data)


def wait_for(process, path, pattern):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        text = path.read_text()
        if "DATA RACE" in text:
            raise AssertionError("race detector found a race")
        match = re.search(pattern, text)
        if match:
            return match
        if process.poll() is not None:
            raise AssertionError("CLI exited before becoming ready")
        time.sleep(0.025)
    raise AssertionError("CLI readiness deadline exceeded")


@contextlib.contextmanager
def launch(binary, directory, name, arguments, pattern):
    path = directory / (name + ".log")
    with path.open("w") as output:
        process = subprocess.Popen([str(binary), *arguments], stdout=output, stderr=output)
        try:
            ready = wait_for(process, path, pattern)
            yield process, ready
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise AssertionError(name + " did not shut down")
            if "DATA RACE" in path.read_text():
                raise AssertionError(name + " has a data race")


def changed_invite(invitation, field, value):
    encoded = invitation.split(".", 1)[1]
    data = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    data[field] = value
    return "splice1." + base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def receive_all(connection):
    chunks = []
    while data := connection.recv(65536):
        chunks.append(data)
    return b"".join(chunks)


def receive_exact(connection, size):
    result = b""
    while len(result) < size:
        data = connection.recv(size - len(result))
        if not data:
            raise AssertionError("connection closed before expected response")
        result += data
    return result


def main():
    root = pathlib.Path(__file__).resolve().parents[1]
    checks = []
    with tempfile.TemporaryDirectory(prefix="splice-verify-") as temporary:
        directory = pathlib.Path(temporary)
        binary = directory / "splice"
        subprocess.run(["go", "build", "-race", "-o", str(binary), "./cmd/splice"], cwd=root, check=True)
        with contextlib.ExitStack() as stack:
            origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HTTP)
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            stack.callback(origin.server_close)
            stack.callback(origin.shutdown)
            echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo)
            echo.daemon_threads = True
            threading.Thread(target=echo.serve_forever, daemon=True).start()
            stack.callback(echo.server_close)
            stack.callback(echo.shutdown)
            relay_process, relay_ready = stack.enter_context(launch(binary, directory, "relay", ["relay", "--listen", "127.0.0.1:0"], r"Relay listening on ([^\n]+)\nRelay key: ([a-f0-9]{64})"))
            relay, pin = relay_ready.groups()
            share_flags = ["share", "--relay", relay, "--relay-pin", pin]
            host, host_ready = stack.enter_context(launch(binary, directory, "http-share", [*share_flags, "--expires", "60s", "localhost:" + str(origin.server_port)], r"(splice1\.[A-Za-z0-9_-]+)"))
            invitation = host_ready.group(1)
            _, join_ready = stack.enter_context(launch(binary, directory, "http-join", ["join", "--listen", "127.0.0.1:0", invitation], r"Listening on ([^ ]+) until"))
            local = join_ready.group(1)
            payload = bytes(range(256)) * 4096

            def request(_):
                request = urllib.request.Request("http://" + local + "/echo", data=payload, method="POST")
                with urllib.request.urlopen(request, timeout=10) as response:
                    assert response.status == 200
                    assert response.read() == payload

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
                list(executor.map(request, range(6)))
            checks.append("six concurrent 1 MiB binary HTTP round trips")
            for field, value, expected in [
                ("secret", base64.urlsafe_b64encode(b"x" * 32).decode().rstrip("="), "invitation rejected"),
                ("host_pin", "0" * 64, "peer identity does not match invitation"),
            ]:
                result = subprocess.run([str(binary), "join", changed_invite(invitation, field, value)], capture_output=True, timeout=5)
                assert result.returncode != 0 and expected.encode() in result.stderr
            checks.append("wrong access secret and host identity rejected by CLI")
            echo_host, echo_ready = stack.enter_context(launch(binary, directory, "echo-share", [*share_flags, "--expires", "60s", "localhost:" + str(echo.server_address[1])], r"(splice1\.[A-Za-z0-9_-]+)"))
            _, echo_join = stack.enter_context(launch(binary, directory, "echo-join", ["join", "--listen", "127.0.0.1:0", echo_ready.group(1)], r"Listening on ([^ ]+) until"))
            echo_address, echo_port = echo_join.group(1).rsplit(":", 1)
            with socket.create_connection((echo_address, int(echo_port)), timeout=5) as connection:
                connection.sendall(b"Hrequest")
                connection.shutdown(socket.SHUT_WR)
                assert receive_all(connection) == b"reply:request"
            checks.append("TCP half-close preserves response after request EOF")
            with socket.create_connection((echo_address, int(echo_port)), timeout=5) as connection:
                connection.sendall(b"alive")
                assert receive_exact(connection, 5) == b"alive"
                echo_host.send_signal(signal.SIGINT)
                echo_host.wait(timeout=5)
                assert connection.recv(1) == b""
            checks.append("host Ctrl-C revokes an active connection")
            expiry_host, expiry_ready = stack.enter_context(launch(binary, directory, "expiry-share", [*share_flags, "--expires", "3s", "localhost:" + str(echo.server_address[1])], r"(splice1\.[A-Za-z0-9_-]+)"))
            _, expiry_join = stack.enter_context(launch(binary, directory, "expiry-join", ["join", "--listen", "127.0.0.1:0", expiry_ready.group(1)], r"Listening on ([^ ]+) until"))
            address, port = expiry_join.group(1).rsplit(":", 1)
            with socket.create_connection((address, int(port)), timeout=5) as connection:
                connection.sendall(b"alive")
                assert receive_exact(connection, 5) == b"alive"
                assert connection.recv(1) == b""
            expiry_host.wait(timeout=5)
            assert expiry_host.returncode == 0, (directory / "expiry-share.log").read_text().splitlines()[-1]
            checks.append("expiration terminates an active connection")
            relay_process.send_signal(signal.SIGINT)
            relay_process.wait(timeout=5)
            assert relay_process.returncode == 0
            host.wait(timeout=5)
            checks.append("relay shutdown releases the sharing process")
    print(json.dumps({"result": "pass", "scope": "real CLI processes and TCP/TLS sockets on loopback", "checks": checks}, indent=2))


if __name__ == "__main__":
    main()
