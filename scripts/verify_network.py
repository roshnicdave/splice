import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import time
import uuid


def docker(*arguments):
    result = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    return result.stdout.strip()


def wait_for(check):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.1)
    raise AssertionError("network verification readiness deadline exceeded")


def logs(container):
    result = subprocess.run(["docker", "logs", container], capture_output=True, text=True, timeout=10)
    result.check_returncode()
    return result.stdout + result.stderr


def main():
    root = pathlib.Path(__file__).resolve().parents[1]
    architecture = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[docker("info", "--format", "{{.Architecture}}")]
    image = "python:3.13-alpine"
    docker("pull", image)
    prefix = "splice-verify-" + uuid.uuid4().hex[:10]
    networks = []
    containers = []
    with tempfile.TemporaryDirectory(prefix="splice-network-") as temporary:
        directory = pathlib.Path(temporary)
        environment = os.environ | {"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": architecture}
        subprocess.run(["go", "build", "-o", str(directory / "splice"), "./cmd/splice"], cwd=root, env=environment, check=True)
        payload = bytes(range(256)) * 4096
        (directory / "payload.bin").write_bytes(payload)
        mount = "type=bind,source=" + str(directory) + ",target=/app,readonly"
        try:
            for suffix in ["host", "guest"]:
                name = prefix + "-" + suffix
                docker("network", "create", "--internal", name)
                networks.append(name)

            def start(name, network, *command):
                full_name = prefix + "-" + name
                docker("run", "-d", "--name", full_name, "--network", network, "--network-alias", name, "--mount", mount, image, *command)
                containers.append(full_name)
                return full_name

            relay = start("relay", networks[0], "/app/splice", "relay", "--listen", ":7443")
            docker("network", "connect", "--alias", "relay", networks[1], relay)
            ready = wait_for(lambda: re.search(r"Relay key: ([a-f0-9]{64})", logs(relay)))
            host = start("host", networks[0], "sh", "-c", 'python3 -m http.server 3000 --bind 0.0.0.0 --directory /app >/tmp/http.log 2>&1 & exec "$@"', "sh", "/app/splice", "share", "--relay", "relay:7443", "--relay-pin", ready.group(1), "--expires", "90s", "localhost:3000")
            invitation = wait_for(lambda: re.search(r"splice1\.[A-Za-z0-9_-]+", logs(host))).group(0)
            origin_probe = 'import socket; s=socket.socket(); s.settimeout(1); print(s.connect_ex(("127.0.0.1",3000))==0); s.close()'
            wait_for(lambda: docker("exec", host, "python3", "-c", origin_probe) == "True")
            guest = start("guest", networks[1], "sleep", "120")
            host_ip = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", host))[networks[0]]["IPAddress"]
            direct_probe = 'import socket\ntry:\n c=socket.create_connection(("' + host_ip + '",3000),timeout=2)\nexcept OSError:\n print("isolated")\nelse:\n c.close()\n raise SystemExit("guest can directly reach host")'
            assert docker("exec", guest, "python3", "-c", direct_probe) == "isolated"
            docker("exec", "-d", guest, "sh", "-c", 'exec "$@" >/tmp/join.log 2>&1', "sh", "/app/splice", "join", "--listen", "localhost:8080", invitation)
            join_log = 'from pathlib import Path; p=Path("/tmp/join.log"); print(p.read_text() if p.exists() else "")'
            wait_for(lambda: "Listening on" in docker("exec", guest, "python3", "-c", join_log))
            fetch = 'import hashlib,urllib.request; print(hashlib.sha256(urllib.request.urlopen("http://127.0.0.1:8080/payload.bin",timeout=5).read()).hexdigest())'
            assert docker("exec", guest, "python3", "-c", fetch) == hashlib.sha256(payload).hexdigest()
            docker("kill", "--signal", "SIGINT", host)
            wait_for(lambda: docker("inspect", "--format", "{{.State.Running}}", host) == "false")
            revoked = 'import http.client,urllib.request\ntry:\n urllib.request.urlopen("http://127.0.0.1:8080/payload.bin",timeout=5)\nexcept (http.client.RemoteDisconnected,ConnectionResetError):\n print("revoked")\nelse:\n raise SystemExit("revoked share still reachable")'
            assert docker("exec", guest, "python3", "-c", revoked) == "revoked"
            assert "share unavailable" in docker("exec", guest, "python3", "-c", join_log)
            print(json.dumps({"result": "pass", "scope": "Linux containers on two isolated Docker bridge networks", "checks": ["guest cannot directly reach host service", "1 MiB HTTP transfer through dual-network TLS relay matches SHA-256", "host shutdown revokes access across networks"]}, indent=2))
        finally:
            for name in reversed(containers):
                subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for name in reversed(networks):
                subprocess.run(["docker", "network", "rm", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
