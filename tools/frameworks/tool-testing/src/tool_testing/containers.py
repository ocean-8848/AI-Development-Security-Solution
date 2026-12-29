"""For the tests that run a real container. Without a Docker daemon they are skipped, and the summary says so."""
import os
import shutil
import socket
import subprocess
import tempfile
import threading

import pytest


def _daemon_answers() -> bool:
    try:
        return bool(shutil.which("docker")) and subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except subprocess.SubprocessError:
        return False


def _unix_socket_mounts_work() -> bool:
    """The sandbox relay depends on a host Unix socket remaining connectable in a container."""
    if not _daemon_answers():
        return False
    with tempfile.TemporaryDirectory(prefix="adss-docker-probe-") as directory:
        path = os.path.join(directory, "probe")
        server = socket.socket(socket.AF_UNIX)
        try:
            server.bind(path)
            server.listen(1)
            accepted = threading.Event()

            def accept() -> None:
                try:
                    connection, _ = server.accept()
                    connection.close()
                    accepted.set()
                except OSError:
                    pass

            threading.Thread(target=accept, daemon=True).start()
            result = subprocess.run(
                ["docker", "run", "--rm", "--network", "none", "-v", f"{directory}:/ctl:rw",
                 os.environ.get("ADSS_SANDBOX_IMAGE", "python:3.12-slim"), "python3", "-c",
                 "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/ctl/probe')"],
                capture_output=True,
                timeout=60,
            )
            return result.returncode == 0 and accepted.is_set()
        except (OSError, subprocess.SubprocessError):
            return False
        finally:
            server.close()


def _answers() -> bool:
    return _daemon_answers()


docker = pytest.mark.skipif(not _answers(), reason="needs a Docker daemon")
docker_sandbox = pytest.mark.skipif(not _unix_socket_mounts_work(), reason="needs Docker with working AF_UNIX bind mounts")
