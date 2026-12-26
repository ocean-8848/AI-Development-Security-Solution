"""For the tests that run a real container. Without a Docker daemon they are skipped, and the summary says so."""
import shutil
import subprocess

import pytest


def _answers() -> bool:
    try:
        return bool(shutil.which("docker")) and subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except subprocess.SubprocessError:
        return False


docker = pytest.mark.skipif(not _answers(), reason="needs a Docker daemon")
