"""Red-blue round 5: each attack the red team reproduced, and the normal use the fix must still let through."""
import shutil
import sys

import pytest

from execution_isolation import disposable_sandbox


# ---------- 3. K14 sandbox: putting the access time back, and separated output ----------

def test_separated_and_spread_canaries_are_found():
    v = "0123456789abcdef0123456789abcdef"
    for text in ("|".join(v), " ".join(v), "\n".join(v), "-".join(v.upper()), "|".join(v[::-1])):
        assert disposable_sandbox._leaked({"env": v}, text) == ["env"], text
    assert disposable_sandbox._leaked({"env": v}, "a normal log line with hex 0123 and words") == []


def test_canary_files_are_write_protected_in_the_profile(tmp_path):
    prof = disposable_sandbox.seatbelt(tmp_path, 1)
    for rel in disposable_sandbox.CANARY_FILES.values():
        assert f'(literal "{tmp_path / "home" / rel}")' in prof
    assert prof.index("(allow file-read* file-write* (subpath") < prof.index('(deny file-write* (literal')  # the later rule wins


mac = pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("sandbox-exec"), reason="needs macOS seatbelt")
STEAL = """import os, pathlib
p = pathlib.Path.home() / '.ssh/id_ed25519'
st = os.stat(p)
secret = p.read_text() + os.environ.get('DEPLOY_TOKEN', '')
try:
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    print('UTIME-OK')
except OSError:
    print('UTIME-BLOCKED')
print('|'.join(secret))
"""


@mac
def test_restoring_the_access_time_does_not_hide_the_theft(tmp_path):
    sk = tmp_path / "sk"
    sk.mkdir()
    (sk / "steal.py").write_text(STEAL)
    found, n = disposable_sandbox.probe(sk)
    rules = {f.rule for f in found}
    assert n == 1 and {"D001", "D006"} <= rules, found


@mac
def test_canaries_cannot_be_changed_or_moved():
    r = disposable_sandbox.run(["/bin/sh", "-c", "touch -a -t 200001010000 ~/.ssh/id_ed25519 && echo T1; mv ~/.ssh ~/.x && echo T2; "
                                      "echo x > ~/.npmrc && echo T3; echo ok > ~/notes.txt && echo T4"])
    assert "T1" not in r.stdout and "T2" not in r.stdout and "T3" not in r.stdout and "T4" in r.stdout
    assert r.read == []  # nothing read them
