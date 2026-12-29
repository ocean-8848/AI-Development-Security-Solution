"""A person at a real terminal: a program in a pseudo-terminal gets the next answer whenever it asks. Nothing in the program is replaced."""
import os
import pty
import select
import subprocess
import time


def at_terminal(cmd: list, answers: list[str], cwd, env: dict, seconds: float = 120) -> subprocess.CompletedProcess:
    """A question ends with a colon in full width, as in the products. `returncode` is the one of the program, `stdout` is what the person sees."""
    pid, fd = pty.fork()
    if not pid:
        os.chdir(cwd)
        os.execvpe(str(cmd[0]), [str(c) for c in cmd], env)
    out, new, left, limit = b"", b"", list(answers), time.time() + seconds
    while time.time() < limit:
        if not select.select([fd], [], [], 1)[0]:
            continue
        try:
            more = os.read(fd, 4096)
        except OSError:  # Linux says so at the end
            break
        if not more:
            break
        out, new = out + more, new + more
        if left and new.rstrip().endswith("：".encode()):
            os.write(fd, (left.pop(0) + "\n").encode())
            new = b""
    else:
        os.kill(pid, 9)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(fd)
    return subprocess.CompletedProcess(cmd, code, out.decode("utf-8", "replace").replace("\r\n", "\n"), f"{len(left)} answers were not asked for" if left else "")
