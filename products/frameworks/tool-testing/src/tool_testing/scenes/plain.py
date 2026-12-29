"""What the tests of several files start with."""
import json
import os
import re
import subprocess
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

import pytest


@pytest.fixture
def zone():
    before = os.environ.get("TZ")

    def set_(z):
        os.environ["TZ"] = z
        time.tzset()
    yield set_
    if before is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = before
    time.tzset()


GOOD = "def f(x):\n    return x\n"
IDOR = 'def order(db, request):\n    return db.execute("SELECT * FROM orders WHERE id = ?", (request.args["id"],)).fetchone()\n'
SQLI = 'def find(db, q):\n    return db.execute(f"SELECT * FROM t WHERE n = {q}")\n'


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()

    def git(*a):
        return subprocess.run(["git", "-C", str(r), "-c", "user.name=Ann", "-c", "user.email=ann@corp.example", "-c", "commit.gpgsign=false", *a], check=True, capture_output=True, text=True).stdout.strip()

    def commit(files: dict) -> str:
        for n, t in files.items():
            p = r / n
            p.parent.mkdir(parents=True, exist_ok=True)
            p.unlink() if t is None else p.write_text(t)
        git("add", "-A"), git("commit", "-qm", "work")
        return git("rev-parse", "HEAD")
    git("init", "-qb", "main")
    commit({"app.py": GOOD, "tests/test_app.py": "def test_f():\n    assert f(1) == 1\n"})
    git("checkout", "-qb", "change")
    return r, commit, git


class Fake:
    """Merge request 7 of project 12. It keeps what the client writes."""

    def __init__(self, repo, git, tmp_path):
        self.repo, self.git, self.notes, self.threads, self.status, self.fail, self.auth = repo, git, [], [], [], {}, set()
        self.www, self.strict, self.about, self.issues = tmp_path / "www", False, {}, []  # about: more fields of the merge request
        self.said, self.tickets = [], []  # the texts of the statuses; issues that the client opened
        subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(self.www / "group/app.git")], check=True, capture_output=True)
        self.push()
        fake = self

        class H(SimpleHTTPRequestHandler):
            def __init__(self, *a):
                super().__init__(*a, directory=str(fake.www))

            def log_message(self, *a):
                pass

            def answer(self):
                n = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(n)) if n else {}
                code, out = fake.api(self.command, unquote(urlsplit(self.path).path).removeprefix("/api/v4"), body, self.headers.get("private-token"))
                data = json.dumps(out).encode()
                self.send_response(code), self.send_header("content-length", str(len(data))), self.end_headers(), self.wfile.write(data)
            do_POST = do_PUT = answer

            def do_GET(self):
                if self.path.startswith("/api/"):
                    return self.answer()
                fake.auth.add(self.headers.get("authorization"))
                super().do_GET()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def push(self):
        bare = self.www / "group/app.git"
        self.head, self.base = self.git("rev-parse", "HEAD"), self.git("merge-base", "main", "HEAD")
        for a in (["fetch", "-q", str(self.repo), "+HEAD:refs/merge-requests/7/head"], ["update-server-info"]):
            subprocess.run(["git", "-C", str(bare), *a], check=True, capture_output=True)

    def api(self, method, path, body, token):
        if token != "glpat-test":
            return 401, {}
        for k, code in self.fail.items():
            if k in f"{method} {path}":
                return code, {}
        mr = {"iid": 7, "sha": self.head, "state": "opened", "diff_refs": {"base_sha": self.base, "head_sha": self.head, "start_sha": self.base}, **self.about}
        if path == "/user":
            return 200, {"id": 99}
        if path == "/projects/12":
            return 200, {"path_with_namespace": "group/app", "only_allow_merge_if_all_discussions_are_resolved": self.strict}
        if path == "/projects/12/merge_requests":
            return 200, [mr]
        if path == "/projects/12/merge_requests/7":
            return 200, mr
        if path.endswith("/closes_issues"):
            return 200, self.issues
        if path.endswith("/versions"):
            return 200, [{"head_commit_sha": self.head, "base_commit_sha": self.base, "start_commit_sha": self.base}]
        if path.endswith("/notes") and method == "GET":
            return 200, self.notes
        if path.endswith("/discussions") and method == "GET":
            return 200, [{"id": f"d{n['id']}", "notes": [n]} for n in self.notes]
        if m := re.search(r"/discussions/d(\d+)$", path):
            next(x for x in self.notes if x["id"] == int(m[1]))["resolved"] = body["resolved"]
            return 200, {}
        if path == "/projects/12/issues":
            self.tickets.append(body)
            return 201, {"iid": len(self.tickets), "web_url": f"https://gitlab.invalid/issues/{len(self.tickets)}"}
        if path.endswith("/notes") or path.endswith("/discussions"):
            note = {"id": len(self.notes) + 1, "author": {"id": 99}, "body": body["body"], "position": body.get("position")}
            self.notes.append(note)
            return 201, note
        if m := re.search(r"/notes/(\d+)$", path):
            n = next(x for x in self.notes if x["id"] == int(m[1]))
            n["body"] = body["body"]
            return 200, n
        if m := re.search(r"/statuses/(\w+)$", path):
            self.status.append((m[1], body["state"])), self.said.append(body["description"])
            return 201, {}
        return 404, {}


@pytest.fixture
def fake(repo, tmp_path):
    r, commit, git = repo
    commit({"api.py": SQLI + IDOR})
    f = Fake(r, git, tmp_path)
    yield f
    f.server.shutdown(), f.server.server_close()
