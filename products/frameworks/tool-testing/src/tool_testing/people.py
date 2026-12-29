"""People for a test, without the admin whom reviewers.add() asks for. They are logged in already; signed_out() takes that back."""
from human_approval import reviewers


def seed(pid: str, name: str, role: str, phone: str, passphrase: str, manager: str = "") -> None:
    reviewers._enter(pid, name, role, phone, passphrase, manager)
    reviewers._enter_login(pid)
    reviewers._logins[(str(reviewers.home()), pid)] = float("inf")  # a test moves the clock


def somebody(role: str = "security") -> str:
    """A person of this role, for a step that asks who does it."""
    pid = f"some-{role}"
    if not reviewers.active(pid):
        seed(pid, pid, role, "1", "correct horse battery")
    return pid


def signed_out(monkeypatch) -> None:
    """From here on, nobody is logged in in this test, and the operator of fixtures.py is not here either."""
    monkeypatch.setattr(reviewers, "_somebody_here", really_here)
    reviewers.sign_out()


really_here = reviewers._somebody_here
