"""People for a test, without the admin whom reviewers.add() asks for."""
from human_approval import reviewers


def seed(pid: str, name: str, role: str, phone: str, passphrase: str, manager: str = "") -> None:
    reviewers._enter(pid, name, role, phone, passphrase, manager)


def somebody(role: str = "security") -> str:
    """A person of this role, for a step that asks who does it."""
    pid = f"some-{role}"
    if not reviewers.active(pid):
        seed(pid, pid, role, "1", "correct horse battery")
    return pid
