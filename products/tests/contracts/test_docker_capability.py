from tool_testing import containers


def test_docker_marker_only_requires_a_daemon(monkeypatch):
    monkeypatch.setattr(containers, "_daemon_answers", lambda: True)
    assert containers._answers()


def test_sandbox_capability_requires_a_daemon(monkeypatch):
    monkeypatch.setattr(containers, "_daemon_answers", lambda: False)
    assert not containers._unix_socket_mounts_work()
