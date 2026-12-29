"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
from execution_isolation import disposable_sandbox


# ---------- K14 ----------

def test_aud08_the_container_gets_its_own_folder_and_nothing_else_of_the_host(tmp_path):
    a = disposable_sandbox.docker_args(tmp_path, 1, "n", {"HOME": "/box/home"})
    take = lambda *names: [a[i + 1] for i, x in enumerate(a) if x in names]
    assert take("-v", "--volume", "--mount") == [f"{tmp_path}:/box:rw"] and take("--network", "--net") == ["none"] and take("-e", "--env") == ["HOME=/box/home"]
    assert not {"--privileged", "--cap-add", "--device", "--pid", "--ipc", "--env-file", "--add-host"} & {x.partition("=")[0] for x in a}
