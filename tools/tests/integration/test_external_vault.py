"""K11 external backend behind the credential proxy (K15): with a small HTTPS server, and once with a real Vault and a real sandbox.
The last test is skipped without TEST_VAULT_BINARY, the path of a vault program, or without a Docker daemon."""
import os
import subprocess
import sys
import threading
import time

from credential_management import credential_vault
from execution_isolation import credential_proxy
from tool_testing.containers import docker
from tool_testing.scenes.external_vault import VALUE, fake, nowhere, vault  # noqa: F401  (fake and vault are fixtures)


def test_the_credential_proxy_takes_the_value_from_vault(fake, make, upstream):  # noqa: F811
    credential_vault.link_external("ext/api", "github/bot", "token", [credential_proxy.AUDIENCE])
    px, t = make(secret="vault://ext/api"), make.token()
    assert px("GET", "/api/api/ok", t).status == 200 and upstream.last()[2]["authorization"] == f"Bearer {VALUE}"
    fake.answer, n = (503, {}, {}), len(upstream.seen)
    r = px("GET", "/api/api/ok", t)
    assert r.status == 503 and "密钥" in r.text and len(upstream.seen) == n
    assert nowhere(VALUE)


def test_a_vault_that_hangs_does_not_stop_other_services(fake, make):  # noqa: F811
    credential_vault.link_external("ext/api", "github/bot", "token", [credential_proxy.AUDIENCE])
    px, t = make(secret="vault://ext/api"), make.token()
    fake.delay, answers = 3, []
    ts = [threading.Thread(target=lambda: answers.append(px("GET", "/api/api/ok", t).status)) for _ in range(12)]
    [x.start() for x in ts]
    end = time.time() + 20
    while sum(m == "GET" for m, *_ in fake.seen) < 2 and time.time() < end:  # one read was the registration: now the vault holds a request
        time.sleep(0.01)
    assert px("GET", "/git/acme/docs.git/info/refs?service=git-upload-pack", t).status == 404 and not answers, "the other service waited for the vault"
    [x.join() for x in ts]
    assert answers == [503] * 12


@docker
def test_real_vault_proxy_and_sandbox_together(vault, make, upstream, tmp_path, person):  # noqa: F811
    vault.write("github/bot", {"token": VALUE})
    vault.configure()
    code, out = person("credential-management", "link-external", "ext/api", "--path", "github/bot", "--field", "token", "--agent", credential_proxy.AUDIENCE)
    assert code == 0, out
    make(secret="vault://ext/api").close()
    env = os.environ | {"ADSS_SANDBOX": "docker", "ADSS_CRED_TOKEN": make.token()}
    start = lambda tool, *argv: [sys.executable, "-c", f"from {tool}.cli import main; main()", *argv]
    px = subprocess.Popen(start("execution_isolation", "credential-proxy", "serve", str(tmp_path / "cp.yaml"), "--port", "0"), env=env, stdout=subprocess.PIPE, text=True)
    try:
        port = px.stdout.readline().split("127.0.0.1:")[1].split("/")[0]
        code = f"""
import os, socket, urllib.request
print(urllib.request.urlopen(urllib.request.Request(os.environ['ADSS_CRED_URL'] + '/api/api/ok', headers={{'X-ADSS-Token': os.environ['ADSS_CRED_TOKEN']}})).read())
for host in ('127.0.0.1', '172.17.0.1'):
    try: socket.create_connection((host, {vault.port}), 2); print('VAULT OPEN')
    except OSError: print('closed')
"""
        r = subprocess.run(start("execution_isolation", "sandbox", "run", "--credential-proxy", port, "--", "python3", "-c", code), env=env, capture_output=True, text=True, timeout=90)
        assert r.returncode == 0 and r.stdout.splitlines()[:3] == ["b'{\"ok\": true}'", "closed", "closed"], r.stdout + r.stderr
        assert upstream.last()[2]["authorization"] == f"Bearer {VALUE}" and VALUE not in r.stdout + r.stderr and nowhere(VALUE)
    finally:
        px.terminate()
        px.wait(10)
