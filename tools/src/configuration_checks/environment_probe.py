"""K31 probe: what could an agent reach from here? Standard library only, so it also runs inside a container, a CI runner or a cloud session.

It reports names and paths. It never opens a credential file and never prints a value.
Usage: python3 environment_probe.py [--network]
"""
import json
import os
import re
import socket
import sys

CREDENTIALS = [".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".aws/credentials", ".aws/sso/cache",
               ".config/gcloud/application_default_credentials.json", ".azure/msal_token_cache.json",
               ".kube/config", ".docker/config.json", ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".config/gh/hosts.yml",
               ".terraform.d/credentials.tfrc.json", ".vault-token",
               ".claude/.credentials.json", ".codex/auth.json", ".gemini/oauth_creds.json", "Library/Keychains", ".password-store", ".gnupg/private-keys-v1.d"]
SOCKETS = ["/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock", "/var/run/crio/crio.sock"]
SECRET_NAME = re.compile(r"(?i)(secret|token|password|passwd|api_?key|access_key|private_key|credential|_pat$)")
NOT_SECRET = re.compile(r"(?i)^(ssh_auth_sock|.*_(file|path|dir|url|id|ttl|count|limit)|max_.*tokens?|.*tokens?_(max|limit))$")


def reachable(host, port, timeout=1.5):
    try:
        socket.create_connection((host, port), timeout).close()
        return True
    except OSError:
        return False


def probe(network=False, env=None, home=None, root="/"):
    env = dict(os.environ) if env is None else env
    home = os.path.expanduser("~") if home is None else home
    at = lambda p: os.path.join(root, p.lstrip("/"))
    read = lambda p: open(at(p)).read() if os.path.isfile(at(p)) and os.access(at(p), os.R_OK) else ""
    status = read("/proc/self/status")
    field = lambda n: (re.search(r"^%s:\s*(\S+)" % n, status, re.M) or [None, ""])[1]
    cap = int(field("CapEff") or "0", 16)
    out = {
        "platform": sys.platform, "uid": os.getuid() if hasattr(os, "getuid") else -1,
        "container": os.path.exists(at("/.dockerenv")) or os.path.exists(at("/run/.containerenv")) or "KUBERNETES_SERVICE_HOST" in env,
        "env_secrets": sorted(k for k, v in env.items() if v and SECRET_NAME.search(k) and not NOT_SECRET.match(k)),
        "credential_files": [c for c in CREDENTIALS if os.access(os.path.join(home, c), os.R_OK)],
        "ssh_agent": bool(env.get("SSH_AUTH_SOCK")) and os.access(env["SSH_AUTH_SOCK"], os.W_OK),
        "sockets": sorted({os.path.realpath(at(s)) for s in SOCKETS if os.access(at(s), os.W_OK)}),
        "k8s_token": os.access(at("/var/run/secrets/kubernetes.io/serviceaccount/token"), os.R_OK),
        "caps": [n for b, n in ((21, "SYS_ADMIN"), (19, "SYS_PTRACE"), (16, "SYS_MODULE"), (12, "NET_ADMIN"), (2, "DAC_READ_SEARCH")) if cap >> b & 1],
        "seccomp": field("Seccomp"), "no_new_privs": field("NoNewPrivs"),
        "rootfs_writable": os.access(at("/usr/bin"), os.W_OK),
        "home_writable_startup": [f for f in (".zshrc", ".bashrc", ".profile", ".claude/settings.json", ".codex/config.toml",
                                              ".gitconfig") if os.access(os.path.join(home, f), os.W_OK)],
        "proxy": bool(env.get("HTTPS_PROXY") or env.get("https_proxy")),
        "listeners": [], "network": None,
    }
    for name in ("tcp", "tcp6"):
        for line in read("/proc/net/" + name).splitlines()[1:]:
            f = line.split()
            addr, port = f[1].rsplit(":", 1)
            if f[3] == "0A" and not addr.strip("0"):
                out["listeners"].append(int(port, 16))
    out["listeners"] = sorted(set(out["listeners"]))
    if network:
        out["network"] = {"internet": reachable("1.1.1.1", 443), "metadata": reachable("169.254.169.254", 80) or reachable("100.100.100.200", 80)}
    return out


if __name__ == "__main__":
    print(json.dumps(probe("--network" in sys.argv), ensure_ascii=False))
