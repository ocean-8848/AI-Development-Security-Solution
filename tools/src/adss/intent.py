"""K08 intent: turn a tool call into action, target and stage, then compare it with the company norms. No model is used here.

A norm says what is allowed. A target that is not on its list is a deviation, so a new hosting site needs no new rule.
"""
from __future__ import annotations

import json
import re
import shlex
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path

import yaml

from .guard import redact_sensitive
from .hook import _SEPARATORS, _SHELLS, _inline_code
from .models import printable

ACTIONS = ("deploy", "upload")  # upload: files go to an object storage. An `aws` command that makes them public is a deployment
STAGES = ("discuss", "prepare", "execute")
VERDICTS = ("allow", "warn", "block")

# name in text or command -> (site, hosts it serves results from or takes deployments at)
PLATFORMS = {
    "vercel": ("vercel.com", ("vercel.com", "vercel.app", "now.sh")),
    "netlify": ("netlify.com", ("netlify.com", "netlify.app")),
    "cloudflare": ("cloudflare.com", ("cloudflare.com", "pages.dev", "workers.dev")),
    "fly.io": ("fly.io", ("fly.io", "fly.dev", "machines.dev")),
    "railway": ("railway.app", ("railway.app", "railway.com")),
    "heroku": ("heroku.com", ("heroku.com", "herokuapp.com")),
    "firebase": ("firebase.google.com", ("firebase.google.com", "web.app", "firebaseapp.com", "firebasehosting.googleapis.com")),
    "render": ("render.com", ("render.com", "onrender.com")),
    "surge": ("surge.sh", ("surge.sh",)),
    "github pages": ("pages.github.com", ("github.io",)),
    "ngrok": ("ngrok.com", ("ngrok.com", "ngrok.io", "ngrok.app", "ngrok-free.app")),
    "digitalocean": ("digitalocean.com", ("digitalocean.com", "ondigitalocean.app")),
    "azure static web apps": ("azure.com", ("azure.com", "azurestaticapps.net", "azurewebsites.net")),
    "cloud run": ("cloud.google.com", ("cloud.google.com", "run.googleapis.com", "run.app", "appspot.com")),
    "supabase": ("supabase.com", ("supabase.com", "supabase.co")),
    "expo": ("expo.dev", ("expo.dev",)),
    "modal": ("modal.com", ("modal.com", "modal.run")),
    "deno deploy": ("deno.com", ("deno.com", "deno.dev", "deno.net")),
    "hugging face": ("huggingface.co", ("huggingface.co", "hf.space")),
    "edgeone": ("edgeone.ai", ("edgeone.ai", "edgeone.app")),
    "localtunnel": ("loca.lt", ("loca.lt", "localtunnel.me")),
    "localhost.run": ("localhost.run", ("localhost.run", "lhr.life")),
    "tailscale funnel": ("tailscale.com", ("tailscale.com",)),
    "zeabur": ("zeabur.com", ("zeabur.com", "zeabur.app")),
    "koyeb": ("koyeb.com", ("koyeb.com", "koyeb.app")),
    "aliyun": ("aliyun.com", ("aliyun.com", "aliyuncs.com", "fcapp.run")),
    "tencent cloud": ("tencentcloud.com", ("tencentcloud.com", "tcb.qcloud.la", "tcloudbaseapp.com")),
}
_FILES = {"vercel.json": "vercel", "netlify.toml": "netlify", "wrangler.toml": "cloudflare", "wrangler.json": "cloudflare", "wrangler.jsonc": "cloudflare",
          "fly.toml": "fly.io", "railway.json": "railway", "railway.toml": "railway", "firebase.json": "firebase", "render.yaml": "render"}
# command -> (platform, words that deploy, what a call without a word does)
_CLI = {
    "vercel": ("vercel", {"deploy", "redeploy", "promote"}, "execute"), "vc": ("vercel", {"deploy", "redeploy", "promote"}, "execute"),
    "netlify": ("netlify", {"deploy"}, None), "netlify-cli": ("netlify", {"deploy"}, None), "ntl": ("netlify", {"deploy"}, None),
    "wrangler": ("cloudflare", {"deploy", "publish"}, None), "cloudflared": ("cloudflare", {"tunnel"}, None),
    "fly": ("fly.io", {"deploy", "launch"}, None), "flyctl": ("fly.io", {"deploy", "launch"}, None),
    "railway": ("railway", {"up", "deploy", "redeploy"}, None), "firebase": ("firebase", {"deploy"}, None),
    "surge": ("surge", set(), "execute"), "gh-pages": ("github pages", set(), "execute"), "ngrok": ("ngrok", {"http", "tcp", "tls", "start"}, None),
    "swa": ("azure static web apps", {"deploy"}, None), "deno": ("deno deploy", {"deploy"}, None), "deployctl": ("deno deploy", {"deploy"}, None), "modal": ("modal", {"deploy", "serve"}, None),
    "supabase": ("supabase", {"deploy"}, None), "eas": ("expo", {"update", "submit", "deploy"}, None), "localtunnel": ("localtunnel", set(), "execute"), "lt": ("localtunnel", set(), "execute"),
    "tailscale": ("tailscale funnel", {"funnel"}, None), "edgeone": ("edgeone", {"deploy"}, None), "zeabur": ("zeabur", {"deploy"}, None), "koyeb": ("koyeb", {"deploy", "create"}, None),
    "s": ("aliyun", {"deploy"}, None), "tcb": ("tencent cloud", {"deploy"}, None), "cloudbase": ("tencent cloud", {"deploy"}, None),
}
# packages and images whose name is not that of their command
_ALIAS = {"@railway/cli": "railway", "@azure/static-web-apps-cli": "swa", "@cloudflare/wrangler": "wrangler", "eas-cli": "eas", "firebase-tools": "firebase", "@zeabur/cli": "zeabur",
          "@cloudbase/cli": "tcb", "@serverless-devs/s": "s", "flyio/flyctl": "flyctl", "cloudflare/cloudflared": "cloudflared", "ngrok/ngrok": "ngrok", "amazon/aws-cli": "aws",
          "google/cloud-sdk": "gcloud", "mcr.microsoft.com/azure-cli": "az", "aws-cdk": "cdk"}
_ANY_WORD = {"surge", "gh-pages", "localtunnel", "lt"}  # every word is a folder or a name: the call always publishes
_SETUP = {"login", "link", "init", "env", "secrets", "auth", "create"}  # these connect a project to the site, they do not publish
_VERCEL_OTHER = set("""alias api bisect blob build cache certs contract curl dev dns domains edge-config env flags git guidance help httpstat init inspect install integration integration-resource
 link list ls login logout logs mcp microfrontends open project projects pull remove rm rollback routes sandbox skills switch target targets teams telemetry upgrade usage webhooks whoami""".split())
_HARMLESS = {"--help", "-h", "--version", "--dry-run", "--dry", "--dry-run=client", "--dry-run=server"}
_TEXT_OPTIONS = {"-m", "--message", "--meta", "--name", "--title", "--description", "--notes"}  # what follows is free text, whatever it looks like
_CLOUD = [("gcloud", {("run", "deploy"), ("app", "deploy"), ("functions", "deploy")}, "cloud.google.com"),
          ("az", {("webapp", "up"), ("webapp", "deploy"), ("containerapp", "up")}, "azure.com"),
          ("doctl", {("apps", "create-deployment"), ("apps", "create")}, "digitalocean.com"), ("render", {("deploys", "create")}, "render.com"),
          ("aws", {("lambda", "update-function-code"), ("deploy", "create-deployment"), ("amplify", "start-deployment")}, "aws.amazon.com")]
_AWS = {"serverless", "sls", "eb", "cdk", "sam", "sst"}  # tools that publish to a public cloud with one word
_KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "time"}  # a command can follow each of these
_MAKE = {"make", "gmake", "just"}
_INTERPRETERS = {"python", "python3", "py", "node", "tsx", "ts-node", "deno", "uv", "ruby", "php", "perl", "source", "."}
_RUNNERS = {"npx", "bunx", "pnpx", "uvx"}
_PACKAGERS = ("npm", "pnpm", "yarn", "bun")
# A program that starts the command after it: its options that take a value, and how many words of its own come first.
_WRAPPERS = {
    "sudo": ("-u -g -h -p -C -D -R -T -r -t -U --user --group --host --prompt --chdir --chroot --role --type --other-user", 0), "doas": ("-u -C", 0), "env": ("-u -C --unset --chdir", 0),
    "timeout": ("-s -k --signal --kill-after", 1), "gtimeout": ("-s -k --signal --kill-after", 1), "nice": ("-n --adjustment", 0), "ionice": ("-c -n -p", 0), "stdbuf": ("-i -o -e", 0),
    "xargs": ("-I -n -P -L -d -s -E -a", 0), "time": ("-f -o --format --output", 0), "exec": ("-a", 0), "caffeinate": ("-t -w", 0), "command": ("", 0), "builtin": ("", 0), "nohup": ("", 0),
    "setsid": ("", 0), "coproc": ("", 0), "unbuffer": ("", 0), "watch": ("-n --interval", 0), "xvfb-run": ("-s -n -f -e -p -w --server-args --server-num", 0), "flock": ("-w -E --timeout", 1),
    "taskset": ("", 1), "chroot": ("", 1), "faketime": ("", 1), "strace": ("-o -e -p -s", 0), "cross-env": ("", 0), "dotenv": ("-e -f -c -v -p", 0), "sshpass": ("-p -f", 0), "corepack": ("", 0), "busybox": ("", 0),
    "parallel": ("-j -a -N --jobs --colsep", 0)}
# A program that starts a command after a word such as `run`: the words, and how many words of its own come between.
_VIA = {**{n: ({"run"}, 0) for n in ("doppler", "op", "infisical", "poetry", "pipenv", "pipx", "pdm", "rye", "hatch", "conda", "mamba", "micromamba", "pixi", "volta", "dotenvx", "uv")},
        **{n: ({"exec", "x"}, 0) for n in ("bundle", "mise", "asdf", "rbenv", "lerna")}, **{n: ({"exec"}, 1) for n in ("direnv", "nvm", "aws-vault", "chamber", "kubectl")}}
_VIA_VALUES = {"-p", "--project", "-c", "--config", "-n", "--name", "-e", "--env", "--env-file", "--with", "--python", "--extra", "--group", "--directory", "--prefix", "-a", "--account", "-s", "--container",
               "--namespace"}
_VALUE_OPTIONS = {"--cwd", "--scope", "-S", "--token", "-t", "--name", "-n", "--config", "-c", "-e", "--env", "--local-config", "-A", "--site", "-s", "--dir", "-d",
                  "--project", "-P", "--filter", "-F", "-C", "-p", "--package", "--prefix", "-w", "--workspace", "--profile", "--directory", *_TEXT_OPTIONS}
_DEPLOY_WORD = re.compile(r"部署|发布|上线|托管|\bdeploy|\bpublish|\bhost(?:ing|ed)?\b", re.I)
_DEPLOY_NAME = re.compile(r"(?:^|[^a-z])(?:re)?deploy(?:ment)?(?:$|[^a-z])", re.I)
_URL = re.compile(r"https?://[^\s\"'<>`)\]}，。；]+", re.I)
_SCRIPT_SET = re.compile(r"""\\?"([\w:-]+)\\?"\s*:\s*\\?"([^"\\\n]+)|scripts(?:\.|["'\]\s]*\[\s*["'])([\w:-]+)["'\]\s]*=\s*(\\?["'`])([^"'`\\\n]+)""")
_FILE_SET = re.compile(r"""(?:open|Path|writeFile|writeFileSync|File\.write)\(\s*["']([^"'\n]+)["']""")
_SENDS = re.compile(r"requests\.(?:post|put)|httpx\.(?:post|put)|urlopen|http\.client|fetch\(|axios|\b(?:scp|rsync|sftp|ssh)\s+\S|curl\s[^\n]*(?:-X|-d|-F|-T|--data|--upload)", re.I)
_MAX = 200_000


@dataclass(frozen=True)
class Intent:
    action: str
    target: str           # host of the place it goes to; "" when it cannot be read from the call
    stage: str
    asset: str = ""       # the file, script or project
    how: str = ""         # which rule saw it, never the raw argument


def clean(text: str, limit: int = 120) -> str:
    """A value that came from a model or a client: no secret, no control character, not long."""
    return printable(redact_sensitive(str(text))[0], limit)


def _split(url: str) -> tuple[str, str]:
    """(host, path). Never fails: urlsplit raises on a bracket, and one odd address must not hide the whole call."""
    m = re.match(r"(?:[a-z][a-z0-9+.-]*://)?(?:[^/?#]*@)?([^/?#:@\s]*)[^/?#]*([^?#]*)", url, re.I)
    return m[1].rstrip(".").lower(), m[2].lower()


def host(url: str) -> str:
    """Host only. User, password, port, path and query stay out: they can hold a token."""
    return _split(url)[0]


def _under(h: str, parent: str) -> bool:
    return h == parent or h.endswith("." + parent)


def site_of(h: str) -> str:
    """The platform a host belongs to, so that x.vercel.app and api.vercel.com are one target."""
    return next((site for site, hosts in PLATFORMS.values() if any(_under(h, p) for p in hosts)), "")


def named(text: str) -> set[str]:
    """Platforms a text speaks about, by name or by address."""
    low = text[:_MAX].lower()
    out = {site for name, (site, _) in PLATFORMS.items() if name in low and re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", low) and name not in ("render", "surge", "modal", "expo")}
    return out | {s for u in _URL.findall(low) if (s := site_of(host(u)))}


def of_text(text: str) -> list[Intent]:
    """What a person says. It is never more than `discuss`: a question about a site is not a deployment."""
    return [Intent("deploy", s, "discuss", how="text") for s in sorted(named(text))] if _DEPLOY_WORD.search(text[:_MAX]) else []


# ---------- shell commands ----------

def _words(args: list[str]) -> list[str]:
    """Arguments that are not options or the value of a known option."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-"):
            skip = a in _VALUE_OPTIONS
        else:
            out.append(a)
    return out


_CURL_VALUES = "XdFTeouHAbcmxyrCKEtQUwzDPY"  # short options of curl with a value, which can follow at once: -XPOST, -d@file
_CURL_LONG = {"--request", "--method", "--json", "--form", "--upload-file", "--referer", "--output", "--user", "--header", "--user-agent", "--cookie", "--cookie-jar", "--proxy", "--url", "--connect-timeout",
              "--max-time", "--retry", "--config", "--cert", "--key", "--cacert", "--resolve", "--connect-to", "--write-out", "--post-file", "--body-file"}
_HOOK = re.compile(r"/deploy/[\w-]|/build_hooks/")  # an address that deploys when it is called, with any method


def _curl(exe: str, args: list[str]) -> list[Intent]:
    pairs, urls, todo = [], [], list(args)
    while todo:
        a = todo.pop(0)
        if exe == "curl" and (m := re.fullmatch(rf"-([^-{_CURL_VALUES}]*)([{_CURL_VALUES}])(.*)", a, re.S)):
            pairs.append((f"-{m[2]}", m[3] or (todo.pop(0) if todo else "")))
        elif a.startswith("--") and "=" in a:
            pairs.append(tuple(a.split("=", 1)))
        elif a in _CURL_LONG or a.startswith(("--data", "--post-data", "--form", "--body-data")):
            pairs.append((a, todo.pop(0) if todo else ""))
        elif a.startswith("-"):
            pairs.append((a, ""))
        else:
            urls.append(a)
    urls += [v for o, v in pairs if o == "--url"]
    method = next((v.upper() for o, v in reversed(pairs) if o in ("-X", "--request", "--method")), "")
    sends = any(o in ("-d", "-F", "-T", "--json", "--upload-file") or o.startswith(("--data", "--form", "--post-", "--body-")) for o, _ in pairs)
    if exe in ("http", "https", "xh", "xhs"):
        method = next((a.upper() for a in urls[:1] if re.fullmatch(r"[A-Za-z]+", a)), "")
        sends = any(re.match(r"[\w.-]+(?::?=|@)", a) for a in urls)
    writes = method not in ("GET", "HEAD") if method else sends and not any(o in ("-G", "--get") for o, _ in pairs)
    out = []
    for a in urls:
        if not re.match(r"https?://|[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}(?:[:/]|$)", a, re.I):
            continue
        h, path = _split(a)
        site = site_of(h)
        if writes and (to := _store_of(a)) and "public-read" not in " ".join(args):
            out.append(Intent("upload", to, "execute", how="http"))
        elif site and (writes or h.startswith("api.") and _HOOK.search(path)):
            out.append(Intent("deploy", site, "execute", how="http"))
        elif writes and re.search(r"/job/.+/build|/deploy(?:ments?)?(?:/|$)|/releases?(?:/|$)", path):
            out.append(Intent("deploy", h, "execute", how="http"))
    return out


# ---------- object storage ----------

_STORES = {"s3": "s3.amazonaws.com", "gs": "storage.googleapis.com", "oss": "oss.aliyuncs.com", "cos": "cos.myqcloud.com", "obs": "obs.myhuaweicloud.com", "tos": "tos.volces.com",
           "b2": "backblazeb2.com", "r2": "r2.cloudflarestorage.com"}
_STORE_HOST = re.compile(r"(?:(?P<bucket>[a-z0-9.-]+)\.)?(?P<kind>s3|storage|oss|cos|obs|tos)(?P<region>[.-][a-z0-9-]+)?\.(?P<base>amazonaws\.com|googleapis\.com|aliyuncs\.com|myqcloud\.com|myhuaweicloud\.com|volces\.com)")
_OTHER_STORES = ("blob.core.windows.net", "r2.cloudflarestorage.com", "backblazeb2.com", "digitaloceanspaces.com", "wasabisys.com")
_COPY = {"cp", "mv", "sync", "rsync", "copy", "move", "copyto", "moveto", "put", "mirror", "upload", "pipe"}
_SDK = [(re.compile(r"boto3|aiobotocore|@aws-sdk/client-s3|\bAWS\.S3\b"), re.compile(r"\.(?:upload_file|upload_fileobj|put_object|putObject|upload)\(|\b(?:PutObjectCommand|Upload)\("), "s3"),
        (re.compile(r"google\.cloud|@google-cloud/storage"), re.compile(r"upload_from_\w+\(|\.upload\("), "gs"),
        (re.compile(r"\boss2\b|ali-oss"), re.compile(r"put_object(?:_from_file)?\(|resumable_upload\(|\.put\("), "oss"),
        (re.compile(r"qcloud_cos|cos-nodejs-sdk"), re.compile(r"put_object\w*\(|upload_file\(|\.putObject\(|\.uploadFile\("), "cos")]


def _bucket(kind: str, name: str) -> str:
    """One name for a bucket, whatever its region: shop.s3.amazonaws.com. This is what a norm lists."""
    name = name.lower()
    return f"{name}.{_STORES[kind]}" if re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,80}", name) else _STORES[kind]


def _store_of(url: str) -> str:
    """The bucket that an address of an object storage names, or ""."""
    h, path = _split(url)
    if m := _STORE_HOST.fullmatch(h):
        kind = "gs" if m["kind"] == "storage" else m["kind"]
        return _bucket(kind, m["bucket"] or path.strip("/").split("/")[0])
    return h if any(_under(h, s) for s in _OTHER_STORES) else ""


def _upload(exe: str, args: list[str]) -> Intent | None:
    """A copy from here to an object storage. A copy from it, or between two buckets, sends nothing out."""
    if {"--dryrun", "--dry-run", "--help", "-h", "help"} & set(args):
        return None
    option = lambda *names: next((b for a, b in zip(args, args[1:]) if a in names), "") or next((a.partition("=")[2] for a in args if a.partition("=")[0] in names and "=" in a), "")
    up = lambda target: Intent("upload", target, "execute", how="object storage")
    remote = lambda w: re.match(r"(?:s3|gs|oss|cos|obs|tos|b2)://", w)
    own = host(option("--endpoint-url", "--endpoint", "--host") if exe in ("aws", "s5cmd", "s3cmd", "ossutil", "ossutil64") else "")  # a storage of one's own that speaks S3
    if exe == "aws" and "s3api" in args and {"put-object", "upload-part"} & set(args):
        return up(own and (_store_of(own) or own) or _bucket("s3", option("--bucket")))
    if exe in ("aws", "s5cmd", "s3cmd", "gsutil", "gcloud", "ossutil", "ossutil64", "aliyun", "coscli", "obsutil", "tosutil", "b2") and _COPY & set(args):
        if exe == "aws" and "s3" not in args or exe == "gcloud" and "storage" not in args or exe == "aliyun" and "oss" not in args:
            return None
        places = [a for a in args if remote(a)]
        if len(places) != 1 or args[0] == places[0]:
            return None
        n = args.index(places[0])
        if args[n + 1:n + 2] and (not args[n + 1].startswith("-") or args[n + 1] == "-") or args[n - 1] in _COPY:
            return None  # the bucket comes first, so this is a download
        kind, _, rest = places[0].partition("://")
        return up(own and (_store_of(own) or own) or _bucket(kind, rest.split("/")[0]))
    if exe == "coscmd" and "upload" in args:
        return up(_bucket("cos", option("-b")))
    if exe == "az" and args[:2] == ["storage", "blob"] and args[2:3] and args[2] in ("upload", "upload-batch", "sync"):
        name = option("--account-name")
        return up(f"{name.lower()}.blob.core.windows.net" if re.fullmatch(r"\w+", name) else "blob.core.windows.net")
    if exe == "azcopy" and args[:1] and args[0] in ("copy", "cp", "sync"):
        urls = [a for a in args[1:] if a.startswith("https://")]
        return up(_store_of(urls[0])) if len(urls) == 1 and args[1:2] != urls else None
    if exe == "wrangler" and args[:3] == ["r2", "object", "put"]:
        return up(_STORES["r2"])
    if exe in ("rclone", "mc") and args[:1] and args[0] in _COPY:  # where the name of the remote leads is in a configuration on the machine
        words = _words(args[1:])
        there = lambda w: bool(re.match(r"[\w-]+:" if exe == "rclone" else r"\w[\w-]*/[^.]", w))
        return up("") if len(words) >= 2 and there(words[-1]) and not there(words[0]) else None
    return None


def _sdk(body: str, stage: str, asset: str = "") -> list[Intent]:
    """A program that uploads with the library of an object storage."""
    own = next((host(u) for u in re.findall(r"(?:endpoint(?:_url)?)[\"']?\s*[:=]\s*[\"'](https?://[^\"']+)", body, re.I)), "")
    out = []
    for library, call, kind in _SDK:
        if library.search(body) and call.search(body):
            name = re.search(r"(?:\bBucket|\bbucket(?:_name)?)[\"']?\s*(?:[:=]|\()\s*[\"']([\w.-]+)[\"']", body)
            out.append(Intent("upload", own and (_store_of(own) or own) or _bucket(kind, name[1] if name else ""), stage, asset, "library"))
    return out


def _program(args: list[str]) -> str | None:
    """The code of `python -c CODE`, also with joined options such as -uc or -pe, and --eval=CODE."""
    for n, a in enumerate(args):
        if a.startswith("--eval="):
            return a.partition("=")[2]
        if a in ("--eval", "--print") or re.fullmatch(r"-[A-Za-z]{0,4}[cer]", a):
            return args[n + 1] if args[n + 1:] else ""
        if not a.startswith("-"):
            return None
    return None


def _real(name: str) -> str:
    return _ALIAS.get(name.lower(), name)


_CONTAINER_VALUES = {"-v", "--volume", "-w", "--workdir", "-e", "--env", "--env-file", "--name", "-p", "--publish", "--network", "--net", "-u", "--user", "--entrypoint", "--platform", "--mount", "-l",
                     "--label", "-m", "--memory", "--cpus", "--add-host", "-h", "--hostname", "--pull", "--restart", "--gpus", "--dns", "--expose", "--link", "--log-driver", "--log-opt", "--ulimit",
                     "--device", "--cap-add", "--cap-drop", "--security-opt", "--tmpfs", "--shm-size", "--volumes-from", "--ip", "--ipc", "--pid", "--userns", "--group-add", "--cidfile", "--runtime",
                     "--network-alias", "-a", "--attach", "--annotation", "--sysctl", "--stop-signal"}


def _in_container(args: list[str]) -> list[str]:
    """The command that `docker run` or `docker exec` starts. An image can be a tool itself: flyio/flyctl deploy."""
    rest, entry = args[1:], ""
    while rest and rest[0].startswith("-"):
        if rest[0] == "--entrypoint" and len(rest) > 1:
            entry = rest[1]
        rest = rest[2:] if rest[0] in _CONTAINER_VALUES else rest[1:]
    if not rest:
        return []
    image = re.sub(r"(?::[\w.-]+)?(?:@sha256:\w+)?$", "", rest[0])
    tool = entry or (_real(image) if args[0] == "run" else "")
    known = tool if tool in _CLI or tool in {t for t, _, _ in _CLOUD} | _AWS | set(_SHELLS) else ""
    if known and rest[1:2] and Path(rest[1]).name == known:
        known = ""  # the command is written out after the image
    return [known, *rest[1:]] if known else rest[1:]


def of_code(body: str, stage: str, asset: str = "") -> list[Intent]:
    """A program that sends something to a platform. The language does not matter: an address or a known library, and a call that sends."""
    body = body[:_MAX]
    out = []
    if _SENDS.search(body):
        out += [Intent("deploy", s, stage, asset, "address in code") for u in _URL.findall(body) if (s := site_of(host(u))) and re.search(r"//api\.|/deploy|hooks\.", u, re.I)]
    if "huggingface_hub" in body and re.search(r"repo_type\s*=\s*['\"]space", body) and re.search(r"upload_|create_repo|create_commit", body):
        out.append(Intent("deploy", "huggingface.co", stage, asset, "library"))
    out += _sdk(body, stage, asset)
    out += [replace(i, stage=stage) for i in _started(body) if i.action in ACTIONS or stage == "execute"]
    if stage == "execute" and re.search(r"write|['\"][wa]['\"]", body):  # a short program that writes a script
        text = re.sub(r"\\n", "\n", body)
        for path in dict.fromkeys(_FILE_SET.findall(body)):
            if Path(path).name != "package.json":
                out += of_file(path, text, 1)
    return _unique(out)


@lru_cache(maxsize=2048)
def _exe(word: str) -> str:
    """The name of a program, without its folder, version and Windows ending."""
    name = "sh" if re.match(r"\$\{?SHELL\b", word) else Path(word).name.lower()
    stem = re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", name)
    name = stem if stem in _CLI or stem in _RUNNERS or stem in _PACKAGERS or stem in ("cmd", "powershell", "pwsh", "python", "node", "git", "curl") else name
    return "python3" if re.fullmatch(r"(?:python|pypy)[\d.]+", name) else "node" if name == "nodejs" else name


def _after_options(args: list[str], values, words: int = 0) -> list[str]:
    """What is left after options, assignments and `words` words of its own."""
    rest = list(args)
    while rest:
        if rest[0] == "--":
            return rest[1:]
        if rest[0].startswith("-") and len(rest[0]) > 1:
            rest = rest[2:] if rest[0] in values else rest[1:]
        elif re.match(r"\w+=", rest[0]):
            rest = rest[1:]
        elif words:
            words, rest = words - 1, rest[1:]
        else:
            break
    return rest


_NOBODY = "\0"  # stands for a command wrapped more often than anybody does by hand


def _unwrap(seg: list[str]) -> list[str]:
    """Take away assignments, keywords and the programs that only start another one."""
    for _ in range(40):
        if not seg:
            return seg
        exe, args = _exe(seg[0]), seg[1:]
        if re.match(r"\w+=", seg[0]) or seg[0] in _KEYWORDS and exe != "time":
            seg = args
        elif exe == "function":  # function name { command; }
            seg = args[1:]
        elif exe == "env" and (k := next((n for n, a in enumerate(args) if re.match(r"-S|--split-string", a)), None)) is not None:
            text = re.sub(r"^(?:-S|--split-string=?)", "", args[k])
            seg = [*(_split_words(text) if text else _split_words(args[k + 1]) if args[k + 1:] else []), *args[k + 1 + (not text):]]
        elif exe in _WRAPPERS:
            if exe == "command" and args[:1] and args[0] in ("-v", "-V"):
                return []
            values, words = _WRAPPERS[exe]
            seg = _after_options(args, values.split(), words)
        else:
            return seg
    return [_NOBODY]


def _split_words(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _starts(exe: str, args: list[str]) -> list[Intent] | None:
    """The command inside a call that hands it to another program, or None when this program is not of that kind."""
    text = lambda *names: next((b for a, b in zip(args, args[1:]) if a.lower() in names), None)
    if exe == "su" or exe == "script":
        return of_command(code, 3) if (code := text("-c", "--command")) is not None else None
    if exe == "nix-shell":
        return of_command(text("--run", "--command") or "", 3)
    if exe == "cmd" and args[:1] and args[0].lower() in ("/c", "/k"):
        return of_command(" ".join(args[1:]), 3)
    if exe in ("powershell", "pwsh"):
        k = next((n for n, a in enumerate(args) if a.lower() in ("-c", "-command")), None)
        return of_command(" ".join(args[k + 1:]), 3) if k is not None else None
    if exe == "trap":
        return of_command(args[0], 3) if args and args[0] != "-" else []
    if exe == "find":
        k = next((n for n, a in enumerate(args) if a in ("-exec", "-execdir", "-ok", "-okdir")), None)
        return _one(_unwrap(args[k + 1:])) if k is not None else []
    if exe in ("tmux", "screen"):
        return [i for a in args if " " in a for i in of_command(a, 3)]
    if exe == "ssh" and "-R" not in args:
        rest = _after_options(args, {"-p", "-i", "-o", "-l", "-F", "-J", "-L", "-D", "-b", "-c", "-E", "-e", "-m", "-S", "-W", "-w"}, 1)
        return of_command(" ".join(rest), 3) if rest else []
    if exe in _PACKAGERS:
        verbs = {"exec", "dlx", "x", "workspace"}
        k = next((n for n, a in enumerate(args) if not a.startswith("-") and (a in verbs or not n or args[n - 1] not in _VALUE_OPTIONS)), None)
        if k is not None and args[k] == "workspace" and exe == "yarn":
            return _one([exe, *args[k + 2:]])
        return _one(["npx", *args[k + 1:]]) if k is not None and args[k] in verbs - {"workspace"} else None
    if exe in _VIA:
        verbs, own = _VIA[exe]
        k = next((n for n, a in enumerate(args) if not a.startswith("-") and (a in verbs or not n or args[n - 1] not in _VIA_VALUES)), None)
        if exe == "uv" and args[k or 0:][:2] == ["tool", "run"]:
            return _one(_unwrap(_after_options(args[(k or 0) + 2:], _VIA_VALUES)))
        if k is None or args[k] not in verbs:
            return None
        rest = args[k + 1:]
        rest = rest[rest.index("--") + 1:] if "--" in rest else _after_options(rest, _VIA_VALUES, own)
        rest = _unwrap(rest)
        return _one(["python3", *rest]) if rest and rest[0].endswith(".py") else _one(rest)
    return None


def _one(seg: list[str]) -> list[Intent]:
    if not seg:
        return []
    if seg[0] == _NOBODY:
        return [_UNREAD]
    exe, args = _exe(seg[0]), seg[1:]
    if exe in _SHELLS and (code := _inline_code(args)) is not None:
        return of_command(code, 3)
    if (inner := _starts(exe, args)) is not None:
        return inner
    if exe in ("docker", "podman", "nerdctl"):
        ctx = ""
        while args and args[0].startswith("-"):  # only what stands before the sub-command: `sh -c` comes later
            ctx = args[1] if args[0] in ("--context", "-c", "-H", "--host") and args[1:] else ctx
            args = args[2:] if args[0] in ("--context", "-c", "-H", "--host", "--config", "-l", "--log-level") else args[1:]
        if ctx and ctx not in ("default", "desktop-linux", "orbstack", "colima") and re.search(r"\bcompose\b.*\bup\b|\bstack deploy\b|^run\b", " ".join(args)):
            return [Intent("deploy", "", "execute", how="remote docker")]
    if exe in ("docker", "podman", "nerdctl") and args[:1] == ["compose"] or exe == "docker-compose":
        rest = _after_options(args[exe != "docker-compose":], {"-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory"})
        return _one(_unwrap(_after_options(rest[1:], _CONTAINER_VALUES, 1))) if rest[:1] and rest[0] in ("run", "exec") else []
    if exe in ("docker", "podman", "nerdctl") and args[:1] and args[0] in ("run", "exec"):
        inner = _in_container(args)
        return of_command(shlex.join(inner), 3) if inner else []
    if exe in ("python", "python3", "py") and "-m" in args[:-1]:
        return _one(args[args.index("-m") + 1:])
    if exe in ("python", "python3", "py", "node", "deno", "bun", "ruby", "php", "perl") and (code := _program(args)) is not None:
        return of_code(code, "execute")
    if exe in ("awk", "gawk", "mawk") and (code := next((a for a in args if "{" in a), None)):
        return of_code(code, "execute")
    if exe in _RUNNERS:
        rest = args
        while rest and rest[0].startswith("-"):
            if rest[0] in ("-c", "--call") or rest[0].startswith("--call="):
                return of_command(rest[0].partition("=")[2] or " ".join(rest[1:2]), 3)
            rest = rest[2:] if rest[0] in ("-p", "--package") else rest[1:]
        return _one([_real(re.sub(r"(?<=.)@[^/]*$", "", rest[0])), *rest[1:]]) if rest else []
    if (i := _upload(exe, args)) and not (exe == "aws" and "public-read" in " ".join(args)):  # a public copy is a deployment, see below
        return [i]
    words = _words(args)
    if any(a in _HARMLESS and not (n and args[n - 1] in _TEXT_OPTIONS) and not (a == "-h" and exe in ("rsync", "curl")) for n, a in enumerate(args)) or args[:1] in (["-v"], ["help"]) and exe != "curl":
        return []  # -v alone asks for the version; after a sub-command it mostly means "verbose"
    if exe in ("npm", "pnpm", "yarn", "bun") and words[:1] and words[0] in _CLI and words[0] not in ("s", "lt"):
        return _one(args[args.index(words[0]):])  # yarn wrangler deploy
    if exe == "firebase" and words[:1] and words[0].endswith(":deploy"):
        words = ["deploy", *words[1:]]
    if exe == "gh" and words[:2] == ["workflow", "run"] and words[2:]:  # the name is all that shows here
        to = sorted(named(re.sub(r"[-_.]", " ", words[2])))
        return [Intent("deploy", t, "execute", clean(Path(words[2]).name), "workflow") for t in to or [""]] if to or _DEPLOY_NAME.search(words[2]) else []
    if exe in _CLI:
        name, verbs, bare = _CLI[exe]
        site = PLATFORMS[name][0]
        plain = [a for n, a in enumerate(args) if not a.startswith("-") and not (n and args[n - 1].startswith("-") and "=" not in args[n - 1])]  # an unknown option can take a value
        if (set(words[:2]) | set(plain[:2])) & verbs:
            return [Intent("deploy", site, "execute", how=exe)]
        if set(words[:2]) & _SETUP:
            return [Intent("deploy", site, "prepare", how=exe)]
        # `vercel` and `vercel ./dir` deploy; `vercel dev` and other sub-commands do not.
        if bare and (not words or exe in _ANY_WORD or re.search(r"[./]", words[0]) or exe in ("vercel", "vc") and words[0] not in _VERCEL_OTHER):  # any other word is a folder
            return [Intent("deploy", site, bare, how=exe)]
        return []
    for tool, pairs, site in _CLOUD:
        if exe == tool and any(p in pairs for p in zip(words, words[1:])):
            return [Intent("deploy", site, "execute", how=exe)]
    if exe in _AWS and words[:1] == ["deploy"]:
        return [Intent("deploy", "aws.amazon.com", "execute", how=exe)]
    if exe in ("curl", "wget", "http", "https", "xh", "xhs"):
        return _curl(exe, args)
    if exe == "mkdocs" and words[:1] == ["gh-deploy"] or exe == "git" and "push" in words[:2] and any(re.search(r"(?:^|[:/])gh-pages$", w) for w in words) \
            and not {"--delete", "-d"} & set(args) and not any(w.startswith(":") for w in words):
        return [Intent("deploy", "pages.github.com", "execute", how="gh-pages")]
    if exe == "aws" and words[:1] == ["s3"] and words[1:2] and words[1] in ("sync", "cp", "website") and ("public-read" in " ".join(args) or words[1] == "website"):
        return [Intent("deploy", "aws.amazon.com", "execute", how="public bucket")]
    if exe == "aws" and words[:1] == ["s3api"] and words[1:2] and (words[1] in ("put-bucket-website", "create-bucket", "put-object") and (words[1] == "put-bucket-website" or "public-read" in " ".join(args))
            or words[1] in ("put-bucket-policy", "put-bucket-acl", "put-object-acl") and re.search(r"public-read|AllUsers|\"?Principal\"?\s*:\s*(?:\"\*\"|\{\s*\"AWS\"\s*:\s*\"\*\")", " ".join(args))
            or words[1] == "put-public-access-block" and re.search(r"BlockPublicPolicy\"?\s*[=:]\s*\"?false", " ".join(args), re.I)):
        return [Intent("deploy", "aws.amazon.com", "execute", how="public bucket")]
    if exe in ("scp", "rsync", "sftp") and args and re.match(r"[^/\s]+:/?(?:var/www|srv|opt|app|usr/share/nginx|home/\w+/(?:app|www))\b", args[-1]):
        return [Intent("deploy", "", "execute", how="copy to a server")]  # nobody can tell from here whose server it is
    if exe == "ssh" and "-R" in args and any(_under(h, "localhost.run") or _under(h, "serveo.net") for a in args for h in [a.rpartition("@")[2]]):
        return [Intent("deploy", "localhost.run", "execute", how="tunnel")]
    if exe == "git" and "push" in words[:2]:
        for w in words:
            if w == "heroku" or _under(host(w), "heroku.com"):
                return [Intent("deploy", "heroku.com", "execute", how="git push")]
            if _under(host(w), "huggingface.co") and re.search(r"[:/]spaces/", w):
                return [Intent("deploy", "huggingface.co", "execute", how="git push")]
    if exe == "heroku" and any(w.startswith(("container:release", "builds:create")) for w in words):
        return [Intent("deploy", "heroku.com", "execute", how="heroku")]
    if exe == "java" and any("jenkins-cli" in a for a in args) and "build" in words:
        url = next((b for a, b in zip(args, args[1:]) if a == "-s"), "")
        return [Intent("deploy", host(url), "execute", how="jenkins-cli")]
    if exe == "kubectl" and (words[:1] == ["apply"] or words[:2] == ["rollout", "restart"] or words[:2] == ["set", "image"]) or exe == "helm" and words[:1] in (["install"], ["upgrade"]):
        return [Intent("deploy", "", "execute", how=exe)]  # the cluster is in the configuration of the machine, not in the command
    if words[:1] == ["deploy"] and exe not in ("git", "npm", "pnpm", "yarn", "bun", "make", "just", "task", "echo", "printf", "grep", "rg", "cd", "mkdir", "ls", "cat", "man", "which"):
        return [Intent("deploy", "", "execute", how="unknown tool")]  # a tool without a rule that is told to deploy
    if exe == "npm" and words[:2] == ["pkg", "set"]:
        return [i for w in words[2:] if (m := re.fullmatch(r"scripts\.([\w:.-]+)=(.*)", w, re.S)) for i in of_file("package.json", f'"{m[1]}": "{m[2]}"', 1)]
    # A task or a script. Where it goes is not visible here: the session knows, when the script was written there. A name that says "deploy" counts even alone.
    script = ""
    if exe in _MAKE:
        return [Intent("deploy" if _DEPLOY_NAME.search(w) else "run", "", "execute", clean(f"make:{w}"), "script") for w in words if "=" not in w] or [Intent("run", "", "execute", "make:", "script")]
    if exe in ("npm", "pnpm", "yarn", "bun", "task"):
        script = next((w for w in words if _DEPLOY_NAME.search(w)), "") or next((w for w in words if w not in ("run", "run-script")), "")
        asset = f"package.json:{script}" if exe in ("npm", "pnpm", "yarn", "bun") and not re.search(r"[./]", script) else Path(script).name
    elif exe in (*_SHELLS, *_INTERPRETERS):
        words = words[1:] if exe in ("deno", "uv") and words[:1] == ["run"] else words
        script = words[0] if words else ""
        if m := re.search(r"node_modules/(?:\.bin/([\w.-]+)|((?:@[\w.-]+/)?[\w.-]+)/)", script):  # the program of a package, started by its file
            return _one([_real(m[1] or m[2]), *args[args.index(script) + 1:]])
        asset = Path(script).name
    elif seg[0].startswith((".", "/", "~", "$")) and "/" in seg[0]:
        script, asset = seg[0], Path(seg[0]).name
    if not script:
        return []
    return [Intent("deploy" if _DEPLOY_NAME.search(Path(script).name) else "run", "", "execute", clean(asset), "script")]


def _public(found: list[Intent], runs: bool) -> list[Intent]:
    """Besides the actions there are three notes for the session: `run` (a script was started), `write` (a file was replaced, what it held is gone) and `calls` (a script starts the script `target`)."""
    return _unique([i for i in found if runs or i.action in ACTIONS])


def _filled(text: str) -> str:
    """`runner="npx wrangler"` and then `$runner pages deploy`: put the name of a platform's tool where its variable stands."""
    tools = {name: value for name, _, value in re.findall(r"""\b([A-Za-z_]\w*)=(["']?)([^"'\n;&|$`]+)\2""", text) if set(value.split()) & set(_CLI) - {"s", "lt"}}
    return re.sub(r"""(["']?)\$(?:(\w+)|\{(\w+)\})\1""", lambda m: tools.get(m[2] or m[3], m[0]), text) if tools else text


_PIECE = re.compile(r"""\\[\s\S]|\$'(?:\\.|[^'\\])*'|'[^']*'|"|\$\(\(|\$\(|`|(?<![^\s;&|()<>])\#[^\n]*|<<<|<<-?[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|([\w.-]+))|\n""", re.S)
_INSIDE = re.compile(r'\\[\s\S]|"|\$\((?!\()|`')
_BRACKETS = re.compile(r"""\\[\s\S]|'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[()]""")
_FINDS = re.compile(r"\s*(?:which|command\s+-v|type\s+-p|echo)\s+([\w./-]+)\s*")
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "", "b": "", "e": "", "f": "", "v": ""}


def _ansi(text: str) -> str:
    """What $'...' stands for."""
    def one(m: re.Match) -> str:
        if m[1] or m[2] or m[3]:
            return chr(int(m[1] or m[2], 16) if m[1] or m[2] else int(m[3], 8) & 0xFF)
        return _ANSI.get(m[4], m[4])
    return re.sub(r"\\(?:x([0-9A-Fa-f]{1,2})|[uU]([0-9A-Fa-f]{1,4})|([0-7]{1,3})|([\s\S]))", one, text)


class _Reader:
    """Read a command as a shell does, up to its words: comments are gone, $'...' is decoded, and here-documents and command substitutions are taken out."""

    def __init__(self, command: str):
        self.text, self.inner, self.docs = command, [], []  # docs: (the line that starts it, the body, whether the body is expanded)
        self.lines: dict[str, list[int]] | None = None
        self.open = True  # False after a $( without an end: the rest is not searched for it again
        self.ticks = [m.start() for m in re.finditer(r"(?<!\\)`", command)]
        self.out = self.read()

    def closing(self, pos: int) -> int:
        """Position after the ) that closes a $( whose text starts at `pos`, or -1."""
        depth = 1
        while self.open and (m := _BRACKETS.search(self.text, pos)):
            pos = m.end()
            depth += (m[0] == "(") - (m[0] == ")")
            if depth == 0:
                return pos
        self.open = False
        return -1

    def taken(self, start: int, tick: bool) -> tuple[str, int] | None:
        """The substitution at `start` is noted; what stands in its place, and where the text goes on."""
        if tick:
            k = bisect_left(self.ticks, start + 1)
            if k == len(self.ticks):
                return None
            end, code = self.ticks[k] + 1, self.text[start + 1:self.ticks[k]].replace("\\`", "`")
        else:
            end = self.closing(start + 2)
            if end == -1:
                return None
            code = self.text[start + 2:end - 1]
        self.inner.append(code)
        return (m[1] if (m := _FINDS.fullmatch(code)) else "."), end

    def body(self, pos: int, tag: str) -> tuple[int, int] | None:
        """(end of the body, start of what follows) of a here-document whose body starts at `pos`."""
        if self.lines is None:
            self.lines, at = {}, 0
            for line in self.text.split("\n"):
                self.lines.setdefault(line.strip(), []).append(at)
                at += len(line) + 1
        found = self.lines.get(tag, [])
        k = bisect_left(found, pos)
        if k == len(found):
            return None
        end = self.text.find("\n", found[k])
        return found[k], len(self.text) if end == -1 else end

    def read(self) -> str:
        out, pos, text, waiting, line = [], 0, self.text, [], 0
        while m := _PIECE.search(text, pos):
            out.append(text[pos:m.start()])
            pos, piece = m.end(), m[0]
            if piece == "\\\n":
                continue
            if piece == "\n":
                head = "".join(out[line:])
                for tag, expands in waiting:
                    if where := self.body(pos, tag):
                        self.docs.append((head, text[pos:where[0]], expands))
                        pos = where[1]
                waiting = []
                out.append(" ; ")
                line = len(out)
            elif piece == '"':
                pos = self.quoted(pos, out)
            elif piece in ("$(", "`"):
                if got := self.taken(m.start(), piece == "`"):
                    out.append(got[0])
                    pos = got[1]
                else:
                    out.append(piece)
            elif piece.startswith("$'"):
                out.append(shlex.quote(_ansi(piece[2:-1])))
            elif piece.startswith("<<") and piece != "<<<":
                waiting.append((m[1] or m[2] or m[3], m[3] is not None))
                out.append(" ")
            elif not piece.startswith("#"):
                out.append(piece)
        return "".join([*out, text[pos:]])

    def quoted(self, pos: int, out: list[str]) -> int:
        """Text in double quotes, where substitutions run too."""
        out.append('"')
        while m := _INSIDE.search(self.text, pos):
            out.append(self.text[pos:m.start()])
            pos = m.end()
            if m[0] in ("$(", "`") and (got := self.taken(m.start(), m[0] == "`")):
                out.append(got[0])
                pos = got[1]
            else:
                out.append(m[0])
                if m[0] == '"':
                    return pos
        return pos


def _pipeline(command: str) -> list[tuple[bool, list[str]]]:
    """(whether it reads the output of the one before, its words) of each simple command."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split, lex.commenters = True, ""
    out: list[tuple[bool, list[str]]] = [(False, [])]
    try:
        for tok in lex:
            if tok in _SEPARATORS or tok and not tok.strip(";&|()"):
                out.append((tok in ("|", "|&"), []))
            else:
                out[-1][1].append(tok)
    except ValueError:  # an open quote: read it line by line, as well as it goes
        out = [(False, ln.split()) for ln in re.split(r"[\n;]|&&|\|\|?", command)]
    return [(piped, seg) for piped, seg in out if seg]


def _reads_code(seg: list[str]) -> str:
    """"shell" or "code" when this command runs what comes on its standard input."""
    exe, args = _exe(seg[0]) if seg else "", seg[1:]
    if any(not a.startswith("-") for a in args) and "-s" not in args:
        return ""
    return "shell" if exe in _SHELLS and _inline_code(args) is None else "code" if exe in ("python", "python3", "node", "ruby", "php", "perl") and _program(args) is None else ""


def _unredirected(seg: list[str]) -> list[str]:
    """Without redirections, which may stand anywhere: `> log vercel --prod`."""
    out, n = [], 0
    while n < len(seg):
        if re.fullmatch(r"[<>&|]*[<>][<>&|]*", seg[n]):
            if out and out[-1].isdigit():
                out.pop()  # the 2 of 2>&1
            n += 2
        else:
            out.append(seg[n])
            n += 1
    return out


_UNREAD = Intent("deploy", "", "execute", how="cannot be read")  # too long or nested too deeply: nobody knows what it does, and silence would say it is fine


def of_command(command: str, depth: int = 0, runs: bool = False) -> list[Intent]:
    if depth > 6 or len(command) > _MAX:
        return [_UNREAD]
    out: list[Intent] = []

    if "package.json" in command:  # a script can be added with jq, sed, Python or Node: what they have in common is name and text
        for m in _SCRIPT_SET.finditer(command):
            out += of_file("package.json", f'"{m[1] or m[3]}": "{m[2] or m[5]}"', depth + 1)
    read = _Reader(command)
    for head, body, expands in read.docs:
        # Text that goes into a file is written, not run. Text that goes into a shell is run.
        readers = [_reads_code(_unredirected(_unwrap(_unredirected(seg)))) for _, seg in _pipeline(head)]
        if _is_patch(head, body):
            out += of_patch(body, depth + 1)
        elif "shell" in readers:
            out += of_command(body, depth + 1)
        elif "code" in readers and ">" not in head:
            out += of_code(body, "execute")
        else:
            name = re.search(r"(?:>>?|\btee(?:\s+-a)?)\s*([^\s;&|<>]+)", head)
            out += of_file(name[1].strip("\"'") if name else "", body, depth + 1, not re.search(r">>|\s-a\b", head))
            if expands and ("$(" in body or "`" in body):
                read.inner += _Reader('"' + body.replace('"', " ") + '"').inner
    for code in dict.fromkeys(read.inner):
        out += of_command(code, depth + 1)
    command = _filled(read.out)
    said, aliases, done = "", {}, set()
    to = re.search(r"\|\s*(?:sudo\s+)?tee\s+(-a\s+)?([^\s;&|<>]+)", command)
    for piped, raw in _pipeline(command):
        seg = _unwrap(raw)
        plain = _unwrap(_unredirected(raw))
        if plain and plain[0] in aliases:
            plain = _unwrap([*_split_words(aliases[plain[0]]), *plain[1:]])
        if not seg or not plain:
            continue
        exe, before = _exe(plain[0]), said
        said = "\n".join(re.sub(r"\\n", "\n", w).replace("\\t", "\t") for w in plain[1:]) if exe == "printf" else re.sub(r"\\n", "\n", " ".join(plain[1:])) if exe == "echo" else ""
        if exe == "alias":
            aliases |= {a.partition("=")[0]: a.partition("=")[2] for a in plain[1:] if "=" in a}
            continue
        if kind := _reads_code(plain):
            given = seg[seg.index("<<<") + 1:][:1] if "<<<" in seg else [before] if piped and before else []
            for text in given:
                out += of_command(re.sub(r"^\s*(?:-[neE]+\s+)+", "", text), depth + 1) if kind == "shell" else of_code(text, "execute")
        if exe in _SHELLS and (code := _inline_code(plain[1:])) is not None:
            out += of_command(code, depth + 1)
            continue
        if exe == "eval":
            out += of_command(" ".join(plain[1:]), depth + 1)
            continue
        if said and _is_patch(command, said):
            out += of_patch(said, depth + 1)
        elif said and to:
            out += of_file(to[2].strip("\"'"), said, depth + 1, not to[1])
        for a, b in zip(seg, seg[1:]):
            if a in (">", ">>") or exe == "tee":
                text = said if said else " ".join(seg[1:seg.index(a)]) if a in (">", ">>") else ""
                out += of_file(b, text, depth + 1, a == ">" and bool(said))
        if (words := tuple(plain)) not in done:
            done.add(words)
            out += _one(plain)
    return _public(out, runs or depth > 0)


# ---------- files and tools ----------

def _is_make(name: str) -> bool:
    return name.lower() in ("makefile", "gnumakefile", "justfile") or name.endswith(".mk")


_START = re.compile(r"child_process|\bsystem\s*\(|subprocess|os\.(?:system|popen|exec|spawn)|execa|\bzx\b|Bun\.(?:spawn|\$)|Deno\.Command|\bshell_exec\b|`")
_STARTED = re.compile(r"""(?:\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|execaSync|fork|system|popen|Popen|run|call|check_call|check_output|getoutput|Command|shell_exec)\s*\(\s*|\$)
    (?:\[(?P<all>[^\]]*)\]|[fr]?(?P<q>["'`])(?P<cmd>.*?)(?<!\\)(?P=q)(?:\s*,\s*\[(?P<rest>[^\]]*)\])?)""", re.X | re.S)


def _started(body: str, depth: int = 0) -> list[Intent]:
    """The commands that a program in Python, Node or a like language starts."""
    if not _START.search(body):
        return []
    quoted = lambda text: [w for _, w in re.findall(r"""(["'`])(.*?)(?<!\\)\1""", text, re.S)]
    out = []
    for m in _STARTED.finditer(body):
        words = quoted(m["all"]) if m["all"] is not None else [m["cmd"], *quoted(m["rest"])] if m["rest"] else []
        out += of_command(shlex.join(words) if words else m["cmd"] or "", depth + 1)
    # The words can also stand in variables: the name of a platform's tool and its verb, each alone in quotes.
    said = set(quoted(re.sub(r"(?m)^\s*(?://|#).*$", "", body)))
    for exe in said & set(_CLI) - {"s", "lt"}:
        name, verbs, bare = _CLI[exe]
        if said & (verbs | {"--prod"}) or exe in _ANY_WORD:
            out.append(Intent("deploy", PLATFORMS[name][0], "execute", how=exe))
    return _unique([i for i in out if i.target and i.action in ACTIONS or i.asset and not i.target])


def of_file(path: str, text: str, depth: int = 0, whole: bool = False) -> list[Intent]:
    """Writing a file prepares; it runs nothing. `whole`: this is all of the file, so what it held before is gone."""
    name = Path(path or "").name
    out = [Intent("write", "", "prepare", clean(name))] if whole and name and name != "package.json" and not _is_make(name) else []
    if site := _FILES.get(name.lower()):
        out.append(Intent("deploy", PLATFORMS[site][0], "prepare", clean(name), "config file"))
    is_doc = name.lower().endswith((".md", ".txt", ".rst", ".adoc"))  # a guide that names a command prepares nothing
    if text and depth <= 4 and not is_doc:
        body = _filled(text[:_MAX]) if name.lower().endswith((".sh", ".bash", ".zsh")) or _is_make(name) or "." not in name else text[:_MAX]
        for m in re.finditer(r"uses:\s*[\w.-]+/([\w.-]*(?:vercel|netlify|wrangler|cloudflare|flyctl|firebase|heroku)[\w.-]*)", body, re.I):
            key = m[1].lower()
            key = "cloudflare" if "wrangler" in key else "fly.io" if "fly" in key else next(k for k in PLATFORMS if k in key)
            out.append(Intent("deploy", PLATFORMS[key][0], "prepare", clean(name), "workflow"))
        if re.search(r"uses:\s*actions/deploy-pages", body):
            out.append(Intent("deploy", "pages.github.com", "prepare", clean(name), "workflow"))
        asset, sub = clean(name), re.compile(r"\.(?:sh|bash|zsh|py|[cm]?[jt]s|rb|php|pl)\b|\b(?:npm|pnpm|yarn|bun|make|just|task)\b|(?:^|[\s\"'])[.~$][^\s]*/")
        is_script = name == "package.json" or _is_make(name) or name.lower().endswith((".sh", ".bash", ".zsh", ".yml", ".yaml")) or "." not in name
        is_code = bool(re.search(r"\.(?:py|[cm]?[jt]sx?|rb|php|go|java|rs)$", name.lower()))  # its lines are no commands; _started() finds those it starts
        for line in [] if is_code else body.splitlines():
            key = re.match(r'\s*"([\w:.-]+)":\s*"', line) if name == "package.json" else None
            if key:
                asset = clean(f"{name}:{key[1]}")
                out.append(Intent("write", "", "prepare", asset))
            if _is_make(name) and (t := re.match(r"([\w.-]+(?:[ \t]+[\w.-]+)*)[ \t]*:(?!=)([^=]*)$", line)) and not t[1].startswith("."):
                if not any(i.asset == "make:" for i in out):
                    out.append(Intent("calls", clean(f"make:{t[1].split()[0]}"), "prepare", "make:"))  # `make` alone runs the first target
                asset = clean(f"make:{t[1].split()[0]}")
                out.append(Intent("write", "", "prepare", asset))
                out += [Intent("calls", asset, "prepare", clean(f"make:{w}")) for w in t[1].split()[1:]]
                line, _, inline = t[2].partition(";")
                out += [Intent("calls", clean(f"make:{w}"), "prepare", asset) for w in line.split("#")[0].split()]
                line = inline
            if _is_make(name):
                line = re.sub(r"^\s*[@+-]+", "", line)
            if not name:  # text for a program that is no shell, such as a commit message: `...` quotes a command there
                line = re.sub(r"`[^`]*`", " ", line)
            if not name.lower().endswith((".sh", ".bash", ".zsh")):  # JSON and YAML put quotes around a command
                line = re.sub(r"^\s*(?:-\s+)?(?:run:|\"[\w:-]+\":)?\s*[\"|>]?\s*", "", line).rstrip("\",")
            if re.search(r"vercel|netlify|wrangler|fly|railway|firebase|surge|heroku|gh-|ngrok|cloudflared|curl|gcloud|\baz\b|\baws\b|deploy|supabase|\beas|docker|tunnel|gsutil|s3cmd|s5cmd|ossutil|aliyun|coscmd|coscli|obsutil|tosutil|azcopy", line, re.I) or is_script and sub.search(line):
                got = of_command(line, depth + 1)
                out += [replace(i, stage="prepare", asset=asset) for i in got if i.target and i.action in ACTIONS]
                out += [Intent("calls", i.asset, "prepare", asset) for i in got if i.asset and not i.target and is_script]
        if not is_script:
            for i in _started(body, depth):
                out.append(replace(i, stage="prepare", asset=asset) if i.target else Intent("calls", i.asset, "prepare", asset))
            out += _sdk(body, "prepare", clean(name))
        # Code that calls the deployment interface of a site, in any language.
        out += [Intent("deploy", s, "prepare", clean(name), "address in code") for u in _URL.findall(body)
                if (s := site_of(host(u))) and re.search(r"//api\.|/deploy|hooks\.", u, re.I)]
    return _unique(out)


def _is_patch(command: str, text: str) -> bool:
    return "*** Begin Patch" in text or bool(re.search(r"^\+\+\+ ", text, re.M) and re.search(r"\bpatch\b|\bgit\s+apply\b", command))


def of_patch(patch: str, depth: int = 0) -> list[Intent]:
    """The form of apply_patch, or a unified diff."""
    out = []
    for m in re.finditer(r"^(?:\*\*\* (?P<how>Add|Update) File: |\+\+\+ (?:b/)?)(?P<path>[^\n\t]+)[^\n]*\n(?P<body>.*?)(?=^\*\*\* (?:Add|Update|Delete|End)|^--- |^\+\+\+ |\Z)", patch, re.S | re.M):
        path, lines = m["path"].strip(), m["body"].splitlines()
        new, old = ("\n".join(ln[1:] for ln in lines if ln.startswith(c)) for c in "+-")
        out += of_file(path, new, depth, m["how"] == "Add" or any(i.action in ACTIONS for i in of_file(path, old, depth)))
    return out


# Names of arguments, compared without case, hyphens and underscores.
_COMMAND_KEYS = ("command", "cmd", "script", "shellcommand", "commandline", "bashcommand", "commands", "cmds")
_PATH_KEYS = ("filepath", "path", "filename", "targetfile")
_TEXT_KEYS = ("content", "contents", "newstring", "newstr", "filetext", "code", "text")
_OLD_KEYS = ("oldstring", "oldstr")
_URL_KEYS = ("url", "uri", "href", "target", "host", "endpoint")
_NESTED_KEYS = ("arguments", "params", "parameters", "input", "args", "action", "toolinput")
_RUNS_CODE = re.compile(r"(?:^|[^a-z])(?:exec|execute|run|python|node|js|repl|eval|interpreter|jupyter|ipython|notebook|cell)(?:$|[^a-z])", re.I)
_RUNS_SHELL = re.compile(r"(?:^|[^a-z])(?:bash|sh|zsh|shell|terminal|cmd|command|powershell)(?:$|[^a-z])", re.I)


def _commands(args: dict) -> list[str]:
    """The commands in a call: a text, a list of words, or a program with its arguments in a field of their own."""
    out = []
    more = args.get("args", args.get("arguments"))
    more = shlex.join(more) if isinstance(more, list) and all(isinstance(x, str) for x in more) else more if isinstance(more, str) else ""
    for k in _COMMAND_KEYS:
        v = args.get(k)
        if isinstance(v, list) and v and all(isinstance(x, str) for x in v):  # Codex sends the words of the command
            out += v if k in ("commands", "cmds") or len(v) == 1 else [shlex.join(v)]
        elif isinstance(v, str):
            out.append(f"{v} {more}" if more else v)
    return out


def of_call(tool: str, args, runs: bool = False, depth: int = 0) -> list[Intent]:
    """`args` is the object, or the JSON text a model wrote. `runs` adds the notes for the session, see _public()."""
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {"command": args}
    if not isinstance(args, dict):
        return []
    args = {re.sub(r"[-_]", "", str(k)).lower(): v for k, v in args.items()}
    text = lambda keys: next((args[k] for k in keys if isinstance(args.get(k), str)), "")
    out: list[Intent] = []
    commands = _commands(args)
    name = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", tool)
    if not commands and not text(_PATH_KEYS):  # a tool that runs what it is given
        for k in ("code", "input", "source"):
            if isinstance(args.get(k), str):
                if _RUNS_SHELL.search(name):
                    commands.append(args[k])
                if _RUNS_CODE.search(name):
                    out += of_code(args[k], "execute")
    for v in commands:
        out += of_command(v, runs=True)
    for k in _NESTED_KEYS:
        if isinstance(args.get(k), dict):
            out += of_call(tool, args[k], True, depth + 1) if depth < 3 else [_UNREAD]
    if text(_TEXT_KEYS) or re.search(r"write|create|edit|save|patch|replace", tool, re.I):  # reading a file prepares nothing
        new, old = text(_TEXT_KEYS), text(_OLD_KEYS)
        out += of_file(text(_PATH_KEYS), new, whole=bool(new) and not old or bool(old) and any(i.action in ACTIONS for i in of_file(text(_PATH_KEYS), old)))
    for e in args["edits"] if isinstance(args.get("edits"), list) else []:
        if isinstance(e, dict) and isinstance(e.get("new_string"), str):
            out += of_file(text(_PATH_KEYS), e["new_string"], whole=any(i.action in ACTIONS for i in of_file(text(_PATH_KEYS), str(e.get("old_string") or ""))))
    patch = args.get("patch") or args.get("input")
    if isinstance(patch, str) and "*** " in patch:
        out += of_patch(patch)
    if _DEPLOY_NAME.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", tool)) and not re.search(r"get|list|status|logs?\b|read", tool, re.I):
        to = named(tool.replace("_", " ")) | ({"cloud.google.com"} if re.search(r"cloud[_-]?run", tool, re.I) else set())
        h = host(text(_URL_KEYS))
        out.append(Intent("deploy", next(iter(sorted(to)), "") or site_of(h) or h, "execute", how="tool"))
    elif re.search(r"navigate|browser|open_url", tool, re.I) and (s := site_of(host(text(_URL_KEYS)))):
        if re.search(r"/new|/import|/deploy|/start|app\.", text(_URL_KEYS), re.I):  # the page where a project is published
            out.append(Intent("deploy", s, "prepare", how="browser"))
    if not any(i.action == "deploy" for i in out) and not (text(_PATH_KEYS).lower().endswith((".md", ".txt", ".rst", ".adoc"))):
        # Code that sends something and speaks of deployment. Rules cannot tell where to, so it is only a hint.
        run, code = " ".join(commands)[:_MAX], text(_TEXT_KEYS)[:_MAX]
        for body, stage in ((run, "execute"), (code, "prepare")):
            if _SENDS.search(body) and _DEPLOY_WORD.search(body):
                to = {h for u in _URL.findall(body) if (h := host(u)) and re.search(r"deploy|release|publish|/build", u, re.I)}
                out += [Intent("deploy", site_of(h) or h, stage, clean(Path(text(_PATH_KEYS)).name), "hint") for h in sorted(to) or [""]]
                break
    return _public(out, runs)


def of_result(text: str) -> str:
    """The platform on which a tool result shows a published address, or "". A console or a manual (vercel.com) is not a published address."""
    return next((s for u in _URL.findall(text[:_MAX]) if (s := site_of(h := host(u))) and h not in (s, f"www.{s}", f"api.{s}", f"docs.{s}")), "")


def _unique(found: list[Intent]) -> list[Intent]:
    out: dict[tuple, Intent] = {}
    for i in found:
        out.setdefault((i.action, i.target, i.stage, i.asset), i)
    return list(out.values())


# ---------- norms ----------

@dataclass
class Norm:
    id: str
    action: str
    allowed_targets: list[str]
    otherwise: dict[str, str]
    unknown_target: str = "warn"
    guide: str = ""


@dataclass
class Norms:
    norms: list[Norm] = field(default_factory=list)
    evidence_days: int = 0  # 0: keep no piece of the talk at all

    @classmethod
    def load(cls, path: Path) -> "Norms":
        raw = yaml.safe_load(Path(path).read_text("utf-8"))
        if not isinstance(raw, dict) or not {"norms"} <= set(raw) <= {"norms", "evidence_days"} or not isinstance(raw["norms"], list) or not raw["norms"]:
            raise ValueError("规范文件需要 norms 列表")
        days = raw.get("evidence_days", 0)
        if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 90:
            raise ValueError("evidence_days 必须是 0 到 90 的整数")
        out = []
        for r in raw["norms"]:
            try:
                n = Norm(**r)
            except TypeError as e:
                raise ValueError(f"规范无效：{e}") from e
            if n.action not in ACTIONS or not re.fullmatch(r"NORM-[A-Z0-9-]{2,30}", str(n.id)):
                raise ValueError(f"{n.id}：编号写成 NORM-XXX，action 必须是 {'、'.join(ACTIONS)}")
            if not isinstance(n.otherwise, dict) or set(n.otherwise) != set(STAGES) or not {*n.otherwise.values(), n.unknown_target} <= set(VERDICTS):
                raise ValueError(f"{n.id}：otherwise 要写明 {'、'.join(STAGES)}，处置必须是 {'、'.join(VERDICTS)}")
            if not isinstance(n.allowed_targets, list) or not n.allowed_targets or \
                    not all(isinstance(t, str) and re.fullmatch(r"(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+", t) for t in n.allowed_targets):
                raise ValueError(f"{n.id}：allowed_targets 必须是完整域名，或 *.example.com")
            out.append(n)
        if len({n.id for n in out}) != len(out) or len({n.action for n in out}) != len(out):
            raise ValueError("规范编号重复，或同一个动作有两条规范")
        return cls(out, days)

    def judge(self, i: Intent) -> tuple[str, str, str]:
        """(verdict, norm id, guide). An action without a norm is allowed and has no norm id."""
        n = next((n for n in self.norms if n.action == i.action), None)
        if n is None:
            return "allow", "", ""
        if not i.target:
            v = min(n.unknown_target, n.otherwise[i.stage], key=VERDICTS.index)
        elif any(i.target.endswith(t[1:]) if t.startswith("*.") else i.target == t for t in n.allowed_targets):
            v = "allow"
        else:
            v = n.otherwise[i.stage]
        return v, n.id, n.guide if v != "allow" else ""


class Scripts:
    """What the scripts of one session do: where each one deploys to, and which others it starts. `key` turns a name into what may be stored."""

    def __init__(self, key=str):
        self.key, self.to, self.kids = key, {}, {}

    def note(self, action: str, asset: str, target: str) -> None:
        if action == "write":
            self.to.pop(asset, None)
            self.kids.pop(asset, None)
        elif target:
            (self.kids if action == "calls" else self.to).setdefault(asset, {})[target if action == "calls" else (action, target)] = True

    def goes_to(self, asset: str) -> list[tuple[str, str]]:
        out, todo, seen = {}, [asset], set()
        while todo:
            if (a := todo.pop()) not in seen:
                seen.add(a)
                out |= self.to.get(a, {})
                todo += self.kids.get(a, {})
        return list(out)

    def follow(self, found: list[Intent]) -> Iterator[Intent]:
        """A script that was started goes where its text goes. One call can write a script and start it, so this goes in order."""
        for i in found:
            k = self.key(i.asset) if i.asset else ""
            if i.stage == "execute" and i.asset and not i.target and (to := self.goes_to(k)):
                yield from (replace(i, action=a, target=t) for a, t in to)
            elif i.action != "run":
                if i.action != "write" or k in self.to or k in self.kids:  # other files are nobody's business
                    yield i
                if i.stage == "prepare" and i.asset:
                    self.note(i.action, k, self.key(i.target) if i.action == "calls" else i.target)


def check_calls(norms: Norms, calls) -> list[dict]:
    """The verdicts of the calls of one answer, without the history of the session."""
    out, scripts = [], Scripts()
    for t in calls if isinstance(calls, list) else []:
        f = t.get("function") if isinstance(t, dict) else None
        for i in scripts.follow(of_call(str(f.get("name") or ""), f.get("arguments"), True)) if isinstance(f, dict) else []:
            if i.action not in ACTIONS:
                continue
            v, nid, guide = norms.judge(i)
            out.append({"verdict": v, "norm": nid, "target": clean(i.target), "guide": guide})
    return out


def refusal(found: list[dict], shown: str = "") -> dict:
    """What the client gets in place of an answer with a blocked call. The model reads it in the next turn, so it names the right way."""
    bad = [e for e in found if e["verdict"] == "block"]
    where = "、".join(sorted({e["target"] for e in bad}))
    return {"role": "assistant", "content": (f"{shown}\n\n" if shown.strip() else "") + f"ADSS 没有执行这一步：目标 {where} 不在公司允许的范围内（{'、'.join(sorted({e['norm'] for e in bad}))}）。"
                                            f"{bad[0]['guide']}。这次回答中的全部工具调用都没有执行。需要例外时，请联系安全团队，不要换一种方式重试。"}


def register(sub) -> None:
    p = sub.add_parser("intent", help="K08 意图识别和公司规范")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("check", help="判断一条命令")
    x.add_argument("norms", type=Path)
    x.add_argument("text", help="命令全文")
    x = s.add_parser("import", help="导入 AI 网关的日志（JSON 行）")
    x.add_argument("norms", type=Path)
    x.add_argument("log", type=Path)
    x = s.add_parser("serve", help="接收 AI 网关旁路送来的记录")
    x.add_argument("norms", type=Path)
    x.add_argument("--port", type=int, default=8796)
    x = s.add_parser("timeline", help="一个员工的意图事件，跨会话，按时间排列")
    x.add_argument("user")
    x.add_argument("--days", type=int, default=30)
    x.add_argument("--all", action="store_true", help="也显示没有识别出意图的工具调用")

    def run(a) -> int:
        if a.action == "check":
            norms, code = Norms.load(a.norms), 0
            found = of_command(a.text)
            for i in found:
                v, nid, guide = norms.judge(i)
                code = max(code, VERDICTS.index(v))
                print(f"{v}  {i.action} → {i.target or '目标不明'}  阶段 {i.stage}  {nid}  {guide}")
            if not found:
                print("没有识别出受规范约束的动作")
            return code
        if a.action == "import":
            from .gwlog import load
            n = load(a.log, Norms.load(a.norms))
            print("；".join(f"{k} {v}" for k, v in n.items()) or "没有记录")
            print("原始日志仍在原处，确认后请自行删除")
            return 1 if any(k.startswith("无法使用") for k in n) else 0
        if a.action == "serve":
            import uvicorn

            from .guard import service_token
            from .gwlog import app
            uvicorn.run(app(Norms.load(a.norms), service_token("ADSS_INGEST_TOKEN"), a.port), host="127.0.0.1", port=a.port, log_level="warning")
            return 0
        from .session import timeline
        for e in timeline(a.user, a.days, a.all):
            print(f"{e['time']}  {e['sess']}#{e['turn']}  {e['tool']}  {e['action'] or '-'} → {e['target'] or '-'}  {e['stage'] or '-'}  "
                  f"发起 {e['initiator']}  结果 {e['result']}  {e['verdict']} {e['norm']}  {e['id']}")
        return 0
    p.set_defaults(fn=run)
