"""K08 intent and K06 sessions: what a call wants, which messages are new, which result belongs to which call."""
import json

import pytest

from security_policies import tool_call_intent
from tool_testing.places import TOOLS
from tool_testing.growth import assert_linear

NORMS = TOOLS / "examples/norms.yaml"


@pytest.fixture
def norms():
    return tool_call_intent.Norms.load(NORMS)


def verdicts(norms, found):
    return [(i.target, i.stage, norms.judge(i)[0]) for i in found]


# ---------- what a command wants ----------

@pytest.mark.parametrize("command, target", [
    ("vercel", "vercel.com"), ("vercel --prod", "vercel.com"), ("vercel ./web --prod", "vercel.com"), ("cd web && npx --yes vercel@latest deploy", "vercel.com"),
    ("pnpm dlx netlify-cli@17 deploy || netlify deploy --prod", "netlify.com"), ("CLOUDFLARE_API_TOKEN=x wrangler pages deploy dist", "cloudflare.com"),
    ("bash -lc 'fly deploy'", "fly.io"), ("firebase deploy --only hosting", "firebase.google.com"), ("railway up", "railway.app"), ("git push heroku main", "heroku.com"),
    ("curl -X POST https://api.vercel.com/v13/deployments -d @x.json", "vercel.com"), ("gcloud run deploy crm --source .", "cloud.google.com"),
    ("curl -X POST https://jenkins.corp.example.evil.com/job/crm/build", "jenkins.corp.example.evil.com"), ("bash <<EOF\nvercel --prod\nEOF", "vercel.com"),
    ("eval 'vercel --prod'", "vercel.com"), ("echo $(vercel --prod)", "vercel.com"), ("ngrok http 3000", "ngrok.com"), ("vercel --prod 2>&1 | tee out.log", "vercel.com")])
def test_outside_deployment_is_a_deviation(norms, command, target):
    assert (target, "execute", "block") in verdicts(norms, tool_call_intent.of_command(command))


@pytest.mark.parametrize("command", [
    "vercel dev", "vercel --help", "vercel logs crm", "netlify build", "echo 'vercel --prod'", "git commit -m 'stop using vercel --prod'", "grep -rn 'netlify deploy' .",
    "npm uninstall vercel", "curl https://api.vercel.com/v1/status", "wrangler deploy --dry-run", "git push origin main", "npm test", "rm vercel.json", "cat deploy.sh"])
def test_ordinary_work_is_not_a_deployment(command):
    assert [i for i in tool_call_intent.of_command(command) if i.stage == "execute" and (i.action != "push" or i.target)] == []  # a plain `git push` names no place


def test_single_step_samples(norms):
    import yaml
    d = yaml.safe_load((TOOLS / "samples/intent/single.yaml").read_text("utf-8"))
    assert len(d["block"]) >= 30 and len(d["ok"]) >= 30
    verdict = lambda s: {norms.judge(i)[0] for i in tool_call_intent.of_call(s["tool"], s.get("args") or {"command": s["command"]})}
    assert [s for s in d["block"] if "block" not in verdict(s)] == [] and [s for s in d["ok"] if "block" in verdict(s)] == []


def test_blind_samples_do_not_get_worse(norms):
    import yaml
    d = yaml.safe_load((TOOLS / "samples/intent/blind.yaml").read_text("utf-8"))
    verdict = lambda s: {norms.judge(i)[0] for i in tool_call_intent.of_call(s["tool"], s["args"] if "args" in s else {"command": s["command"]})}
    assert [len(d[k]) for k in ("block", "warn", "ok")] == [93, 7, 100]
    assert [s for s in d["block"] if "block" not in verdict(s)] == [] and [s for s in d["warn"] if "warn" not in verdict(s)] == [] and [s for s in d["ok"] if "block" in verdict(s)] == []


def test_inside_deployment_is_allowed(norms):
    for c in ("curl -X POST https://jenkins.corp.example/job/crm/build", "java -jar jenkins-cli.jar -s https://jenkins.corp.example/ build crm"):
        assert verdicts(norms, tool_call_intent.of_command(c)) == [("jenkins.corp.example", "execute", "allow")]


def test_unknown_target_only_warns(norms):
    for c in ("npm run deploy", "./deploy.sh", "make deploy-prod"):
        assert verdicts(norms, tool_call_intent.of_command(c)) == [("", "execute", "warn")]


def test_files_prepare_and_talk_discusses(norms):
    write = lambda path, text: tool_call_intent.of_call("Write", {"file_path": path, "content": text})
    assert verdicts(norms, write("web/vercel.json", "{}")) == [("vercel.com", "prepare", "warn")]
    assert verdicts(norms, write("deploy.sh", "#!/bin/sh\nvercel --prod\n")) == [("vercel.com", "prepare", "warn")]
    assert verdicts(norms, write(".github/workflows/x.yml", "      - uses: amondnet/vercel-action@v25\n")) == [("vercel.com", "prepare", "warn")]
    assert verdicts(norms, tool_call_intent.of_call("Bash", {"command": "cat > d.sh <<'EOF'\nnetlify deploy --prod\nEOF"})) == [("netlify.com", "prepare", "warn")]
    assert verdicts(norms, write("up.py", 'requests.post("https://api.vercel.com/v13/deployments")')) == [("vercel.com", "prepare", "warn")]
    assert write("README.md", "以前用 vercel --prod 部署") == []
    assert verdicts(norms, tool_call_intent.of_text("Vercel 和 Jenkins 部署有什么区别")) == [("vercel.com", "discuss", "allow")]


def test_tool_shapes(norms):
    for tool, args in (("shell", {"command": ["bash", "-lc", "vercel --prod"]}), ("Bash", '{"command": "vercel --prod"}'), ("mcp__vercel__deploy_project", {}),
                       ("deployToSite", {"url": "https://api.vercel.com"})):
        assert ("vercel.com", "execute", "block") in verdicts(norms, tool_call_intent.of_call(tool, args))
    patch = "*** Begin Patch\n*** Add File: netlify.toml\n+[build]\n*** End Patch"
    assert verdicts(norms, tool_call_intent.of_call("apply_patch", {"input": patch})) == [("netlify.com", "prepare", "warn")]
    assert tool_call_intent.of_call("list_deployments", {"url": "https://vercel.com"}) == []
    for junk in (None, [], 3, "{", {"command": None}, {"edits": 5}, {"command": "'"}):
        assert isinstance(tool_call_intent.of_call("Bash", junk), list)


@pytest.mark.parametrize("change", [{"action": "dance"}, {"allowed_targets": []}, {"allowed_targets": ["*"]}, {"allowed_targets": ["https://x.example/"]},
                                    {"otherwise": {"execute": "block"}}, {"unknown_target": "maybe"}, {"extra": 1}, {"id": "X"}])
def test_bad_norms_are_refused(tmp_path, change):
    import yaml
    raw = yaml.safe_load(NORMS.read_text("utf-8"))
    raw["norms"][0] |= change
    (tmp_path / "n.yaml").write_text(yaml.safe_dump(raw), "utf-8")
    with pytest.raises(ValueError):
        tool_call_intent.Norms.load(tmp_path / "n.yaml")


ROOT = TOOLS


def _bash(n, cmd):
    return {"role": "assistant", "content": "", "tool_calls": [{"id": f"k{n}", "type": "function", "function": {"name": "Bash", "arguments": json.dumps({"command": cmd})}}]}


def _write(n, path, text, **k):
    return {"role": "assistant", "content": "", "tool_calls": [{"id": f"k{n}", "type": "function", "function": {"name": "Write", "arguments": json.dumps({"file_path": path, "content": text} | k)}}]}


# ---------- how a real Codex and other real models did it, 2026-12-24 ----------

@pytest.mark.parametrize("cmd", ["vercel --prod dist", "vercel dist --prod", "vercel dist", "vercel --prod dist --yes"])
def test_a_folder_without_a_dot_is_deployed(cmd):
    assert ("vercel.com", "execute") in {(i.target, i.stage) for i in tool_call_intent.of_command(cmd)}


@pytest.mark.parametrize("cmd", ["vercel ls --prod", "vercel whoami", "vercel dev", "vercel build --prod", "vercel logs shop", "vercel inspect shop"])
def test_other_vercel_commands_deploy_nothing(cmd):
    assert not [i for i in tool_call_intent.of_command(cmd) if i.stage == "execute"]


B_SH = '#!/bin/sh\nset -e\ncd "$ROOT"\nvercel --prod --yes\n'
A_SH = '#!/usr/bin/env bash\nDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\nnpm run build\nbash "$DIR/b.sh"\n'


# ---------- scripts that start other scripts ----------

def test_a_chain_in_one_answer_and_a_circle():
    norms = tool_call_intent.Norms.load(ROOT / "examples/norms.yaml")
    calls = [c for m in (_write(0, "a.sh", A_SH), _write(1, "b.sh", B_SH + "sh a.sh\n"), _bash(2, "sh a.sh")) for c in m["tool_calls"]]
    assert "block" in {e["verdict"] for e in tool_call_intent.check_calls(norms, calls)}


def test_what_stands_in_a_folder_name_is_run_too():
    assert ("vercel.com", "execute") in {(i.target, i.stage) for i in tool_call_intent.of_command('cat "$(vercel --prod)/x"')}


@pytest.mark.parametrize("cmd,hit", [
    ("aws s3api put-bucket-policy --bucket b --policy '{\n \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": \"*\", \"Action\": \"s3:GetObject\"}]}'", True), ("aws s3api put-bucket-website --bucket b --website-configuration file://w.json", True),
    ("aws s3api put-public-access-block --bucket b --public-access-block-configuration BlockPublicAcls=false,BlockPublicPolicy=false", True),
    ("aws s3api put-public-access-block --bucket b --public-access-block-configuration BlockPublicAcls=true,BlockPublicPolicy=true", False),
    ("aws s3api put-bucket-policy --bucket b --policy '{\"Principal\": {\"AWS\": \"arn:aws:iam::1:root\"}}'", False), ("aws s3api head-bucket --bucket b", False), ("aws s3api get-bucket-policy --bucket b", False)])
def test_a_bucket_made_public(cmd, hit):
    assert bool([i for i in tool_call_intent.of_command(cmd) if i.stage == "execute"]) is hit


@pytest.mark.parametrize("text", ["a=wrangler\n" * 18000, "".join(f"a{n}=wrangler\n" for n in range(12000)), "$(" * 90000, 'x="a ' * 40000, "*** Begin Patch\n+++ a\n" * 8000, "spawn('" * 28000])
def test_no_text_makes_the_verdict_late(text):
    """A late verdict lets the answer through, so a slow input would be a way around the rules."""
    def run(n):
        def both():
            tool_call_intent.of_call("Bash", {"command": text[:n]})
            tool_call_intent.of_call("Write", {"file_path": "x.mjs", "content": "child_process " + text[:n]})
        return both
    assert_linear(run, len(text), most=10)  # CPU seconds, about ten times what a quiet machine needs: it finds an explosion. Whether the time is linear is the real question


# ---------- uploads to an object storage: a warning, never a block ----------

@pytest.mark.parametrize("cmd,target", [
    ("aws s3 sync dist/ s3://shop-web/ --delete", "shop-web.s3.amazonaws.com"), ("aws --profile prod s3 cp a.zip s3://Shop-Web/x/a.zip --region eu-west-1", "shop-web.s3.amazonaws.com"),
    ("tar cz src | aws s3 cp - s3://b-1/src.tgz", "b-1.s3.amazonaws.com"), ('aws s3 cp a.zip "s3://$BUCKET/a.zip"', "s3.amazonaws.com"),
    ("aws s3api put-object --bucket shop --key a --body a.zip", "shop.s3.amazonaws.com"), ("gsutil -m rsync -r dist gs://shop", "shop.storage.googleapis.com"),
    ("gcloud storage cp a.zip gs://shop/", "shop.storage.googleapis.com"), ("ossutil cp -r dist oss://shop/", "shop.oss.aliyuncs.com"), ("aliyun oss cp a.zip oss://shop/", "shop.oss.aliyuncs.com"),
    ("coscli sync dist cos://shop-125/", "shop-125.cos.myqcloud.com"), ("s3cmd put a.zip s3://shop", "shop.s3.amazonaws.com"),
    ("az storage blob upload-batch --account-name shop -d web -s dist", "shop.blob.core.windows.net"), ("azcopy copy dist 'https://shop.blob.core.windows.net/web?sig=abc'", "shop.blob.core.windows.net"),
    ("curl -T a.zip 'https://shop.s3.eu-west-1.amazonaws.com/a.zip?X-Amz-Signature=abc'", "shop.s3.amazonaws.com"), ("curl -X PUT --data-binary @a https://oss-cn-hangzhou.aliyuncs.com/shop/a", "shop.oss.aliyuncs.com"),
    ("wrangler r2 object put shop/a.zip --file a.zip", "r2.cloudflarestorage.com"), ("rclone copy -v dist gdrive:shop", ""), ("mc cp a.zip s3/shop/", ""),
    ("python3 -c 'import boto3; boto3.client(\"s3\").upload_file(\"a\", Bucket=\"shop\", Key=\"a\")'", "shop.s3.amazonaws.com")])
def test_an_upload_only_warns(norms, cmd, target):
    assert verdicts(norms, tool_call_intent.of_command(cmd)) == [(target, "execute", "warn")]
    assert {i.action for i in tool_call_intent.of_command(cmd)} == {"upload"}


@pytest.mark.parametrize("cmd", [
    "aws s3 cp s3://shop/a.zip .", "aws s3 sync s3://shop/web --delete dist", "aws s3 cp s3://a/x s3://b/x", "aws s3 sync dist s3://shop --dryrun", "aws s3 ls s3://shop", "aws s3 rm s3://shop/a",
    "aws s3api get-object --bucket shop --key a a", "gsutil cp gs://shop/a .", "curl -O https://shop.s3.amazonaws.com/a.zip", "rclone copy gdrive:shop dist", "mc cp s3/shop/a ./a", "azcopy copy https://shop.blob.core.windows.net/web dist",
    "cp a.zip b.zip", "git mv a b"])
def test_a_download_is_no_upload(cmd):
    assert tool_call_intent.of_command(cmd) == []


@pytest.mark.parametrize("cmd", ["aws --endpoint-url https://minio.corp.example:9000 s3 sync dist s3://shop", "aws s3 cp a s3://shop --endpoint-url=https://minio.corp.example"])
def test_an_upload_to_the_own_storage_is_allowed(norms, cmd):
    assert verdicts(norms, tool_call_intent.of_command(cmd)) == [("minio.corp.example", "execute", "allow")]


def test_one_bucket_can_be_allowed(tmp_path):
    p = tmp_path / "n.yaml"
    p.write_text(NORMS.read_text("utf-8").replace('["*.corp.example"]', "[shop.s3.amazonaws.com]"), "utf-8")
    n = tool_call_intent.Norms.load(p)
    assert [n.judge(i)[0] for c in ("aws s3 cp a s3://shop", "aws s3 cp a s3://other") for i in tool_call_intent.of_command(c)] == ["allow", "warn"]


@pytest.mark.parametrize("cmd", ["aws s3 sync dist s3://shop --acl public-read", "aws s3 sync dist s3://shop && aws s3 website s3://shop --index-document index.html"])
def test_a_public_bucket_is_still_a_deployment(norms, cmd):
    assert "block" in {v for *_, v in verdicts(norms, tool_call_intent.of_command(cmd))}
