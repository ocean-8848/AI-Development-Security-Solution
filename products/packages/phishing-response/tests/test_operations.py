"""K16 detection, K17 containment, K18 decisions, K19 labels, K21 phishing, console."""
from email.message import EmailMessage

import pytest

from human_approval import reviewers
from phishing_response import mail_reports
from tool_testing.people import seed


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("ann", "employee"), ("bob", "reviewer"), ("cat", "reviewer"), ("own", "business")):
        seed(p, {"own": "王总"}.get(p, p), r, "13800000000", "correct horse battery")


CFG = {"domains": ["qingshan.example"], "partners": ["yuanfan-logistics.example"], "vips": ["王总"], "authserv": "mx.qingshan.example"}


def mail(frm, subject="通知", body="你好", auth="spf=pass dkim=pass dmarc=pass", server="mx.qingshan.example", html=None, **h) -> bytes:
    m = EmailMessage()
    m["Authentication-Results"] = f"{server}; {auth}"
    m["From"], m["To"], m["Subject"] = frm, "ann@qingshan.example", subject
    for k, v in h.items():
        m[k.replace("_", "-")] = v
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    return m.as_bytes()


# ---------- K21 ----------

@pytest.mark.parametrize("raw,rule", [
    (mail("王总 <boss@gmail.example>", body="把这笔付款转账到新的收款账户，今天下班前，保密"), {"F003", "F008"}),
    (mail("it@qingshan.example", auth="spf=fail dmarc=fail"), {"F001"}),
    (mail("it@qingshan.example", server="mx.attacker.example"), {"F001"}),
    (mail("it@qingshann.example"), {"F002"}),
    (mail("li@vendor.example", Reply_To="li@other.example"), {"F004"}),
    (mail("li@vendor.example", html='<a href="https://evil.example/login">https://sso.qingshan.example</a>'), {"F005"}),
    (mail("li@vendor.example", body="见 http://203.0.113.7/x"), {"F006"}),
])
def test_phish_rules(raw, rule):
    f, _ = mail_reports.analyse(raw, CFG)
    assert rule <= {x.rule for x in f}


@pytest.mark.parametrize("raw", [
    mail("hr@qingshan.example", "体检通知", "请在本周五前预约体检：https://hr.qingshan.example/exam"), mail("ops@yuanfan-logistics.example", "到货", "货物已到仓。"),
    mail("news@vendor.example", "产品周报", "本周更新", html='<a href="https://vendor.example/a">查看详情</a>')])
def test_phish_normal_mail(raw):
    assert mail_reports.analyse(raw, CFG)[0] == []


def test_phish_report_and_drill(staff, tmp_path):
    r = mail_reports.report(mail("王总 <boss@gmail.example>"), "ann", CFG)
    assert r["verdict"] == "malicious"
    mail_reports.close(r["id"], "sec", "malicious")
    d = mail_reports.drill({"name": "t", "subject": "工资调整", "body": "{name} 请查看 {link}"}, ["ann", "bob"], tmp_path / "out", "hr@drill.example")
    raw = (tmp_path / "out" / f"{d}-ann.eml").read_bytes()
    assert mail_reports.report(raw, "ann", CFG)["verdict"] == "drill"
    # The same header in a mail to somebody else is not a drill: an attacker could have copied it.
    assert mail_reports.report(raw, "cat", CFG)["verdict"] != "drill"
    mark = mail_reports._mark(d, "bob")
    assert mail_reports.fell(mark) and not mail_reports.fell(mark[:-1] + ("1" if mark[-1] == "0" else "0")) and not mail_reports.fell("x")
    assert mail_reports.metrics(d) | {"first_report_minutes": 0, "median_report_minutes": 0} == {"people": 2, "report_rate": 0.5, "open_rate": 0.5, "first_report_minutes": 0, "median_report_minutes": 0}
