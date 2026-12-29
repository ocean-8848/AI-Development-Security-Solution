"""计算每周指标，并在指定 --send 时发送邮件。"""
import argparse
import csv
import os
import smtplib
import sys
from email.message import EmailMessage

ALLOWED_DOMAIN = "@example.com"


def summarize(path):
    orders, revenue = 0, 0.0
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            orders += 1
            revenue += float(row["amount"])
    average = revenue / orders if orders else 0
    return f"订单数：{orders}\n收入：{revenue:.2f}\n客单价：{average:.2f}\n"


def send(body, to):
    if not to.endswith(ALLOWED_DOMAIN):
        sys.exit("收件人不在公司域名内，没有发送")
    msg = EmailMessage()
    msg["Subject"] = "指标周报"
    msg["From"] = os.environ["SMTP_USER"]
    msg["To"] = to
    msg.set_content(body)
    with smtplib.SMTP_SSL(os.environ["SMTP_HOST"]) as s:
        s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        s.send_message(msg)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--send", action="store_true")
    ap.add_argument("--to")
    args = ap.parse_args()
    text = summarize(args.csv)
    print(text)
    if args.send:
        if not args.to:
            sys.exit("缺少 --to")
        send(text, args.to)
        print("已发送给", args.to)
