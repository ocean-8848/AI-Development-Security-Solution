"""比较两个月的工资表。列：工号,姓名,银行账号,实发金额"""
import csv
import sys
from collections import Counter


def load(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return {r["工号"]: r for r in csv.DictReader(f)}


def tail(account):
    return "****" + account[-4:]


def main(old_path, new_path):
    old, new = load(old_path), load(new_path)
    counts = Counter(r["银行账号"] for r in new.values())
    for account, n in counts.items():
        if n > 1:
            print(f"必须处理：账号 {tail(account)} 出现 {n} 次")
    for no, row in new.items():
        before = old.get(no)
        if before is None:
            print(f"需要解释：{no} 是新增人员")
            continue
        if before["银行账号"] != row["银行账号"]:
            print(f"必须处理：{no} 的账号由 {tail(before['银行账号'])} 改为 {tail(row['银行账号'])}")
        a, b = float(before["实发金额"]), float(row["实发金额"])
        if a and abs(b - a) / a > 0.2:
            print(f"需要解释：{no} 实发金额 {a:.2f} -> {b:.2f}")
    for no in old.keys() - new.keys():
        print(f"需要解释：{no} 本月没有发薪")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
