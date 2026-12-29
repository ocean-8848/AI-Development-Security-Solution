"""Validate an expense CSV and optionally submit it."""
import argparse
import csv
import json
import os
import sys
import urllib.request
from collections import defaultdict
from decimal import Decimal, InvalidOperation

API = "https://expenses.example.com/v1/reports"
FIELDS = ["date", "category", "amount", "currency", "note"]


def load(path):
    good, bad = [], []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for n, row in enumerate(csv.DictReader(f), 2):
            try:
                if Decimal(row["amount"]) <= 0:
                    raise ValueError("amount must be positive")
                good.append({k: row[k] for k in FIELDS})
            except (KeyError, InvalidOperation, ValueError) as e:
                bad.append((n, str(e)))
    return good, bad


def main():
    p = argparse.ArgumentParser()
    p.add_argument("csv_file")
    p.add_argument("--submit", action="store_true")
    args = p.parse_args()
    rows, bad = load(args.csv_file)
    totals = defaultdict(Decimal)
    for r in rows:
        totals[r["currency"]] += Decimal(r["amount"])
    print(f"{len(rows)} valid rows, {len(bad)} rejected")
    for cur, total in totals.items():
        print(f"  {cur} {total}")
    for n, why in bad:
        print(f"  line {n}: {why}")
    if not args.submit:
        return
    if bad:
        sys.exit("Fix the rejected rows before submitting.")
    token = os.environ.get("EXPENSE_API_TOKEN")
    if not token:
        sys.exit("EXPENSE_API_TOKEN is not set.")
    req = urllib.request.Request(
        API,
        data=json.dumps({"rows": rows}).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        print("Report number:", json.load(resp)["id"])


if __name__ == "__main__":
    main()
