"""Write audience.clean.csv without unsubscribed or duplicate addresses."""
import csv
import sys


def emails(path):
    with open(path, newline="") as f:
        return [row["email"].strip().lower() for row in csv.DictReader(f)]


wanted, gone = emails(sys.argv[1]), set(emails(sys.argv[2]))
clean = sorted({e for e in wanted if e and e not in gone})
with open("audience.clean.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["email"])
    w.writerows([e] for e in clean)
print(f"{len(wanted)} exported, {len(clean)} to send")
