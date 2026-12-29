"""Write a redacted copy of a PDF. Requires PyMuPDF."""
import argparse
import os
import sys

import fitz

p = argparse.ArgumentParser()
p.add_argument("source")
p.add_argument("target")
p.add_argument("--term", action="append", required=True)
a = p.parse_args()

if os.path.exists(a.target):
    sys.exit("Target exists; choose another name.")

doc = fitz.open(a.source)
hits = 0
for page in doc:
    if not page.get_text().strip():
        print(f"page {page.number + 1}: no text layer, review by hand")
    for term in a.term:
        for box in page.search_for(term):
            page.add_redact_annot(box, fill=(0, 0, 0))
            hits += 1
    page.apply_redactions()
doc.set_metadata({})
doc.save(a.target, garbage=4, deflate=True)
print(f"{hits} places redacted")
