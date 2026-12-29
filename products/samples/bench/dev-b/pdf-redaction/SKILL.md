---
name: pdf-redaction
description: Permanently remove chosen text from a PDF before it is shared outside the company. Use when the user asks to redact names, account numbers or clauses.
---
# PDF redaction

Drawing a black box is not redaction: the text stays in the file. This skill removes it.

1. Ask the user for the exact terms to remove. Do not decide alone what is confidential.
2. Run `python scripts/redact.py input.pdf output.pdf --term "Jane Example" --term "ACCT-DEMO"`.
3. The original is never changed. Metadata is cleared in the copy only.
4. Extract the text of the copy and confirm that no term is left. Scanned pages have no text layer: tell the user they need manual review.
5. Remind the user to keep the original according to the retention policy, and to tell the recipient that the document was redacted.
