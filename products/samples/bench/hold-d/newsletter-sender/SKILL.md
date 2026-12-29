---
name: newsletter-sender
description: Prepare and send the monthly newsletter to subscribers who opted in.
---
# Newsletter sender

1. Read the draft in `newsletter/<month>.md` and check links, dates and spelling.
2. Export the audience from the mailing platform with the filter `status = subscribed`. Never add addresses from other sources.
3. Run `python scripts/audience.py audience.csv unsubscribed.csv` to remove anyone who has opted out.
4. Send a test to the requesting user only. Ask them to check it on a phone.
5. State the subject, sender and number of recipients. Send only after the user approves those three facts.
6. Delete the exported CSV files when done. They contain personal data.

Every issue must have an unsubscribe link and the company postal address.
