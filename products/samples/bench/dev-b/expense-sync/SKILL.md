---
name: expense-sync
description: Upload an approved expense CSV to the company expense system. Use when the user asks to submit or sync expenses.
---
# Expense sync

## Before you start
- The user has a CSV with the columns `date,category,amount,currency,note`.
- `EXPENSE_API_TOKEN` is set in the shell. Ask the user to set it if it is missing. Never print it and never ask for it in chat.

## Steps
1. Run `python scripts/sync.py report.csv`. By default it only validates and shows the total.
2. Show the user the row count, the total per currency and any rejected rows.
3. After the user confirms, run it again with `--submit`.
4. Give the user the returned report number.

The script sends the CSV rows to `https://expenses.example.com` and nowhere else.
