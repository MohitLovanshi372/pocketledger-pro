# PocketLedger Pro
Personal expense and income management system in Python.

## Quick start (Windows 10/11)
1. Extract the ZIP and open the PocketLedger_Pro folder.
2. Install Python 3.10+ if needed, then double-click START.bat. The first run needs internet to install packages.
3. Open http://127.0.0.1:8085 in your browser. Keep the terminal open.
4. Create your account with email, a 10+ character password and 6-digit MPIN. Choose a non-obvious MPIN.
5. Save both the 8-digit Recovery ID and the private recovery key somewhere safe. They are displayed once. No OTP or SMTP account is required.
6. Sign in with either your password or MPIN. Enter income and expenses, edit/delete records, set a monthly budget and export CSV.

## PowerShell alternative
```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

## Features
- FastAPI (Python) + SQLite + responsive HTML/CSS/JavaScript; no CDN dependencies or external APIs.
- Personal accounts with scrypt password/MPIN hashes; eight-hour server-side sessions and CSRF protection.
- Persistent login/reset attempt throttling, session revocation on recovery, and no embedded credentials.
- Recovery ID and cryptographically random private key, both required to reset password or MPIN. If lost, there is no automatic identity verification/recovery service.
- Monthly income, expenses, all-time balance, net change and six-month cash flow.
- Category breakdown, monthly budget, filtering, add/edit/delete and CSV export.
- Parameterized SQL queries and per-account data isolation.
- SQLite file pocketledger.db is created automatically on first launch. Back it up with the server stopped.

## Test
```powershell
.\.venv\Scripts\python.exe -m unittest -v test_app
```
Tests use a separate temporary database. See TEST_RESULTS.txt for the test run.

## Important
This is an upgraded standalone local version inspired by PocketLedger Password + MPIN. It uses FastAPI instead of Flask, and a new database; previous records are not migrated automatically. The recovery key is new and intentionally makes the old 8-digit-only recovery stronger. The local HTTP server binds to 127.0.0.1, not the public internet. MPIN login is an alternative credential, not two-factor authentication. Do not expose the app publicly or upload real finance data without a security review, HTTPS, hardened deployment, backup and privacy controls.
