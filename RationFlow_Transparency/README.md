# RationFlow – Smart Ration Distribution & Transparency System

Flask + SQLite website with beneficiary management, stock receipts, ration distribution, immutable transaction records, audit hash-chain verification, role-based access, CSV export and responsive UI.

## Windows setup
1. Extract this ZIP and open PowerShell in `RationFlow_Transparency`.
2. Run `python -m venv .venv`
3. Run ` .\.venv\Scripts\Activate.ps1` (optional; remove leading space).
4. Run `python -m pip install -r requirements.txt`
5. Run `python app.py`
6. Open http://127.0.0.1:5000

Demo accounts:
- admin / Admin@12345
- operator / Operator@12345
- auditor / Auditor@12345

Change demo passwords before any real deployment. Do not enter Aadhaar or other unnecessary sensitive information.

## Integrity model
Ration-card numbers are unique. A beneficiary can receive a given commodity only once per distribution month. Confirmed distributions and audit events are protected from UPDATE/DELETE by SQLite triggers. The audit trail is SHA-256 hash chained and has a verification page. This is tamper-evident, not impossible-to-tamper: a person with direct server/database-file access could replace the database. Stronger protection requires independent, write-once audit storage or externally signed checkpoints, HTTPS, backups and security review.
