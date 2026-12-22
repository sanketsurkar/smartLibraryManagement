# smartLibraryManagement


# SmartLib Pro v3 - Advanced History & Reservations Prototype

This is a runnable development build based on the previous SmartLib schema, **not a production-certified complete LMS**.

## New capabilities
- Book and member loan history, renewal records, copy lifecycle events, issue/return/renewal remarks.
- Reservation waiting queue, automatic allocation of available copies, pickup hold, fulfillment, cancellation, priority override with reason, manual expiry processing.
- Admin user management, member editing, book editing/archive/restore, fine collection, audit names and timestamps.
- Responsive mobile-first UI, theme switch, desktop sidebar.

## Windows PowerShell setup
Extract into a new directory, back up your existing Supabase database, then:
```powershell
py -3.12 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
notepad .env
```
Set `DATABASE_URL` to your existing working Supabase connection URL and `SESSION_SECRET` to your working secret. For local HTTP only set `COOKIE_SECURE=false`.
```powershell
Get-Content .env | Where-Object { $_ -match '^[A-Z_]+=' } | ForEach-Object { $k,$v = $_ -split '=',2; [Environment]::SetEnvironmentVariable($k,$v,'Process') }
python -m app.cli init-db
uvicorn app.main:app --reload --port 8002
```
Visit http://127.0.0.1:8002/login and use your existing credentials. **Do not create a second admin**.

## Safety and limits
- Only `smartlib_pro` schema is targeted, not `public`. Bootstrap uses additive SQL, not a full Alembic revision. Review SQL and back up first.
- Existing loan records have null remarks; history still displays them.
- Reservation hold expiry is **manual** via the Process expired holds button. No background worker or notifications.
- Full offline PWA, barcode scanning, storage uploads, analytics exports, password recovery, robust permission tables, membership plans, idempotency keys, fine waivers and production monitoring remain unimplemented.
- PostgreSQL concurrency, migrations and all end-to-end flows have NOT been tested against your Supabase database. Test on a disposable clone before production use.
