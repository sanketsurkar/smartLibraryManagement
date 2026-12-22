import os,sys
from sqlalchemy import text,select
from .models import engine,Base,SessionLocal,Setting,User,pg
from pwdlib import PasswordHash
if __name__=='__main__':
 cmd=sys.argv[1] if len(sys.argv)>1 else ''
 if cmd=='init-db':
  if pg:
   with engine.begin() as conn:
    conn.execute(text('CREATE SCHEMA IF NOT EXISTS smartlib_pro'))
    upgrades={
     'books':[('archived','BOOLEAN NOT NULL DEFAULT FALSE')],
     'audit_logs':[('actor_name','VARCHAR(150)'),('actor_role','VARCHAR(30)'),('details','TEXT')],
     'book_loans':[('issue_remark','TEXT'),('return_remark','TEXT'),('issued_by','VARCHAR(36)'),('returned_by','VARCHAR(36)')],
     'reservations':[('priority','INTEGER DEFAULT 0'),('copy_id','VARCHAR(36)'),('pickup_deadline','TIMESTAMPTZ'),('fulfilled_at','TIMESTAMPTZ'),('remark','TEXT')],
     'library_settings':[('hold_days','INTEGER DEFAULT 3'),('max_reservations','INTEGER DEFAULT 3')]
    }
    for table,columns in upgrades.items():
     for name,kind in columns:conn.execute(text(f'ALTER TABLE IF EXISTS smartlib_pro.{table} ADD COLUMN IF NOT EXISTS {name} {kind}'))
  Base.metadata.create_all(engine)
  with SessionLocal.begin() as db:
   if not db.get(Setting,1):db.add(Setting(id=1))
  print('SmartLib schema initialized/upgraded; public tables untouched')
 elif cmd=='create-admin':
  email=os.environ['ADMIN_EMAIL'].strip().lower();password=os.environ['ADMIN_PASSWORD']
  if len(password)<12:raise ValueError('Password must have 12+ characters')
  with SessionLocal.begin() as db:
   if db.scalar(select(User).where(User.email==email)):raise ValueError('Admin exists; use existing credentials')
   db.add(User(email=email,name='Administrator',password_hash=PasswordHash.recommended().hash(password),role='admin',active=True))
  print('Admin created')
 else:raise SystemExit('Usage: python -m app.cli init-db | create-admin')
