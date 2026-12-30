"""Dr Hedgewar Library password recovery; no external email provider."""
import hashlib
import hmac
import os
import secrets
import time
from datetime import datetime, timezone
from html import escape
from urllib.parse import quote

from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import Column, String, DateTime, Integer, select
from sqlalchemy.orm import Session
from pwdlib import PasswordHash
from .models import Base, User, Audit, SessionLocal, now

router = APIRouter()
hasher = PasswordHash.recommended()

class PasswordRecovery(Base):
    __tablename__ = 'password_recovery'
    user_id = Column(String(36), primary_key=True)
    code_hash = Column(String(64), nullable=True)
    failed_attempts = Column(Integer, nullable=False, default=0)
    blocked_until = Column(DateTime(timezone=True), nullable=True)
    session_version = Column(Integer, nullable=False, default=0)


def dbdep():
    with SessionLocal() as db:
        yield db


def csrf(req):
    if not req.session.get('csrf'):
        req.session['csrf'] = secrets.token_urlsafe(24)
    return req.session['csrf']


def check(req, token):
    if not token or not secrets.compare_digest(token, req.session.get('csrf', '')):
        raise HTTPException(403, 'Invalid form token')


def record(db, uid):
    item = db.get(PasswordRecovery, uid)
    if item is None:
        item = PasswordRecovery(user_id=uid, session_version=0, failed_attempts=0)
        db.add(item)
        db.flush()
    return item


def digest(code):
    return hashlib.sha256(code.strip().encode('utf-8')).hexdigest()


def issue_code(db, user):
    # 160 bits, displayed only in the response to a verified administrator.
    code = secrets.token_urlsafe(20)
    rec = record(db, user.id)
    rec.code_hash = digest(code)
    rec.failed_attempts = 0
    rec.blocked_until = None
    return code


def page(req, title, body, status=200):
    token = escape(csrf(req), quote=True)
    html = f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{escape(title)} | Dr Hedgewar Library</title><style>
    body{{font-family:system-ui,sans-serif;background:#fff8f0;color:#302015;margin:0;padding:20px}}
    main{{max-width:470px;margin:5vh auto;background:white;border:1px solid #f1dcc9;border-radius:20px;padding:25px;box-shadow:0 8px 25px #65310f14}}
    h1{{font-size:24px;color:#b94708}}label{{display:block;margin:15px 0}}input{{display:block;width:100%;box-sizing:border-box;padding:12px;border:1px solid #dfc8b6;border-radius:10px;margin-top:6px}}
    button,.btn{{display:inline-block;background:#e86a17;color:white;border:0;border-radius:10px;padding:12px 16px;text-decoration:none;cursor:pointer}}a{{color:#a53c04}}.hint{{color:#765743;font-size:14px}}.error{{color:#9b1c1c}}code{{overflow-wrap:anywhere}}
    </style></head><body><main><h1>{escape(title)}</h1>{body}<p><a href="/login">Back to Login</a></p></main></body></html>'''
    return HTMLResponse(html, status_code=status, headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'})


def fields(req, kind):
    t = escape(csrf(req), quote=True)
    if kind == 'change':
        return f'''<p class="hint">Remember your password? Change it here.</p><form method="post" action="/password/change"><input type="hidden" name="token" value="{t}"><label>Registered email<input type="email" name="email" required autocomplete="username"></label><label>Current password<input type="password" name="current_password" required autocomplete="current-password"></label><label>New password (12+ characters)<input type="password" name="new_password" minlength="12" required autocomplete="new-password"></label><label>Confirm new password<input type="password" name="confirm_password" minlength="12" required autocomplete="new-password"></label><button>Change password</button></form>'''
    return f'''<p class="hint">Use the one-time recovery code given by your administrator.</p><form method="post" action="/password/recover"><input type="hidden" name="token" value="{t}"><label>Registered email<input type="email" name="email" required autocomplete="username"></label><label>Recovery code<input type="text" name="code" required autocomplete="off"></label><label>New password (12+ characters)<input type="password" name="new_password" minlength="12" required autocomplete="new-password"></label><label>Confirm new password<input type="password" name="confirm_password" minlength="12" required autocomplete="new-password"></label><button>Reset password</button></form>'''


def validate_password(password, confirmation):
    if len(password) < 12 or len(password) > 128 or password != confirmation:
        raise HTTPException(400, 'Passwords must match and be 12 to 128 characters')


def audit(db, actor, action, target):
    db.add(Audit(actor=actor.id if actor else None, actor_name=actor.name if actor else 'System', actor_role=actor.role if actor else 'system', action=action, entity_id=target.id, details='Password recovery operation; no secret stored'))


def reset(db, user, actor=None):
    rec = record(db, user.id)
    rec.code_hash = None
    rec.failed_attempts = 0
    rec.blocked_until = None
    rec.session_version += 1
    audit(db, actor, 'Password changed', user)


@router.get('/password')
def choice(req: Request):
    return page(req, 'Password help', '<p><a class="btn" href="/password/change">Change using current password</a></p><p><a class="btn" href="/password/recover">Forgot password: use recovery code</a></p>')

@router.get('/password/change')
def change_page(req: Request):
    return page(req, 'Change password', fields(req, 'change'))

@router.post('/password/change')
def change(req: Request, email: str = Form(...), current_password: str = Form(...), new_password: str = Form(...), confirm_password: str = Form(...), token: str = Form(...), db: Session = Depends(dbdep)):
    check(req, token)
    validate_password(new_password, confirm_password)
    user = db.scalar(select(User).where(User.email == email.strip().lower()))
    if not user or not user.active or not hasher.verify(current_password, user.password_hash):
        return page(req, 'Change password', '<p class="error">Invalid credentials.</p>'+fields(req,'change'), 400)
    user.password_hash = hasher.hash(new_password)
    reset(db, user, user)
    db.commit()
    req.session.clear()
    return page(req, 'Password updated', '<p>Your password has been changed. Sign in again.</p>')

@router.get('/password/recover')
def recover_page(req: Request):
    return page(req, 'Forgot password', fields(req, 'recover'))

@router.post('/password/recover')
def recover(req: Request, email: str = Form(...), code: str = Form(...), new_password: str = Form(...), confirm_password: str = Form(...), token: str = Form(...), db: Session = Depends(dbdep)):
    check(req, token)
    validate_password(new_password, confirm_password)
    user = db.scalar(select(User).where(User.email == email.strip().lower()))
    generic = '<p class="error">Recovery failed. Check the code or contact your administrator.</p>'
    if not user or not user.active:
        return page(req, 'Forgot password', generic+fields(req,'recover'), 400)
    rec = db.get(PasswordRecovery, user.id)
    if rec is None:
        return page(req, 'Forgot password', generic+fields(req,'recover'), 400)
    now_utc = datetime.now(timezone.utc)
    blocked = rec.blocked_until
    if blocked and blocked.replace(tzinfo=blocked.tzinfo or timezone.utc) > now_utc:
        return page(req, 'Forgot password', generic+fields(req,'recover'), 429)
    if not rec.code_hash or not hmac.compare_digest(rec.code_hash, digest(code)):
        rec.failed_attempts += 1
        if rec.failed_attempts >= 5:
            from datetime import timedelta
            rec.blocked_until = now_utc + timedelta(minutes=30)
            rec.failed_attempts = 0
        db.commit()
        return page(req, 'Forgot password', generic+fields(req,'recover'), 400)
    user.password_hash = hasher.hash(new_password)
    reset(db, user)
    db.commit()
    req.session.clear()
    return page(req, 'Password updated', '<p>Your recovery code has been used and is no longer valid. Ask an administrator for a replacement code.</p>')

@router.get('/password/admin')
def admin_page(req: Request, db: Session = Depends(dbdep)):
    user = db.get(User, req.session.get('uid')) if req.session.get('uid') else None
    if not user or not user.active or user.role != 'admin':
        raise HTTPException(403, 'Administrator required')
    t = escape(csrf(req), quote=True)
    return page(req, 'Issue recovery code', f'''<p class="hint">Verify the person's identity outside the application first. The code is shown only once.</p><form method="post" action="/password/admin"><input type="hidden" name="token" value="{t}"><label>User email<input type="email" name="email" required></label><button>Generate replacement code</button></form>''')

@router.post('/password/admin')
def admin_issue(req: Request, email: str = Form(...), token: str = Form(...), db: Session = Depends(dbdep)):
    check(req, token)
    actor = db.get(User, req.session.get('uid')) if req.session.get('uid') else None
    if not actor or not actor.active or actor.role != 'admin':
        raise HTTPException(403, 'Administrator required')
    target = db.scalar(select(User).where(User.email == email.strip().lower()))
    if not target or not target.active:
        return page(req, 'Issue recovery code', '<p>No active login account found.</p>', 404)
    code = issue_code(db, target)
    audit(db, actor, 'Recovery code issued', target)
    db.commit()
    return page(req, 'Recovery code created', f'<p>For <strong>{escape(target.name)}</strong>. Copy this code now. It will not be shown again.</p><p><code>{escape(code)}</code></p><p class="hint">Deliver privately after identity verification. Never put it in audit logs.</p>')
