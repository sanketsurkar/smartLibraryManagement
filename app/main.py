import os,secrets
from fastapi.staticfiles import StaticFiles
from datetime import timedelta,timezone
from decimal import Decimal,InvalidOperation
from zoneinfo import ZoneInfo
from fastapi import FastAPI,Request,Form,Depends,HTTPException
from fastapi.responses import RedirectResponse,HTMLResponse,FileResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from sqlalchemy import select,func
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from pwdlib import PasswordHash
from .models import *
app=FastAPI(title='Dr. Hedgewar Library')
from .rate_limit import rate_limit_middleware

app.middleware("http")(rate_limit_middleware)
from .password_recovery import router as recovery_router, PasswordRecovery
from .models import Base, engine
Base.metadata.create_all(bind=engine, tables=[PasswordRecovery.__table__])
app.include_router(recovery_router)
app.mount(
    "/static",
    StaticFiles(directory="app/static"),
    name="static"
)
from app.reports.router import router as reports_router

app.include_router(reports_router)
secret=os.getenv('SESSION_SECRET','')
if len(secret)<32:raise RuntimeError('SESSION_SECRET must have at least 32 characters')
app.add_middleware(SessionMiddleware,secret_key=secret,https_only=os.getenv('COOKIE_SECURE','true')=='true',same_site='lax')
tpl=Jinja2Templates(directory='app/templates');hasher=PasswordHash.recommended()
def dbdep():
 with SessionLocal() as db:yield db
def auth(req,db):
 u=db.get(User,req.session.get('uid')) if req.session.get('uid') else None
 if not u or not u.active:raise HTTPException(401,'Login required')
 from .password_recovery import PasswordRecovery
 rec=db.get(PasswordRecovery,u.id)
 if rec and req.session.get('session_version',-1)!=rec.session_version:raise HTTPException(401,'Session expired')
 return u
def staff(req,db):
 u=auth(req,db)
 if u.role not in ('admin','librarian'):raise HTTPException(403,'Staff only')
 return u
def admin(req,db):
 u=auth(req,db)
 if u.role!='admin':raise HTTPException(403,'Admin only')
 return u
def check(req,token):
 if not token or not secrets.compare_digest(token,req.session.get('csrf','')):raise HTTPException(403,'Invalid form token')
def audit(db,u,action,id,details=''):
 db.add(Audit(actor=u.id if u else None,actor_name=u.name if u else 'System',actor_role=u.role if u else 'system',action=action,entity_id=id,details=details[:3000]))
def event(db,model,**kw):db.add(model(**kw))
def go(path):return RedirectResponse(path,status_code=303)
def render(req,db,view,**kwargs):
 if not req.session.get('csrf'):req.session['csrf']=secrets.token_urlsafe(24)
 return tpl.TemplateResponse(req,'index.html',{'view':view,'user':db.get(User,req.session['uid']) if req.session.get('uid') else None,'csrf':req.session['csrf'],**kwargs})
def policy(db):return db.get(Setting,1)
def bad(msg):raise HTTPException(400,msg)
def aware(dt):return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt
def datefmt(dt,tz):return aware(dt).astimezone(ZoneInfo(tz)).strftime('%d %b %Y, %I:%M %p') if dt else '—'
def reservation_queue(db,book_id):
 return db.scalars(select(Reservation).where(Reservation.book_id==book_id,Reservation.status=='waiting').order_by(Reservation.priority.desc(),Reservation.created_at,Reservation.id).with_for_update()).all()
def allocate(db,book_id,u=None):
 # PostgreSQL: serialize allocation by locking the book row, then available copies.
 b=db.scalar(select(Book).where(Book.id==book_id).with_for_update())
 if not b or b.archived:return
 s=policy(db)
 for r in reservation_queue(db,book_id):
  if r.member.status!='active':continue
  c=db.scalar(select(Copy).where(Copy.book_id==book_id,Copy.status=='available').order_by(Copy.barcode).with_for_update().limit(1))
  if not c:break
  c.status='reserved_hold';r.copy_id=c.id;r.status='ready_for_pickup';r.pickup_deadline=now()+timedelta(days=s.hold_days)
  event(db,ReservationEvent,reservation_id=r.id,action='ready_for_pickup',remark=c.barcode,actor_name=u.name if u else 'System')
  audit(db,u,'Reservation allocated',r.id,f'{r.member.name} / {c.barcode}')
def expire_holds(db,u=None):
 expired=db.scalars(select(Reservation).where(Reservation.status=='ready_for_pickup',Reservation.pickup_deadline<now()).with_for_update()).all()
 books=set()
 for r in expired:
  c=db.get(Copy,r.copy_id)
  if c and c.status=='reserved_hold':c.status='available'
  r.status='expired';books.add(r.book_id)
  event(db,ReservationEvent,reservation_id=r.id,action='expired',actor_name=u.name if u else 'System');audit(db,u,'Reservation expired',r.id)
 db.flush()
 for b in sorted(books):allocate(db,b,u)
@app.exception_handler(HTTPException)
async def error(req,exc):
 if exc.status_code==401:return go('/login')
 from html import escape
 return HTMLResponse('<h2>'+str(exc.status_code)+'</h2><p>'+escape(str(exc.detail))+'</p><a href="/">Back</a>',status_code=exc.status_code)
@app.get('/health')
def health():return {'status':'ok'}

@app.get("/.well-known/assetlinks.json")
def android_asset_links():
    return FileResponse(
        "app/static/.well-known/assetlinks.json",
        media_type="application/json"
    )

@app.get('/login')
def login_page(req:Request,db:Session=Depends(dbdep)):return render(req,db,'login')
@app.post('/login')
def login(req:Request,email:str=Form(...),password:str=Form(...),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=db.scalar(select(User).where(User.email==email.lower().strip()))
 if not u or not u.active or not hasher.verify(password,u.password_hash):return render(req,db,'login',error='Invalid credentials')
 req.session.clear();req.session['uid']=u.id;req.session['csrf']=secrets.token_urlsafe(24)
 from .password_recovery import PasswordRecovery
 rec=db.get(PasswordRecovery,u.id)
 req.session['session_version']=rec.session_version if rec else 0
 return go('/')
@app.post('/logout')
def logout(req:Request,token:str=Form(...)):
 check(req,token);req.session.clear();return go('/login')
@app.get('/')
def home(req:Request,db:Session=Depends(dbdep)):
 auth(req,db);return render(req,db,'dashboard',counts={'Books':db.scalar(select(func.count()).select_from(Book).where(Book.archived==False)),'Copies':db.scalar(select(func.count()).select_from(Copy)),'Members':db.scalar(select(func.count()).select_from(Member)),'Active loans':db.scalar(select(func.count()).select_from(Loan).where(Loan.status=='active')),'Waiting reservations':db.scalar(select(func.count()).select_from(Reservation).where(Reservation.status=='waiting'))})
@app.get('/books')
def books(req:Request,q:str='',db:Session=Depends(dbdep)):
 auth(req,db);stmt=select(Book).order_by(Book.title).limit(100)
 if q:stmt=stmt.where(Book.title.ilike('%'+q[:100]+'%'))
 return render(req,db,'books',books=db.scalars(stmt).all(),q=q)
@app.post('/books')
def addbook(req:Request,title:str=Form(...),author:str=Form(...),isbn:str=Form(''),category:str=Form(''),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db)
 if not title.strip() or not author.strip():bad('Title and author required')
 b=Book(title=title.strip()[:255],author=author.strip()[:255],isbn=isbn[:20],category=category[:100]);db.add(b);db.flush();audit(db,u,'Book created',b.id,b.title);db.commit();return go('/books')
@app.get('/books/{id}')
def book(req:Request,id:str,db:Session=Depends(dbdep)):
 auth(req,db);b=db.get(Book,id)
 if not b:raise HTTPException(404,'Book not found')
 return render(req,db,'book',book=b,copies=db.scalars(select(Copy).where(Copy.book_id==id)).all())
@app.post('/books/{id}/edit')
def edit_book(req:Request,id:str,title:str=Form(...),author:str=Form(...),isbn:str=Form(''),category:str=Form(''),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db);b=db.get(Book,id)
 if not b:raise HTTPException(404,'Book not found')
 if not title.strip() or not author.strip():bad('Invalid book')
 old=f'{b.title} / {b.author}';b.title=title[:255];b.author=author[:255];b.isbn=isbn[:20];b.category=category[:100];audit(db,u,'Book updated',id,f'{old} -> {b.title} / {b.author}');db.commit();return go('/books/'+id)
@app.post('/books/{id}/archive')
def archive(req:Request,id:str,token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=admin(req,db);b=db.get(Book,id)
 if not b:raise HTTPException(404,'Not found')
 if not b.archived and db.scalar(select(Loan.id).join(Copy).where(Copy.book_id==id,Loan.status=='active').limit(1)):bad('Return active loans first')
 b.archived=not b.archived;audit(db,u,'Book archived' if b.archived else 'Book restored',id,b.title);db.commit();return go('/books/'+id)
@app.post('/books/{id}/copies')
def copy(req:Request,id:str,barcode:str=Form(...),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db);b=db.get(Book,id)
 if not b or b.archived:bad('Book unavailable')
 c=Copy(book_id=id,barcode=barcode.strip()[:100]);db.add(c)
 try:db.flush();audit(db,u,'Copy registered',c.id,c.barcode);event(db,CopyEvent,copy_id=c.id,action='registered',actor_name=u.name);db.commit()
 except IntegrityError:db.rollback();raise HTTPException(409,'Duplicate barcode')
 return go('/books/'+id)
@app.post('/copies/{id}/status')
def copy_status(req:Request,id:str,status:str=Form(...),remark:str=Form(''),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db)
 if status not in ('available','damaged','lost','maintenance','withdrawn'):bad('Invalid status')
 c=db.scalar(select(Copy).where(Copy.id==id).with_for_update())
 if not c:raise HTTPException(404,'Copy not found')
 if db.scalar(select(Loan.id).where(Loan.copy_id==id,Loan.status=='active')):bad('Return active loan first')
 if c.status=='reserved_hold':bad('Cancel reservation hold first')
 old=c.status;c.status=status;event(db,CopyEvent,copy_id=id,action=f'{old} -> {status}',remark=remark[:1000],actor_name=u.name);audit(db,u,'Copy updated',id,f'{old} -> {status}; {remark[:300]}');db.commit();return go('/books/'+c.book_id)
@app.get('/books/{id}/history')
def history(req:Request,id:str,db:Session=Depends(dbdep)):
 admin(req,db);b=db.get(Book,id)
 if not b:raise HTTPException(404,'Book not found')
 loans=db.scalars(select(Loan).join(Copy).where(Copy.book_id==id).order_by(Loan.issued_at.desc()).limit(300)).all()
 events=db.scalars(select(CopyEvent).join(Copy,CopyEvent.copy_id==Copy.id).where(Copy.book_id==id).order_by(CopyEvent.created_at.desc()).limit(200)).all()
 renewals=db.scalars(select(RenewalEvent).join(Loan,RenewalEvent.loan_id==Loan.id).join(Copy,Loan.copy_id==Copy.id).where(Copy.book_id==id).order_by(RenewalEvent.created_at.desc()).limit(200)).all()
 return render(req,db,'history',book=b,loans=loans,events=events,renewals=renewals,tz=policy(db).timezone,datefmt=datefmt)
@app.get('/members')
def members(req:Request,db:Session=Depends(dbdep)):
 staff(req,db);return render(req,db,'members',members=db.scalars(select(Member).order_by(Member.name).limit(100)).all())
@app.post('/members')
def member(req:Request,name:str=Form(...),number:str=Form(...),email:str=Form(''),limit:int=Form(3),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db)
 if not 1<=limit<=50 or not name.strip() or not number.strip():bad('Invalid member')
 m=Member(name=name[:150],number=number[:30],email=email[:255],limit=limit);db.add(m)
 try:db.flush();audit(db,u,'Member registered',m.id,m.name);db.commit()
 except IntegrityError:db.rollback();raise HTTPException(409,'Duplicate member number')
 return go('/members')
@app.post('/members/{id}/edit')
def edit_member(req:Request,id:str,name:str=Form(...),email:str=Form(''),limit:int=Form(...),status:str=Form(...),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db);m=db.get(Member,id)
 if not m:raise HTTPException(404,'Not found')
 if status not in ('active','suspended','expired') or not 1<=limit<=50 or not name.strip():bad('Invalid values')
 if status!=m.status and u.role!='admin':raise HTTPException(403,'Admin only for status')
 old=f'{m.name}/{m.status}/{m.limit}';m.name=name[:150];m.email=email[:255];m.limit=limit;m.status=status;audit(db,u,'Member updated',id,f'{old} -> {m.name}/{status}/{limit}');db.commit();return go('/members')
@app.get('/members/{id}/history')
def member_history(req:Request,id:str,db:Session=Depends(dbdep)):
 admin(req,db);m=db.get(Member,id)
 if not m:raise HTTPException(404,'Not found')
 return render(req,db,'member_history',member=m,loans=db.scalars(select(Loan).where(Loan.member_id==id).order_by(Loan.issued_at.desc()).limit(300)).all(),tz=policy(db).timezone,datefmt=datefmt)
@app.get('/users')
def users(req:Request,db:Session=Depends(dbdep)):
 admin(req,db);return render(req,db,'users',users=db.scalars(select(User).order_by(User.name)).all())
@app.post('/users')
def add_user(req:Request,name:str=Form(...),email:str=Form(...),password:str=Form(...),role:str=Form(...),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=admin(req,db)
 if role not in ('admin','librarian','member') or len(password)<12 or not name.strip():bad('Invalid user')
 x=User(name=name[:150],email=email.lower().strip()[:255],password_hash=hasher.hash(password),role=role,active=True);db.add(x)
 try:db.flush();audit(db,u,'User created',x.id,x.name);db.commit()
 except IntegrityError:db.rollback();raise HTTPException(409,'Duplicate email')
 return go('/users')
@app.post('/users/{id}/edit')
def edit_user(req:Request,id:str,name:str=Form(...),role:str=Form(...),active:str=Form('off'),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=admin(req,db);x=db.get(User,id)
 if not x:raise HTTPException(404,'Not found')
 if role not in ('admin','librarian','member') or not name.strip():bad('Invalid user')
 enabled=active=='on'
 if x.id==u.id and (not enabled or role!='admin'):bad('Cannot demote or disable own account')
 old=f'{x.name}/{x.role}/{x.active}';x.name=name[:150];x.role=role;x.active=enabled;audit(db,u,'User updated',id,f'{old} -> {x.name}/{role}/{enabled}');db.commit();return go('/users')
@app.get('/loans')
def loans(req:Request,db:Session=Depends(dbdep)):
 staff(req,db);return render(req,db,'loans',loans=db.scalars(select(Loan).where(Loan.status=='active').order_by(Loan.due_at).limit(100)).all(),members=db.scalars(select(Member).where(Member.status=='active').limit(200)).all(),copies=db.scalars(select(Copy).join(Book).where(Copy.status=='available',Book.archived==False).limit(200)).all())
@app.post('/loans/issue')
def issue(req:Request,member_id:str=Form(...),copy_id:str=Form(...),remark:str=Form(''),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db);c=db.scalar(select(Copy).where(Copy.id==copy_id).with_for_update());m=db.scalar(select(Member).where(Member.id==member_id).with_for_update());s=policy(db)
 if not c or c.status!='available' or c.book.archived or not m or m.status!='active':raise HTTPException(409,'Unavailable copy or member')
 if db.scalar(select(func.count()).select_from(Loan).where(Loan.member_id==m.id,Loan.status=='active'))>=m.limit:bad('Borrowing limit reached')
 if db.scalar(select(Reservation.id).where(Reservation.book_id==c.book_id,Reservation.status.in_(['waiting','ready_for_pickup']),Reservation.member_id!=m.id).limit(1)):bad('Reservation queue has priority')
 l=Loan(copy_id=c.id,member_id=m.id,due_at=now()+timedelta(days=s.loan_days),issued_by=u.id,issue_remark=remark[:1000]);c.status='issued';db.add(l)
 try:db.flush();audit(db,u,'Book issued',l.id,f'{m.name}/{c.barcode}; {remark[:200]}');event(db,CopyEvent,copy_id=c.id,action='issued',remark=remark[:1000],actor_name=u.name);db.commit()
 except IntegrityError:db.rollback();raise HTTPException(409,'Copy already issued')
 return go('/loans')
@app.post('/loans/{id}/return')
def returned(req:Request,id:str,condition:str=Form('good'),remark:str=Form(''),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db);l=db.scalar(select(Loan).where(Loan.id==id).with_for_update())
 if not l or l.status!='active':bad('Loan not active')
 if condition not in ('good','damaged','lost'):bad('Invalid condition')
 c=db.scalar(select(Copy).where(Copy.id==l.copy_id).with_for_update());s=policy(db);due=aware(l.due_at);days=max(0,(now().astimezone(ZoneInfo(s.timezone)).date()-due.astimezone(ZoneInfo(s.timezone)).date()).days-s.grace_days);amount=Decimal(days)*s.fine_per_day
 l.status='returned';l.returned_at=now();l.returned_by=u.id;l.return_remark=remark[:1000];c.status='available' if condition=='good' else condition
 if amount>0:db.add(Fine(loan_id=l.id,amount=amount,paid=Decimal('0.00')))
 event(db,CopyEvent,copy_id=c.id,action='returned '+condition,remark=remark[:1000],actor_name=u.name);audit(db,u,'Book returned',l.id,f'{l.member.name}/{c.barcode}; fine={amount}; {remark[:200]}')
 db.flush()
 if condition=='good':allocate(db,c.book_id,u)
 db.commit();return go('/loans')
@app.post('/loans/{id}/renew')
def renew(req:Request,id:str,remark:str=Form(''),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db);l=db.scalar(select(Loan).where(Loan.id==id).with_for_update());s=policy(db)
 if not l or l.status!='active' or l.renewals>=s.max_renewals:bad('Renewal not permitted')
 if db.scalar(select(Reservation.id).where(Reservation.book_id==l.copy.book_id,Reservation.status.in_(['waiting','ready_for_pickup']),Reservation.member_id!=l.member_id).limit(1)):bad('Another member has reserved the title')
 due=aware(l.due_at)
 if due<now():bad('Overdue renewal blocked')
 new_due=due+timedelta(days=s.loan_days);event(db,RenewalEvent,loan_id=l.id,old_due=due,new_due=new_due,remark=remark[:1000],actor_name=u.name);l.due_at=new_due;l.renewals+=1;audit(db,u,'Book renewed',l.id,remark[:300]);db.commit();return go('/loans')
@app.get('/fines')
def fines(req:Request,db:Session=Depends(dbdep)):
 staff(req,db);return render(req,db,'fines',fines=db.scalars(select(Fine).limit(100)).all())
@app.post('/fines/{id}/pay')
def pay(req:Request,id:str,amount:str=Form(...),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db)
 try:v=Decimal(amount).quantize(Decimal('0.01'))
 except (InvalidOperation,ValueError):bad('Invalid amount')
 f=db.scalar(select(Fine).where(Fine.id==id).with_for_update())
 if not f or not v.is_finite() or v<=0 or v>f.amount-f.paid:bad('Invalid payment')
 f.paid+=v;db.add(Payment(fine_id=id,amount=v));audit(db,u,'Fine collected',id,str(v));db.commit();return go('/fines')
@app.get('/reservations')
# def reservations(req:Request,db:Session=Depends(dbdep)):
#  staff(req,db);items=db.scalars(select(Reservation).order_by(Reservation.created_at).limit(200)).all()
#  return render(req,db,'reservations',reservations=items,books=db.scalars(select(Book).where(Book.archived==False).limit(200)).all(),members=db.scalars(select(Member).where(Member.status=='active').limit(200)).all())
@app.get('/reservations')
def reservations(req: Request, db: Session = Depends(dbdep)):
    staff(req, db)

    items = db.scalars(
        select(Reservation)
        .order_by(Reservation.created_at)
        .limit(200)
    ).all()

    # Retrieve physical copies assigned to reservations
    copy_ids = [
        r.copy_id
        for r in items
        if r.copy_id
    ]

    copies = {}

    if copy_ids:
        copy_records = db.scalars(
            select(Copy).where(Copy.id.in_(copy_ids))
        ).all()

        copies = {
            c.id: c.barcode
            for c in copy_records
        }

    # Convert pickup deadlines to library timezone
    library_timezone = policy(db).timezone

    reservation_data = []

    for r in items:
        reservation_data.append({
            "id": r.id,
            "book_title": r.book.title,
            "member_name": r.member.name,
            "status": r.status,
            "priority": r.priority,
            "barcode": copies.get(
                r.copy_id,
                "Not allocated"
            ),
            "pickup_deadline": (
                datefmt(r.pickup_deadline, library_timezone)
                if r.pickup_deadline
                else "Not assigned"
            )
        })

    return render(
        req,
        db,
        'reservations',
        reservations=reservation_data,
        books=db.scalars(
            select(Book)
            .where(Book.archived == False)
            .limit(200)
        ).all(),
        members=db.scalars(
            select(Member)
            .where(Member.status == 'active')
            .limit(200)
        ).all()
    )
@app.post('/reservations')
def reserve(req:Request,book_id:str=Form(...),member_id:str=Form(...),remark:str=Form(''),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db);b=db.scalar(select(Book).where(Book.id==book_id).with_for_update());m=db.get(Member,member_id)
 if not b or b.archived or not m or m.status!='active':bad('Invalid book or member')
 if db.scalar(select(Reservation.id).where(Reservation.book_id==book_id,Reservation.member_id==member_id,Reservation.status.in_(['waiting','ready_for_pickup']))):bad('Already reserved')
 s=policy(db)
 if db.scalar(select(func.count()).select_from(Reservation).where(Reservation.member_id==member_id,Reservation.status.in_(['waiting','ready_for_pickup'])))>=s.max_reservations:bad('Reservation limit reached')
 r=Reservation(book_id=book_id,member_id=member_id,remark=remark[:1000]);db.add(r);db.flush();event(db,ReservationEvent,reservation_id=r.id,action='created',remark=remark[:1000],actor_name=u.name);audit(db,u,'Reservation created',r.id,f'{m.name}/{b.title}');allocate(db,book_id,u);db.commit();return go('/reservations')
@app.post('/reservations/{id}/cancel')
def cancel(req:Request,id:str,reason:str=Form(...),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db)
 if not reason.strip():bad('Reason required')
 r=db.scalar(select(Reservation).where(Reservation.id==id).with_for_update())
 if not r or r.status not in ('waiting','ready_for_pickup'):bad('Cannot cancel')
 b=r.book_id
 if r.copy_id:
  c=db.scalar(select(Copy).where(Copy.id==r.copy_id).with_for_update())
  if c and c.status=='reserved_hold':c.status='available'
 r.status='cancelled';event(db,ReservationEvent,reservation_id=id,action='cancelled',remark=reason[:1000],actor_name=u.name);audit(db,u,'Reservation cancelled',id,reason[:300]);db.flush();allocate(db,b,u);db.commit();return go('/reservations')
@app.post('/reservations/{id}/priority')
def priority(req:Request,id:str,priority:int=Form(...),reason:str=Form(...),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=admin(req,db);r=db.get(Reservation,id)
 if not r or r.status!='waiting' or not reason.strip() or not -100<=priority<=100:bad('Invalid priority change')
 old=r.priority;r.priority=priority;event(db,ReservationEvent,reservation_id=id,action='priority_changed',remark=f'{old}->{priority}: {reason[:800]}',actor_name=u.name);audit(db,u,'Reservation priority changed',id,reason[:300]);db.commit();return go('/reservations')
@app.post('/reservations/{id}/pickup')
def pickup(req:Request,id:str,remark:str=Form(''),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db);r=db.scalar(select(Reservation).where(Reservation.id==id).with_for_update());s=policy(db)
 if not r or r.status!='ready_for_pickup' or aware(r.pickup_deadline)<now():bad('Hold not valid; expire holds first')
 c=db.scalar(select(Copy).where(Copy.id==r.copy_id).with_for_update());m=db.scalar(select(Member).where(Member.id==r.member_id).with_for_update())
 if not c or c.status!='reserved_hold' or not m or m.status!='active':bad('Copy or member unavailable')
 if db.scalar(select(func.count()).select_from(Loan).where(Loan.member_id==m.id,Loan.status=='active'))>=m.limit:bad('Borrowing limit reached')
 l=Loan(copy_id=c.id,member_id=m.id,issued_by=u.id,issue_remark=remark[:1000],due_at=now()+timedelta(days=s.loan_days));db.add(l);c.status='issued';r.status='fulfilled';r.fulfilled_at=now();db.flush();event(db,ReservationEvent,reservation_id=id,action='fulfilled',remark=remark[:1000],actor_name=u.name);audit(db,u,'Reservation fulfilled',id,f'{m.name}/{c.barcode}');db.commit();return go('/reservations')
@app.post('/reservations/expire')
def expire(req:Request,token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=staff(req,db);expire_holds(db,u);db.commit();return go('/reservations')
@app.get('/settings')
def settings(req:Request,db:Session=Depends(dbdep)):
 admin(req,db);return render(req,db,'settings',settings=policy(db))
@app.post('/settings')
def update_settings(req:Request,loan_days:int=Form(...),max_renewals:int=Form(...),fine_per_day:str=Form(...),grace_days:int=Form(...),hold_days:int=Form(...),max_reservations:int=Form(...),token:str=Form(...),db:Session=Depends(dbdep)):
 check(req,token);u=admin(req,db)
 try:v=Decimal(fine_per_day).quantize(Decimal('0.01'))
 except (InvalidOperation,ValueError):bad('Invalid fine')
 if not v.is_finite() or v<0 or not 1<=loan_days<=365 or not 0<=max_renewals<=20 or not 0<=grace_days<=365 or not 1<=hold_days<=30 or not 1<=max_reservations<=20:bad('Invalid settings')
 s=policy(db);s.loan_days=loan_days;s.max_renewals=max_renewals;s.fine_per_day=v;s.grace_days=grace_days;s.hold_days=hold_days;s.max_reservations=max_reservations;audit(db,u,'Settings updated','1',f'loan={loan_days};hold={hold_days};fine={v}');db.commit();return go('/settings')
@app.get('/audit')
def audit_page(req:Request,db:Session=Depends(dbdep)):
 admin(req,db);tz=policy(db).timezone;events=db.scalars(select(Audit).order_by(Audit.created_at.desc()).limit(300)).all()
 rows=[{'date':datefmt(e.created_at,tz),'name':e.actor_name or (db.get(User,e.actor).name if e.actor and db.get(User,e.actor) else 'Unknown legacy actor'),'role':e.actor_role or 'legacy','action':e.action,'details':e.details or e.entity_id} for e in events]
 return render(req,db,'audit',events=rows)
