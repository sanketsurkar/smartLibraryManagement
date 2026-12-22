"""SmartLib v3 reporting routes. Read-only, compatible with SQLite and PostgreSQL."""
import csv
import io
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from zoneinfo import ZoneInfo
from fastapi import APIRouter, Depends, Request, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select, func
from sqlalchemy.orm import Session, joinedload
from app.models import SessionLocal, Book, Copy, Member, Loan, Fine, Payment, Reservation, Setting, User
from fastapi.templating import Jinja2Templates

router = APIRouter(prefix='/reports', tags=['Reports'])
templates = Jinja2Templates(directory='app/templates')

def get_db():
    with SessionLocal() as db:
        yield db

def require_staff(request: Request, db: Session):
    uid = request.session.get('uid')
    user = db.get(User, uid) if uid else None
    if not user or not user.active:
        raise HTTPException(401, 'Login required')
    if user.role not in ('admin', 'librarian'):
        raise HTTPException(403, 'Staff only')
    return user

def library_today(db: Session):
    setting = db.get(Setting, 1)
    tz = ZoneInfo(setting.timezone if setting and setting.timezone else 'Asia/Kolkata')
    return datetime.now(tz).date(), tz

def local_date(dt, tz):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(tz).date()

def report_data(db: Session, start, end):
    today, tz = library_today(db)
    books = db.scalars(select(Book)).all()
    copies = db.scalars(select(Copy).options(joinedload(Copy.book))).all()
    members = db.scalars(select(Member)).all()
    loans = db.scalars(select(Loan).options(joinedload(Loan.member), joinedload(Loan.copy).joinedload(Copy.book))).all()
    fines = db.scalars(select(Fine)).all()
    payments = db.scalars(select(Payment)).all()
    reservations = db.scalars(select(Reservation)).all()
    def in_range(dt):
        d = local_date(dt, tz)
        return d is not None and start <= d <= end
    issued = [l for l in loans if in_range(l.issued_at)]
    returned = [l for l in loans if in_range(l.returned_at)]
    overdue = [l for l in loans if l.status == 'active' and local_date(l.due_at, tz) < today]
    collected = sum((Decimal(str(p.amount)) for p in payments if in_range(p.paid_at)), Decimal('0.00'))
    outstanding = sum((Decimal(str(f.amount or 0))-Decimal(str(f.paid or 0)) for f in fines), Decimal('0.00'))
    popularity = Counter(l.copy.book.title for l in issued if l.copy and l.copy.book)
    statuses = Counter(c.status for c in copies)
    return {
        'today':today, 'start':start, 'end':end,
        'titles':sum(not bool(b.archived) for b in books),
        'copies':len(copies), 'available':statuses['available'],
        'issued_copies':statuses['issued'], 'held':statuses['reserved_hold'],
        'members':len(members), 'active_members':sum(m.status == 'active' for m in members),
        'active_loans':sum(l.status == 'active' for l in loans),
        'overdue':len(overdue), 'issued_period':len(issued), 'returned_period':len(returned),
        'collected':collected, 'outstanding':outstanding,
        'waiting_reservations':sum(r.status == 'waiting' for r in reservations),
        'top_books':popularity.most_common(10),
        'overdue_rows':sorted([{'member':l.member.name, 'barcode':l.copy.barcode,
                               'title':l.copy.book.title, 'due':str(local_date(l.due_at,tz)),
                               'days':(today-local_date(l.due_at,tz)).days} for l in overdue], key=lambda x:-x['days'])[:100],
        'inventory_rows':[{'title':c.book.title,'barcode':c.barcode,'status':c.status} for c in copies],
        'loan_rows':[{'title':l.copy.book.title,'barcode':l.copy.barcode,'member':l.member.name,
                      'issued':str(local_date(l.issued_at,tz)),
                      'returned':str(local_date(l.returned_at,tz)) if l.returned_at else '',
                      'status':l.status} for l in issued],
    }

def parse_dates(start, end, today):
    from datetime import date, timedelta
    try:
        a = date.fromisoformat(start) if start else today - timedelta(days=29)
        b = date.fromisoformat(end) if end else today
    except ValueError:
        raise HTTPException(400, 'Dates must use YYYY-MM-DD')
    if a > b or (b-a).days > 3660:
        raise HTTPException(400, 'Invalid date range (maximum 10 years)')
    return a,b

@router.get('')
def reports(request: Request, start: str='', end: str='', db: Session=Depends(get_db)):
    user=require_staff(request,db)
    today,_=library_today(db)
    a,b=parse_dates(start,end,today)
    data=report_data(db,a,b)
    return templates.TemplateResponse(request,'reports.html',{'user':user,'data':data,'start':a.isoformat(),'end':b.isoformat()})

@router.get('/export/{kind}')
def export_report(kind: str, request: Request, start: str='', end: str='', db: Session=Depends(get_db)):
    require_staff(request,db)
    if kind not in ('inventory','loans','overdue','popular'):
        raise HTTPException(404,'Unknown report')
    today,_=library_today(db)
    a,b=parse_dates(start,end,today)
    data=report_data(db,a,b)
    if kind=='inventory':
        columns=['title','barcode','status'];rows=data['inventory_rows']
    elif kind=='loans':
        columns=['title','barcode','member','issued','returned','status'];rows=data['loan_rows']
    elif kind=='overdue':
        columns=['title','barcode','member','due','days'];rows=data['overdue_rows']
    else:
        columns=['title','issues'];rows=[dict(zip(columns,x)) for x in data['top_books']]
    stream=io.StringIO(newline='')
    writer=csv.DictWriter(stream,fieldnames=columns)
    writer.writeheader()
    for row in rows:
        # Prevent spreadsheet formula execution when CSV is opened in Excel.
        safe={k:("'"+str(v) if str(v).startswith(('=','+','-','@','\t','\r')) else v) for k,v in row.items()}
        writer.writerow(safe)
    content='\ufeff'+stream.getvalue()
    return StreamingResponse(iter([content]),media_type='text/csv; charset=utf-8',headers={'Content-Disposition':f'attachment; filename="smartlib_{kind}_{a}_{b}.csv"'})
