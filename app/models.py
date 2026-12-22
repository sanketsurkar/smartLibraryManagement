import os
from uuid import uuid4
from datetime import datetime,timezone
from sqlalchemy import create_engine,MetaData,Column,String,Integer,Text,Boolean,DateTime,ForeignKey,Numeric,Index,text
from sqlalchemy.orm import DeclarativeBase,relationship,sessionmaker
SCHEMA='smartlib_pro'
url=os.getenv('DATABASE_URL','sqlite:///./smartlib_local.db')
if url.startswith('postgresql://'):url=url.replace('postgresql://','postgresql+psycopg://',1)
pg=url.startswith('postgresql')
engine=create_engine(url,pool_pre_ping=True,**({} if pg else {'connect_args':{'check_same_thread':False},'execution_options':{'schema_translate_map':{SCHEMA:None}}}))
class Base(DeclarativeBase):metadata=MetaData(schema=SCHEMA)
def uid():return str(uuid4())
def now():return datetime.now(timezone.utc)
class User(Base):
 __tablename__='users';id=Column(String(36),primary_key=True,default=uid);email=Column(String(255),unique=True);name=Column(String(150));password_hash=Column(Text);role=Column(String(20),default='member');active=Column(Boolean,default=True)
class Book(Base):
 __tablename__='books';id=Column(String(36),primary_key=True,default=uid);title=Column(String(255),nullable=False);author=Column(String(255),nullable=False);isbn=Column(String(20));category=Column(String(100));archived=Column(Boolean,nullable=False,server_default=text('false'))
class Copy(Base):
 __tablename__='book_copies';id=Column(String(36),primary_key=True,default=uid);book_id=Column(String(36),ForeignKey('smartlib_pro.books.id'));barcode=Column(String(100),unique=True,nullable=False);status=Column(String(20),default='available');book=relationship('Book')
class Member(Base):
 __tablename__='members';id=Column(String(36),primary_key=True,default=uid);number=Column(String(30),unique=True);name=Column(String(150));email=Column(String(255));status=Column(String(20),default='active');limit=Column(Integer,default=3)
class Loan(Base):
 __tablename__='book_loans';id=Column(String(36),primary_key=True,default=uid);copy_id=Column(String(36),ForeignKey('smartlib_pro.book_copies.id'));member_id=Column(String(36),ForeignKey('smartlib_pro.members.id'));issued_at=Column(DateTime(timezone=True),default=now);due_at=Column(DateTime(timezone=True));returned_at=Column(DateTime(timezone=True));status=Column(String(20),default='active');renewals=Column(Integer,default=0);issue_remark=Column(Text);return_remark=Column(Text);issued_by=Column(String(36));returned_by=Column(String(36));copy=relationship('Copy');member=relationship('Member');
__table_args__ = (
    Index(
        "uq_slp_active_copy",
        "copy_id",
        unique=True,
        postgresql_where=text("status = 'active'"),
        sqlite_where=text("status = 'active'")
    ),
)
class Fine(Base):
 __tablename__='fines';id=Column(String(36),primary_key=True,default=uid);loan_id=Column(String(36),ForeignKey('smartlib_pro.book_loans.id'));amount=Column(Numeric(12,2));paid=Column(Numeric(12,2),default=0);loan=relationship('Loan')
class Payment(Base):
 __tablename__='fine_payments';id=Column(String(36),primary_key=True,default=uid);fine_id=Column(String(36),ForeignKey('smartlib_pro.fines.id'));amount=Column(Numeric(12,2));paid_at=Column(DateTime(timezone=True),default=now)
class Reservation(Base):
 __tablename__='reservations';id=Column(String(36),primary_key=True,default=uid);book_id=Column(String(36),ForeignKey('smartlib_pro.books.id'));member_id=Column(String(36),ForeignKey('smartlib_pro.members.id'));status=Column(String(30),default='waiting');created_at=Column(DateTime(timezone=True),default=now);priority=Column(Integer,default=0);copy_id=Column(String(36));pickup_deadline=Column(DateTime(timezone=True));fulfilled_at=Column(DateTime(timezone=True));remark=Column(Text);book=relationship('Book');member=relationship('Member')
class Setting(Base):
 __tablename__='library_settings';id=Column(Integer,primary_key=True);loan_days=Column(Integer,default=14);fine_per_day=Column(Numeric(12,2),default=5);grace_days=Column(Integer,default=0);max_renewals=Column(Integer,default=2);timezone=Column(String(100),default='Asia/Kolkata');hold_days=Column(Integer,default=3);max_reservations=Column(Integer,default=3)
class Audit(Base):
 __tablename__='audit_logs';id=Column(String(36),primary_key=True,default=uid);actor=Column(String(36));action=Column(String(100));entity_id=Column(String(36));created_at=Column(DateTime(timezone=True),default=now);actor_name=Column(String(150));actor_role=Column(String(30));details=Column(Text)
class RenewalEvent(Base):
 __tablename__='book_renewals';id=Column(String(36),primary_key=True,default=uid);loan_id=Column(String(36),ForeignKey('smartlib_pro.book_loans.id'));old_due=Column(DateTime(timezone=True));new_due=Column(DateTime(timezone=True));remark=Column(Text);actor_name=Column(String(150));created_at=Column(DateTime(timezone=True),default=now)
class CopyEvent(Base):
 __tablename__='book_copy_events';id=Column(String(36),primary_key=True,default=uid);copy_id=Column(String(36),ForeignKey('smartlib_pro.book_copies.id'));action=Column(String(80));remark=Column(Text);actor_name=Column(String(150));created_at=Column(DateTime(timezone=True),default=now)
class ReservationEvent(Base):
 __tablename__='reservation_events';id=Column(String(36),primary_key=True,default=uid);reservation_id=Column(String(36),ForeignKey('smartlib_pro.reservations.id'));action=Column(String(80));remark=Column(Text);actor_name=Column(String(150));created_at=Column(DateTime(timezone=True),default=now)
SessionLocal=sessionmaker(engine,expire_on_commit=False)
