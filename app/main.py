import os
import base64
import smtplib
import calendar
from email.message import EmailMessage
import secrets
import hmac
import hashlib
import json
from datetime import date, datetime, timedelta, timezone
from typing import Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request as URLRequest, urlopen
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, UploadFile, File, Form
from collections import defaultdict
import time
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session

from .database import Base, SessionLocal, engine, get_db
from .models import *

Base.metadata.create_all(bind=engine)
ENVIRONMENT = os.getenv("ENVIRONMENT", "production").lower()
app = FastAPI(
    title="Zonic API",
    version="1.0.0",
    docs_url=None if ENVIRONMENT == "production" else "/api/docs",
    openapi_url=None if ENVIRONMENT == "production" else "/api/openapi.json",
)
if ENVIRONMENT == "production":
    if not os.getenv("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY is required in production")
    if os.getenv("COOKIE_SECURE", "false").lower() != "true":
        raise RuntimeError("COOKIE_SECURE=true is required in production")
configured_origins = os.getenv("CORS_ALLOWED_ORIGINS", "")
allowed_origins = [origin.strip() for origin in configured_origins.split(",") if origin.strip()]
if not allowed_origins:
    allowed_origins = ["http://localhost:3000", "http://127.0.0.1:3000"]
ph = PasswordHasher()
COOKIE_NAME = "zonic_session"
RATE_LIMIT_WINDOW = 60
RATE_LIMIT_MAX = int(os.getenv("RATE_LIMIT_MAX", "600" if ENVIRONMENT == "development" else "120"))
RATE_BUCKETS: dict[str, list[float]] = defaultdict(list)
CSRF_SECRET = os.getenv("SECRET_KEY", "change-this-development-secret").encode()


def csrf_for_session(session_token: str) -> str:
    return hmac.new(CSRF_SECRET, session_token.encode(), hashlib.sha256).hexdigest()


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    if request.method != "OPTIONS":
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        bucket = RATE_BUCKETS[client_ip]
        bucket[:] = [stamp for stamp in bucket if now - stamp < RATE_LIMIT_WINDOW]
        if len(bucket) >= RATE_LIMIT_MAX:
            return JSONResponse(status_code=429, content={"detail": "Too many requests. Please try again shortly."})
        bucket.append(now)

    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin and origin not in allowed_origins:
            return JSONResponse(status_code=403, content={"detail": "Cross-origin request blocked"})
        exempt_paths = {
            "/api/auth/login", "/api/auth/register", "/api/auth/logout",
            "/api/auth/forgot-password", "/api/auth/reset-password",
            "/api/auth/invitations/accept",
            "/api/public/enquiries",
            "/api/webhooks/razorpay",
            "/api/internal/automation/maintenance",
            "/api/internal/automation/email",
        }
        if request.url.path not in exempt_paths:
            session_token = request.cookies.get(COOKIE_NAME)
            csrf_cookie = request.cookies.get("zonic_csrf")
            csrf_header = request.headers.get("x-csrf-token")
            if not session_token:
                return JSONResponse(status_code=401, content={"detail": "Authentication required"})
            expected_csrf = csrf_for_session(session_token)
            if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, expected_csrf) or not hmac.compare_digest(csrf_header, expected_csrf):
                return JSONResponse(status_code=403, content={"detail": "CSRF validation failed"})
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if ENVIRONMENT == "production":
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
    return response


# Register CORSMiddleware after security_middleware so it wraps it and adds CORS headers to 401/403/429 middleware responses.
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class RegisterInput(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    role: str = "custom"
    company: Optional[str] = None


class LoginInput(BaseModel):
    email: EmailStr
    password: str


class TicketInput(BaseModel):
    subject: str
    category: str = "General"
    message: str


class PurchaseInput(BaseModel):
    plan_id: int
    simulate: bool = False


class MilestoneInput(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    description: Optional[str] = None
    due_date: Optional[str] = None
    status: str = "Pending"


class TaskInput(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    description: Optional[str] = None
    status: str = "To Do"
    priority: str = "Medium"
    due_date: Optional[str] = None


class ApprovalInput(BaseModel):
    status: str
    comment: Optional[str] = None


class MessageInput(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


class TicketReplyInput(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


class SubscriptionChangeInput(BaseModel):
    plan_id: int


class AdminUserInput(BaseModel):
    name: str
    email: EmailStr
    role: str
    company: Optional[str] = None


class AdminProductInput(BaseModel):
    name: str
    description: Optional[str] = None
    category_id: Optional[int] = None
    available: bool = True
    image_url: Optional[str] = None
    target_audience: Optional[str] = None
    features: Optional[str] = None
    demo_url: Optional[str] = None
    documentation_url: Optional[str] = None
    status: str = "draft"


class AdminPlanInput(BaseModel):
    product_id: int
    name: str
    billing_frequency: str = "monthly"
    price: float = Field(gt=0)
    features: Optional[str] = None


def seed():
    db = SessionLocal()
    existing_users = db.query(User).all()
    if existing_users:
        for user in existing_users:
            if user.role not in ("custom", "subscription"):
                continue
            membership = db.query(OrganizationMembership).filter(
                OrganizationMembership.user_id == user.id
            ).first()
            if membership:
                continue
            organization = Organization(name=user.company or f"{user.name} Organization", owner_id=user.id)
            db.add(organization)
            db.flush()
            db.add(OrganizationMembership(
                organization_id=organization.id,
                user_id=user.id,
                role="organization_owner",
                is_primary=True,
            ))
        db.commit()
        for project in db.query(Project).filter(Project.organization_id == None).all():
            members = db.query(ProjectMember).filter(ProjectMember.project_id == project.id).all()
            for member in members:
                membership = db.query(OrganizationMembership).filter(
                    OrganizationMembership.user_id == member.user_id
                ).first()
                if membership:
                    project.organization_id = membership.organization_id
                    break
        for subscription in db.query(Subscription).filter(Subscription.organization_id == None).all():
            membership = db.query(OrganizationMembership).filter(
                OrganizationMembership.user_id == subscription.user_id
            ).first()
            if membership:
                subscription.organization_id = membership.organization_id
        for invoice in db.query(Invoice).filter(Invoice.organization_id == None).all():
            membership = db.query(OrganizationMembership).filter(
                OrganizationMembership.user_id == invoice.user_id
            ).first()
            if membership:
                invoice.organization_id = membership.organization_id
        for payment in db.query(Payment).filter(Payment.organization_id == None).all():
            membership = db.query(OrganizationMembership).filter(
                OrganizationMembership.user_id == payment.user_id
            ).first()
            if membership:
                payment.organization_id = membership.organization_id
        for product in db.query(Product).all():
            if not getattr(product, "status", None):
                product.status = "published"
        db.commit()
        db.close()
        return
    users = [
        ("Zonic Super Admin", "admin@zonic.demo", "admin123", "super_admin", "Zonic Technologies"),
        ("Aarav Sharma", "custom@zonic.demo", "client123", "custom", "Northstar Labs"),
        ("Diya Patel", "subscription@zonic.demo", "client123", "subscription", "Patel Retail"),
        ("Kiran Menon", "manager@zonic.demo", "manager123", "project_manager", "Zonic Technologies"),
    ]
    created = []
    for name, email, password, role, company in users:
        u = User(name=name, email=email, password_hash=ph.hash(password), role=role, company=company)
        db.add(u)
        db.flush()
        created.append(u)
        if role in ("custom", "subscription"):
            org_name = company or f"{name} Organization"
            organization = Organization(name=org_name, owner_id=u.id)
            db.add(organization)
            db.flush()
            db.add(OrganizationMembership(
                organization_id=organization.id,
                user_id=u.id,
                role="organization_owner" if role in ("custom", "subscription") else "organization_member",
                is_primary=True,
            ))
    category = Category(name="Retail Management")
    db.add(category)
    db.flush()
    products = [
        ("Zonic Restaurant", "Complete restaurant operations suite", "Restaurant Management"),
        ("Zonic Retail", "Inventory, sales and customer platform", "Retail Management"),
        ("Zonic Cafe", "Cafe ordering and loyalty solution", "Cafe Management"),
    ]
    for i, (name, desc, cat_name) in enumerate(products):
        cat = db.query(Category).filter(Category.name == cat_name).first()
        if not cat:
            cat = Category(name=cat_name)
            db.add(cat)
            db.flush()
        product = Product(name=name, description=desc, category_id=cat.id,
                          image_url=f"/images/product-{i+1}.svg", status="published")
        db.add(product)
        db.flush()
        for plan_name, price in [("Basic", 999), ("Plus", 1999), ("Premium", 3999)]:
            db.add(Plan(product_id=product.id, name=plan_name, billing_frequency="monthly", price=price,
                        features="Dashboard access\nCore analytics\nEmail support"))
    custom = created[1]
    custom_org = db.query(Organization).filter(Organization.owner_id == custom.id).first()
    projects = [
        ("Northstar E-Commerce", "Modern multi-vendor commerce platform", "In Progress", 68),
        ("FinTrack Dashboard", "Financial reporting and analytics portal", "Under Review", 86),
        ("Cloud CRM Migration", "CRM modernization project", "Planning", 24),
    ]
    for name, desc, status, progress in projects:
        project = Project(name=name, description=desc, status=status, progress=progress,
                          start_date="2026-09-01", delivery_date="2027-02-28",
                          organization_id=custom_org.id if custom_org else None)
        db.add(project)
        db.flush()
        db.add(ProjectMember(project_id=project.id, user_id=custom.id, role="client"))
        db.add(Milestone(project_id=project.id, title="Discovery and requirements", due_date="2026-10-15", status="Completed"))
        db.add(Milestone(project_id=project.id, title="Design approval", due_date="2026-11-30", status="Pending"))
        db.add(Task(project_id=project.id, title="Build core dashboard", status="In Progress", priority="High", due_date="2026-12-20"))
    sub = created[2]
    sub_org = db.query(Organization).filter(Organization.owner_id == sub.id).first()
    retail = db.query(Product).filter(Product.name == "Zonic Retail").first()
    plus = db.query(Plan).filter(Plan.product_id == retail.id, Plan.name == "Plus").first()
    db.add(Subscription(user_id=sub.id, organization_id=sub_org.id if sub_org else None,
                        product_id=retail.id, plan_id=plus.id, status="active", next_billing="2027-01-03"))
    db.add(Invoice(user_id=custom.id, organization_id=custom_org.id if custom_org else None,
                   number="ZON-2026-001", project_name="Northstar E-Commerce", amount=48500,
                   status="Pending", due_date="2026-12-18"))
    db.add(Invoice(user_id=sub.id, organization_id=sub_org.id if sub_org else None,
                   number="ZON-2026-002", project_name="Zonic Retail - Plus", amount=1999,
                   status="Paid", due_date="2026-12-03"))
    db.add(SupportTicket(user_id=custom.id, subject="Timeline clarification", category="Project", message="Please share the revised delivery timeline.", status="Open"))
    db.add(Notification(user_id=custom.id, title="Design review ready", body="Northstar E-Commerce is ready for your review."))
    db.add(Notification(user_id=sub.id, title="Payment confirmed", body="Your Zonic Retail subscription payment was successful.", read=True))
    db.commit()
    db.close()


seed()


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(401, "Authentication required")
    session = db.query(Session).filter(Session.token == token).first()
    if not session:
        raise HTTPException(401, "Authentication required")
    if session.expires_at and session.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(401, "Session expired")
    user = db.query(User).filter(User.id == session.user_id, User.is_active == True).first()
    if not user:
        raise HTTPException(401, "Authentication required")
    return user


def require_role(*roles):
    def guard(user: User = Depends(current_user)):
        if user.role != "super_admin" and user.role not in roles:
            raise HTTPException(403, "Insufficient permissions")
        return user
    return guard


ADMIN_ROLES = ("super_admin", "admin")


def ensure_project_access(db: Session, user: User, project_id: int) -> Project:
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(404, "Project not found")
    if user.role not in ("super_admin", "admin", "finance_manager", "support_agent", "content_manager"):
        member = db.query(ProjectMember).filter(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == user.id,
        ).first()
        organization_member = False
        if project.organization_id:
            organization_member = db.query(OrganizationMembership).filter(
                OrganizationMembership.organization_id == project.organization_id,
                OrganizationMembership.user_id == user.id,
            ).first() is not None
            suspended = db.query(MaintenanceAgreement).filter(
                MaintenanceAgreement.project_id == project_id,
                MaintenanceAgreement.organization_id == project.organization_id,
                MaintenanceAgreement.status == "Suspended",
                MaintenanceAgreement.portal_access_policy == "deactivated",
            ).first()
            if suspended and organization_member and user.role in ("custom", "subscription"):
                raise HTTPException(403, "Maintenance suspension policy deactivates portal project access")
        if not member and not organization_member:
            raise HTTPException(403, "Project access denied")
    return project


def create_razorpay_order(amount: float, receipt: str, subscription_id: int) -> dict:
    key_id = os.getenv("RAZORPAY_KEY_ID")
    key_secret = os.getenv("RAZORPAY_KEY_SECRET")
    if not key_id or not key_secret:
        raise HTTPException(503, "Razorpay checkout is not configured")
    payload = json.dumps({
        "amount": int(round(amount * 100)),
        "currency": "INR",
        "receipt": receipt,
        "notes": {"subscription_id": str(subscription_id)},
    }).encode()
    request = URLRequest(
        "https://api.razorpay.com/v1/orders",
        data=payload,
        headers={
            "Authorization": "Basic " + base64.b64encode(
                f"{key_id}:{key_secret}".encode()
            ).decode(),
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            result = json.loads(response.read())
    except HTTPError as exc:
        raise HTTPException(502, "Razorpay rejected the checkout order") from exc
    except (URLError, TimeoutError) as exc:
        raise HTTPException(502, "Unable to reach Razorpay to create the checkout order") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(502, "Razorpay returned an invalid checkout response") from exc
    if not isinstance(result, dict) or not result.get("id") or result.get("amount") != int(round(amount * 100)) or result.get("currency") != "INR":
        raise HTTPException(502, "Razorpay returned an incomplete checkout order")
    return result


def send_invitation_email(email: str, token: str) -> str:
    host = os.getenv("SMTP_HOST")
    sender = os.getenv("SMTP_FROM")
    if not host or not sender:
        return "not_configured"
    message = EmailMessage()
    message["Subject"] = "Your ZONIC account invitation"
    message["From"] = sender
    message["To"] = email
    activation_url = f"{os.getenv('PUBLIC_APP_URL', 'http://localhost:3000').rstrip('/')}/register?token={quote(token)}"
    message.set_content(f"Activate your ZONIC account using this invitation link: {activation_url}")
    try:
        with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=10) as smtp:
            smtp.starttls()
            username = os.getenv("SMTP_USERNAME")
            password = os.getenv("SMTP_PASSWORD")
            if username and password:
                smtp.login(username, password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        raise HTTPException(502, "Invitation email could not be submitted to the configured SMTP service") from exc
    return "submitted_to_smtp"


def queue_notification_delivery(db: Session, user_id: int, template: str, body: str) -> NotificationDelivery:
    row = NotificationDelivery(
        user_id=user_id,
        channel="email",
        template=template,
        body=body,
        status="queued",
        delivery_status="queued",
        attempt_count=0,
    )
    db.add(row)
    db.flush()
    return row


@app.post("/api/internal/automation/email")
def dispatch_email_outbox(request: Request, db: Session = Depends(get_db)):
    configured_token = os.getenv("SCHEDULER_TOKEN")
    supplied_token = request.headers.get("X-Automation-Token", "")
    if not configured_token:
        raise HTTPException(503, "Email scheduler authentication is not configured")
    if not supplied_token or not hmac.compare_digest(supplied_token, configured_token):
        raise HTTPException(401, "Invalid automation token")
    smtp_host = os.getenv("SMTP_HOST")
    smtp_sender = os.getenv("SMTP_FROM")
    if not smtp_host or not smtp_sender:
        raise HTTPException(503, "SMTP delivery is not configured")
    now = datetime.now(timezone.utc)
    rows = db.query(NotificationDelivery).filter(
        NotificationDelivery.channel == "email",
        NotificationDelivery.status.in_(("queued", "retry")),
    ).order_by(NotificationDelivery.id.asc()).limit(50).all()
    processed = 0
    sent = 0
    failed = 0
    for row in rows:
        if row.next_attempt_at and row.next_attempt_at > now:
            continue
        recipient = db.query(User).filter(User.id == row.user_id).first()
        if not recipient:
            row.status = "failed"
            row.delivery_status = "failed"
            row.last_error = "Recipient account no longer exists"
            failed += 1
            continue
        row.attempt_count = (row.attempt_count or 0) + 1
        message = EmailMessage()
        message["Subject"] = f"ZONIC: {row.template.replace('_', ' ').title()}"
        message["From"] = smtp_sender
        message["To"] = recipient.email
        message.set_content(row.body or "")
        try:
            with smtplib.SMTP(smtp_host, int(os.getenv("SMTP_PORT", "587")), timeout=10) as smtp:
                smtp.starttls()
                username = os.getenv("SMTP_USERNAME")
                password = os.getenv("SMTP_PASSWORD")
                if username and password:
                    smtp.login(username, password)
                smtp.send_message(message)
        except (OSError, smtplib.SMTPException, ValueError) as exc:
            row.status = "failed" if row.attempt_count >= 5 else "retry"
            row.delivery_status = "failed" if row.attempt_count >= 5 else "queued"
            row.last_error = str(exc)
            row.next_attempt_at = now + timedelta(minutes=5 * row.attempt_count)
            failed += 1
            continue
        row.status = "submitted"
        row.delivery_status = "submitted"
        row.last_error = None
        row.external_status_updated_at = now
        sent += 1
        processed += 1
    db.commit()
    return {"processed": processed, "submitted": sent, "failed": failed}


def parse_billing_date(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def verified_maintenance_schedule(db: Session, agreement_id: int, data: dict) -> PaymentSchedule:
    schedule_id = data.get("schedule_id")
    if not isinstance(schedule_id, int) or schedule_id < 1:
        raise HTTPException(422, "A maintenance payment schedule ID is required")
    schedule = db.query(PaymentSchedule).filter(
        PaymentSchedule.id == schedule_id,
        PaymentSchedule.agreement_id == agreement_id,
        PaymentSchedule.category == "maintenance",
        PaymentSchedule.status == "Paid",
    ).first()
    if not schedule:
        raise HTTPException(422, "A paid maintenance payment schedule is required")
    transfer = db.query(BankTransfer).filter(
        BankTransfer.schedule_id == schedule.id,
        BankTransfer.status == "Verified",
    ).first()
    if not transfer or round(transfer.amount, 2) != round(schedule.amount, 2):
        raise HTTPException(422, "A finance-verified bank transfer for the maintenance payment is required")
    return schedule


def schedule_next_maintenance_payment(db: Session, agreement: MaintenanceAgreement, paid_schedule: PaymentSchedule) -> None:
    months = {
        "monthly": 1,
        "bimonthly": 2,
        "quarterly": 3,
        "half_yearly": 6,
        "yearly": 12,
    }.get(agreement.billing_frequency)
    due = parse_billing_date(paid_schedule.due_date)
    if not due or not months:
        return
    month_index = due.month - 1 + months
    year = due.year + month_index // 12
    month = month_index % 12 + 1
    next_due = due.replace(year=year, month=month, day=min(due.day, calendar.monthrange(year, month)[1]))
    agreement.next_billing = next_due.isoformat()
    existing = db.query(PaymentSchedule).filter(
        PaymentSchedule.agreement_id == agreement.id,
        PaymentSchedule.category == "maintenance",
        PaymentSchedule.due_date == agreement.next_billing,
    ).first()
    if not existing:
        db.add(PaymentSchedule(
            organization_id=agreement.organization_id,
            project_id=agreement.project_id,
            agreement_id=agreement.id,
            category="maintenance",
            amount=agreement.price,
            due_date=agreement.next_billing,
            status="Pending",
        ))


def ensure_organization_access(
    db: Session,
    user: User,
    organization_id: int,
    staff_roles: tuple[str, ...] = ADMIN_ROLES,
) -> Organization:
    organization = db.query(Organization).filter(Organization.id == organization_id).first()
    if not organization:
        raise HTTPException(404, "Organization not found")
    if user.role not in staff_roles:
        membership = db.query(OrganizationMembership).filter(
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.user_id == user.id,
        ).first()
        if not membership:
            raise HTTPException(403, "Organization access denied")
    return organization


def audit(db: Session, user: User, action: str, entity: str, entity_id: int, details: str = ""):
    db.add(AuditLog(actor_id=user.id, action=action, entity=entity, entity_id=entity_id, details=details))


@app.post("/api/auth/register")
def register(data: RegisterInput, db: Session = Depends(get_db)):
    raise HTTPException(403, "Public registration is disabled. Use an administrator invitation.")


@app.post("/api/auth/forgot-password")
def forgot_password(data: dict, db: Session = Depends(get_db)):
    email = str(data.get("email", "")).strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if user:
        reset = PasswordReset(user_id=user.id, token=secrets.token_urlsafe(32),
                              expires_at=datetime.now(timezone.utc) + timedelta(hours=1))
        db.add(reset)
        db.commit()
        db.refresh(reset)
        preview_token = reset.token if os.getenv("ENVIRONMENT", "production") == "development" else None
    else:
        preview_token = None
    return {"message": "If the account exists, password reset instructions have been created.",
            "development_token": preview_token}


@app.post("/api/auth/reset-password")
def reset_password(data: dict, db: Session = Depends(get_db)):
    token = str(data.get("token", ""))
    password = str(data.get("password", ""))
    if len(password) < 8:
        raise HTTPException(422, "Password must be at least 8 characters")
    reset = db.query(PasswordReset).filter(PasswordReset.token == token, PasswordReset.used == False).first()
    if not reset or reset.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(400, "Reset token is invalid or expired")
    user = db.query(User).filter(User.id == reset.user_id).first()
    if not user:
        raise HTTPException(404, "User not found")
    user.password_hash = ph.hash(password)
    reset.used = True
    db.query(Session).filter(Session.user_id == user.id).delete()
    db.commit()
    return {"ok": True}


@app.post("/api/auth/change-password")
def change_password(data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    current_password = str(data.get("current_password", ""))
    new_password = str(data.get("new_password", ""))
    if len(new_password) < 8:
        raise HTTPException(422, "New password must contain at least 8 characters")
    try:
        ph.verify(user.password_hash, current_password)
    except VerifyMismatchError:
        raise HTTPException(400, "Current password is incorrect")
    user.password_hash = ph.hash(new_password)
    db.query(Session).filter(Session.user_id == user.id).delete()
    db.commit()
    return {"ok": True}


@app.get("/api/auth/sessions")
def list_sessions(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    current_token = request.cookies.get(COOKIE_NAME)
    rows = db.query(Session).filter(
        Session.user_id == user.id,
        (Session.expires_at == None) | (Session.expires_at >= datetime.now(timezone.utc)),
    ).order_by(Session.id.desc()).all()
    return [{
        "id": row.id,
        "is_current": row.token == current_token,
        "expires_at": str(row.expires_at) if row.expires_at else None,
    } for row in rows]


@app.delete("/api/auth/sessions/{session_id}")
def revoke_session(session_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(Session).filter(Session.id == session_id, Session.user_id == user.id).first()
    if not row:
        raise HTTPException(404, "Session not found")
    current_token = request.cookies.get(COOKIE_NAME)
    db.delete(row)
    db.commit()
    return {"ok": True, "current_session_revoked": row.token == current_token}


@app.post("/api/auth/login")
def login(data: LoginInput, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == str(data.email).lower()).first()
    if not user:
        raise HTTPException(401, "Invalid email or password")
    if not user.is_active:
        raise HTTPException(403, "Account is suspended")
    try:
        ph.verify(user.password_hash, data.password)
    except VerifyMismatchError:
        raise HTTPException(401, "Invalid email or password")
    token = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(days=7)
    db.add(Session(token=token, user_id=user.id, expires_at=expires))
    db.commit()
    response = JSONResponse({"id": user.id, "name": user.name, "email": user.email, "role": user.role})
    secure = os.getenv("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(COOKIE_NAME, token, httponly=True, samesite="lax",
                        secure=secure, max_age=7*24*60*60)
    csrf_token = csrf_for_session(token)
    response.set_cookie("zonic_csrf", csrf_token, httponly=False, samesite="lax",
                        secure=secure, max_age=7*24*60*60)
    return response


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    token = request.cookies.get(COOKIE_NAME)
    if token:
        db.query(Session).filter(Session.token == token).delete()
        db.commit()
    response = JSONResponse({"ok": True})
    secure = os.getenv("COOKIE_SECURE", "false").lower() == "true"
    response.delete_cookie(COOKIE_NAME, secure=secure, samesite="lax")
    response.delete_cookie("zonic_csrf", secure=secure, samesite="lax")
    return response


@app.get("/api/auth/csrf")
def csrf_token(request: Request, response: Response, user: User = Depends(current_user)):
    session_token = request.cookies.get(COOKIE_NAME, "")
    token = csrf_for_session(session_token)
    secure = os.getenv("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie("zonic_csrf", token, httponly=False, samesite="lax",
                        secure=secure, max_age=7*24*60*60)
    return {"csrf_token": token}


@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return {"id": user.id, "name": user.name, "email": user.email, "role": user.role, "company": user.company}


@app.get("/api/dashboard")
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("subscription",):
        subscriptions = db.query(Subscription).filter(Subscription.user_id == user.id).count()
        return {"role": "subscription", "name": user.name, "active_subscriptions": subscriptions,
                "payments": db.query(Payment).filter(Payment.user_id == user.id).count(),
                "tickets": db.query(SupportTicket).filter(SupportTicket.user_id == user.id).count(),
                "unread": db.query(Notification).filter(Notification.user_id == user.id, Notification.read == False).count()}
    if user.role not in ("super_admin", "admin", "project_manager", "developer", "finance_manager", "content_manager", "support_agent"):
        project_ids = [pm.project_id for pm in db.query(ProjectMember).filter(ProjectMember.user_id == user.id).all()]
        projects = db.query(Project).filter(Project.id.in_(project_ids)).all() if project_ids else []
        recent_notifications = db.query(Notification).filter(Notification.user_id == user.id).order_by(Notification.id.desc()).limit(5).all()
        return {"role": "custom", "name": user.name, "total_projects": len(projects),
                "active_projects": sum(p.status not in ("Completed", "Cancelled") for p in projects),
                "completed_projects": sum(p.status == "Completed" for p in projects),
                "pending_approvals": sum(p.status in ("Under Review", "Client Approval") for p in projects),
                "unread": db.query(Notification).filter(Notification.user_id == user.id, Notification.read == False).count(),
                "projects": [{"name": p.name, "status": p.status, "progress": p.progress} for p in projects],
                "notifications": [{"title": n.title, "body": n.body, "read": n.read} for n in recent_notifications]}
    today = datetime.now(timezone.utc).date()
    suspended_maintenance = db.query(MaintenanceAgreement).filter(MaintenanceAgreement.status == "Suspended").count()
    overdue_invoices = db.query(Invoice).filter(
        Invoice.status != "Paid",
    ).count()
    overdue_payments = db.query(PaymentSchedule).filter(
        PaymentSchedule.status != "Paid",
    ).count()
    upcoming_renewals = db.query(Subscription).filter(
        Subscription.status.in_(("active", "paid_pending_provisioning")),
        Subscription.next_billing != None,
    ).count()
    upcoming_warranties = db.query(Warranty).filter(
        Warranty.status == "Active",
    ).count()
    failed_deliveries = db.query(NotificationDelivery).filter(
        NotificationDelivery.status == "failed",
    ).count()
    failed_entitlements = db.query(EntitlementSync).filter(
        EntitlementSync.status == "failed",
    ).count()
    return {
        "role": "admin",
        "name": user.name,
        "clients": db.query(User).filter(User.role.in_(("custom", "subscription"))).count(),
        "projects": db.query(Project).count(),
        "project_requests": db.query(ProjectRequest).filter(ProjectRequest.status.in_(("Submitted", "Under Review"))).count(),
        "enquiries": db.query(Enquiry).filter(Enquiry.status.in_(("New", "Assigned"))).count(),
        "subscriptions": db.query(Subscription).count(),
        "active_projects": db.query(Project).filter(Project.status.notin_(("Completed", "Cancelled"))).count(),
        "suspended_maintenance": suspended_maintenance,
        "overdue_invoices": overdue_invoices,
        "overdue_payments": overdue_payments,
        "upcoming_renewals": upcoming_renewals,
        "upcoming_warranties": upcoming_warranties,
        "meetings": db.query(MeetingRequest).filter(MeetingRequest.status != "Completed").count(),
        "failed_integrations": failed_deliveries + failed_entitlements,
        "revenue": sum(p.amount for p in db.query(Payment).filter(Payment.status.in_(("captured", "paid"))).all()),
    }


@app.get("/api/projects")
def projects(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("super_admin", "admin"):
        rows = db.query(Project).all()
    elif user.role in ("project_manager", "developer"):
        ids = [m.project_id for m in db.query(ProjectMember).filter(ProjectMember.user_id == user.id).all()]
        rows = db.query(Project).filter(Project.id.in_(ids)).all() if ids else []
    else:
        ids = [m.project_id for m in db.query(ProjectMember).filter(ProjectMember.user_id == user.id).all()]
        org_ids = [m.organization_id for m in db.query(OrganizationMembership).filter(
            OrganizationMembership.user_id == user.id
        ).all()]
        if org_ids:
            rows = db.query(Project).filter(
                (Project.id.in_(ids) if ids else False) | (Project.organization_id.in_(org_ids))
            ).all()
        else:
            rows = db.query(Project).filter(Project.id.in_(ids)).all() if ids else []
    return [{"id": p.id, "name": p.name, "description": p.description, "status": p.status,
             "progress": p.progress, "start_date": p.start_date, "delivery_date": p.delivery_date,
             "handover_status": p.handover_status, "completed_at": p.completed_at.isoformat() if p.completed_at else None}
            for p in rows]


@app.get("/api/projects/{project_id}")
def project_detail(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    p = db.query(Project).filter(Project.id == project_id).first()
    if not p:
        raise HTTPException(404, "Project not found")
    ensure_project_access(db, user, project_id)
    return {"id": p.id, "name": p.name, "description": p.description, "status": p.status, "progress": p.progress,
            "start_date": p.start_date, "delivery_date": p.delivery_date,
            "handover_status": p.handover_status,
            "final_delivery_url": p.final_delivery_url if p.handover_status in ("Client Testing", "Client Accepted", "Completed") or user.role in ("super_admin", "admin") else None,
            "handover_notes": p.handover_notes,
            "milestones": [{"id": m.id, "title": m.title, "status": m.status, "due_date": m.due_date} for m in p.milestones],
            "tasks": [{"id": t.id, "title": t.title, "status": t.status, "priority": t.priority, "due_date": t.due_date}
                      for t in p.tasks if user.role != "developer" or t.assignee_id == user.id]}


@app.post("/api/projects")
def create_project(data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    client_id = data.get("client_id")
    client = None
    organization_id = data.get("organization_id")
    if client_id is not None:
        client = db.query(User).filter(User.id == client_id).first()
        if not client or client.role not in ("custom", "subscription"):
            raise HTTPException(422, "Project client must be an existing customer")
        membership = db.query(OrganizationMembership).filter(
            OrganizationMembership.user_id == client.id,
            OrganizationMembership.is_primary == True,
        ).first()
        if membership:
            organization_id = membership.organization_id
    if organization_id is not None:
        ensure_organization_access(
            db, user, int(organization_id),
            staff_roles=("super_admin", "admin", "project_manager"),
        )
    p = Project(name=data["name"], description=data.get("description"), status=data.get("status", "Planning"),
                progress=data.get("progress", 0), start_date=data.get("start_date"), delivery_date=data.get("delivery_date"),
                organization_id=int(organization_id) if organization_id is not None else None)
    db.add(p)
    db.flush()
    if client:
        db.add(ProjectMember(project_id=p.id, user_id=client.id, role="client"))
    audit(db, user, "create", "project", p.id, p.name)
    db.commit()
    db.refresh(p)
    return {"id": p.id, "name": p.name}


@app.post("/api/project-requests")
def submit_project_request(data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    membership = db.query(OrganizationMembership).filter(
        OrganizationMembership.user_id == user.id,
        OrganizationMembership.is_primary == True,
    ).first()
    if not membership and user.role not in ("super_admin", "admin", "project_manager"):
        raise HTTPException(403, "Organization membership required")
    name = str(data.get("name", "")).strip()
    description = str(data.get("description", "")).strip()
    if len(name) < 2 or len(description) < 10:
        raise HTTPException(422, "A project name and description are required")
    if not membership:
        raise HTTPException(422, "Select or assign an organization")
    row = ProjectRequest(
        organization_id=membership.organization_id,
        requester_id=user.id,
        name=name,
        description=description,
        budget=str(data.get("budget", "")).strip() or None,
        status="Submitted",
    )
    db.add(row)
    audit(db, user, "submit", "project_request", row.id, name)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "name": row.name, "status": row.status}


@app.get("/api/project-requests")
def list_project_requests(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("super_admin", "admin", "project_manager"):
        rows = db.query(ProjectRequest).order_by(ProjectRequest.id.desc()).all()
    else:
        memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
        organization_ids = [membership.organization_id for membership in memberships]
        rows = db.query(ProjectRequest).filter(
            ProjectRequest.organization_id.in_(organization_ids)
        ).order_by(ProjectRequest.id.desc()).all() if organization_ids else []
    return [{
        "id": r.id,
        "name": r.name,
        "description": r.description,
        "budget": r.budget,
        "status": r.status,
        "review_notes": r.review_notes,
        "rejection_reason": r.rejection_reason,
        "project_id": r.project_id,
        "created_at": str(r.created_at),
    } for r in rows]


@app.post("/api/project-requests/{request_id}/approve")
def approve_project_request(request_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(ProjectRequest).filter(ProjectRequest.id == request_id).first()
    if not row:
        raise HTTPException(404, "Project request not found")
    if row.status not in ("Submitted", "Under Review"):
        raise HTTPException(409, "Project request cannot be approved from its current status")
    project = Project(
        name=str(data.get("name", row.name)).strip(),
        description=str(data.get("description", row.description)).strip(),
        status="Planning",
        progress=0,
        organization_id=row.organization_id,
        start_date=data.get("start_date"),
        delivery_date=data.get("delivery_date"),
    )
    db.add(project)
    db.flush()
    for membership in db.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id == row.organization_id
    ).all():
        member_user = db.query(User).filter(User.id == membership.user_id).first()
        if member_user and member_user.role in ("custom", "subscription"):
            db.add(ProjectMember(project_id=project.id, user_id=member_user.id, role="client"))
    row.status = "Approved"
    row.project_id = project.id
    row.review_notes = str(data.get("review_notes", "")).strip() or None
    audit(db, user, "approve", "project_request", row.id, f"Created project {project.id}")
    db.commit()
    db.refresh(project)
    return {"id": row.id, "status": row.status, "project_id": project.id}


@app.post("/api/project-requests/{request_id}/reject")
def reject_project_request(request_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(ProjectRequest).filter(ProjectRequest.id == request_id).first()
    if not row:
        raise HTTPException(404, "Project request not found")
    reason = str(data.get("rejection_reason", "")).strip()
    if len(reason) < 5:
        raise HTTPException(422, "A rejection reason is required")
    row.status = "Rejected"
    row.rejection_reason = reason
    audit(db, user, "reject", "project_request", row.id, reason)
    db.commit()
    return {"id": row.id, "status": row.status, "rejection_reason": reason}


@app.post("/api/proposals")
def create_proposal(data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    organization_id = data.get("organization_id")
    if organization_id is None:
        raise HTTPException(422, "Organization is required")
    ensure_organization_access(db, user, int(organization_id))
    title = str(data.get("title", "")).strip()
    if len(title) < 2:
        raise HTTPException(422, "Proposal title is required")
    row = Proposal(
        organization_id=int(organization_id),
        enquiry_id=data.get("enquiry_id") or None,
        project_request_id=data.get("project_request_id") or None,
        title=title,
        scope=str(data.get("scope", "")).strip() or None,
        deliverables=str(data.get("deliverables", "")).strip() or None,
        timeline=str(data.get("timeline", "")).strip() or None,
        pricing=str(data.get("pricing", "")).strip() or None,
        payment_terms=str(data.get("payment_terms", "")).strip() or None,
        conditions=str(data.get("conditions", "")).strip() or None,
        status="Draft",
        created_by_id=user.id,
    )
    db.add(row)
    audit(db, user, "create", "proposal", row.id, title)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "title": row.title, "status": row.status, "version": row.version}


@app.get("/api/proposals")
def list_proposals(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("super_admin", "admin", "project_manager"):
        rows = db.query(Proposal).order_by(Proposal.id.desc()).all()
    else:
        memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
        organization_ids = [membership.organization_id for membership in memberships]
        rows = db.query(Proposal).filter(Proposal.organization_id.in_(organization_ids)).all() if organization_ids else []
    return [{
        "id": r.id,
        "title": r.title,
        "scope": r.scope,
        "deliverables": r.deliverables,
        "timeline": r.timeline,
        "pricing": r.pricing,
        "payment_terms": r.payment_terms,
        "conditions": r.conditions,
        "status": r.status,
        "version": r.version,
        "accepted_at": str(r.accepted_at) if r.accepted_at else None,
    } for r in rows]


@app.post("/api/proposals/{proposal_id}/send")
def send_proposal(proposal_id: int, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(Proposal).filter(Proposal.id == proposal_id).first()
    if not row:
        raise HTTPException(404, "Proposal not found")
    if row.status != "Draft":
        raise HTTPException(409, "Only draft proposals can be sent")
    row.status = "Sent"
    audit(db, user, "send", "proposal", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/proposals/{proposal_id}/decision")
def decide_proposal(proposal_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(Proposal).filter(Proposal.id == proposal_id).first()
    if not row:
        raise HTTPException(404, "Proposal not found")
    ensure_organization_access(db, user, row.organization_id)
    if user.role not in ("custom", "subscription", "organization_owner"):
        if user.role not in ("super_admin", "admin"):
            raise HTTPException(403, "Proposal decision is restricted")
    decision = str(data.get("status", "")).lower()
    if decision not in ("accepted", "rejected", "clarification_requested"):
        raise HTTPException(422, "Invalid proposal decision")
    row.status = {"accepted": "Accepted", "rejected": "Rejected", "clarification_requested": "Clarification Requested"}[decision]
    if decision == "accepted":
        row.accepted_at = datetime.now(timezone.utc)
    audit(db, user, decision, "proposal", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/projects/{project_id}/change-requests")
async def submit_change_request(
    project_id: int,
    title: str = Form(...),
    description: str = Form(...),
    priority: str = Form("Medium"),
    requested_outcome: str = Form(""),
    attachment: UploadFile = File(None),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    ensure_project_access(db, user, project_id)
    title = title.strip()
    description = description.strip()
    if len(title) < 2 or len(description) < 10:
        raise HTTPException(422, "A title and detailed description are required")
    if priority not in ("Low", "Medium", "High", "Critical"):
        raise HTTPException(422, "Invalid priority")
    attachment_path = None
    if attachment:
        content = await attachment.read()
        if len(content) > 10 * 1024 * 1024:
            raise HTTPException(413, "Attachment exceeds 10 MB limit")
        import pathlib
        storage = pathlib.Path("storage") / "change_requests"
        storage.mkdir(parents=True, exist_ok=True)
        safe_name = pathlib.Path(attachment.filename or "attachment").name
        attachment_path = str(storage / f"{secrets.token_hex(12)}_{safe_name}")
        pathlib.Path(attachment_path).write_bytes(content)
    row = ChangeRequest(
        project_id=project_id,
        requester_id=user.id,
        title=title,
        description=description,
        priority=priority,
        requested_outcome=requested_outcome.strip() or None,
        attachment_path=attachment_path,
        status="Submitted",
    )
    db.add(row)
    audit(db, user, "submit", "change_request", row.id, title)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "title": row.title, "status": row.status}


@app.get("/api/projects/{project_id}/change-requests")
def list_change_requests(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    rows = db.query(ChangeRequest).filter(ChangeRequest.project_id == project_id).order_by(ChangeRequest.id.desc()).all()
    return [{
        "id": r.id,
        "title": r.title,
        "description": r.description,
        "priority": r.priority,
        "requested_outcome": r.requested_outcome,
        "status": r.status,
        "scope_assessment": r.scope_assessment,
        "cost_assessment": r.cost_assessment,
        "timeline_assessment": r.timeline_assessment,
        "revised_terms": r.revised_terms,
    } for r in rows]


@app.post("/api/change-requests/{change_id}/review")
def review_change_request(change_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(ChangeRequest).filter(ChangeRequest.id == change_id).first()
    if not row:
        raise HTTPException(404, "Change request not found")
    row.scope_assessment = str(data.get("scope_assessment", "")).strip() or None
    row.cost_assessment = str(data.get("cost_assessment", "")).strip() or None
    row.timeline_assessment = str(data.get("timeline_assessment", "")).strip() or None
    row.revised_terms = str(data.get("revised_terms", "")).strip() or None
    row.status = "Terms Presented"
    audit(db, user, "review", "change_request", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/change-requests/{change_id}/decision")
def decide_change_request(change_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(ChangeRequest).filter(ChangeRequest.id == change_id).first()
    if not row:
        raise HTTPException(404, "Change request not found")
    ensure_project_access(db, user, row.project_id)
    if user.role not in ("custom", "subscription", "super_admin", "admin"):
        raise HTTPException(403, "Change request decision is restricted")
    decision = str(data.get("status", "")).lower()
    if decision not in ("accepted", "rejected", "clarification_requested"):
        raise HTTPException(422, "Invalid change request decision")
    row.status = {
        "accepted": "Accepted",
        "rejected": "Rejected",
        "clarification_requested": "Clarification Requested",
    }[decision]
    audit(db, user, decision, "change_request", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.get("/api/change-requests")
def list_all_change_requests(user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    rows = db.query(ChangeRequest).order_by(ChangeRequest.id.desc()).all()
    return [{
        "id": r.id,
        "project_id": r.project_id,
        "title": r.title,
        "description": r.description,
        "priority": r.priority,
        "status": r.status,
        "scope_assessment": r.scope_assessment,
        "cost_assessment": r.cost_assessment,
        "timeline_assessment": r.timeline_assessment,
        "revised_terms": r.revised_terms,
    } for r in rows]


@app.get("/api/previews")
def list_all_previews(user: User = Depends(require_role("super_admin", "admin", "project_manager", "developer")), db: Session = Depends(get_db)):
    rows = db.query(PreviewVersion).order_by(PreviewVersion.id.desc()).all()
    return [{
        "id": r.id,
        "project_id": r.project_id,
        "project_name": r.project.name if r.project else None,
        "version_number": r.version_number,
        "deployment_reference": r.deployment_reference,
        "preview_url": r.preview_url,
        "status": r.status,
        "is_published": r.is_published,
        "review_notes": r.review_notes,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    } for r in rows]


@app.post("/api/projects/{project_id}/previews")
def submit_preview(project_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager", "developer")), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    version_number = str(data.get("version_number", "")).strip()
    if not version_number:
        raise HTTPException(422, "Version number is required")
    row = PreviewVersion(
        project_id=project_id,
        submitted_by_id=user.id,
        version_number=version_number,
        deployment_reference=str(data.get("deployment_reference", "")).strip() or None,
        preview_url=str(data.get("preview_url", "")).strip() or None,
        status="Submitted",
    )
    db.add(row)
    audit(db, user, "submit", "preview_version", row.id, version_number)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "version_number": row.version_number, "status": row.status}


@app.get("/api/projects/{project_id}/previews")
def list_previews(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    project = ensure_project_access(db, user, project_id)
    if user.role in ("super_admin", "admin", "project_manager", "developer"):
        rows = db.query(PreviewVersion).filter(PreviewVersion.project_id == project_id).order_by(PreviewVersion.id.desc()).all()
    else:
        rows = db.query(PreviewVersion).filter(
            PreviewVersion.project_id == project_id,
            PreviewVersion.status == "Published",
            PreviewVersion.is_published == True,
        ).order_by(PreviewVersion.id.desc()).all()
    return [{
        "id": r.id,
        "version_number": r.version_number,
        "deployment_reference": r.deployment_reference if user.role in ("super_admin", "admin", "project_manager", "developer") else None,
        "preview_url": r.preview_url,
        "status": r.status,
        "is_published": r.is_published,
        "review_notes": r.review_notes,
        "feedback": r.feedback,
        "created_at": str(r.created_at),
    } for r in rows]


@app.post("/api/previews/{preview_id}/review")
def review_preview(preview_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(PreviewVersion).filter(PreviewVersion.id == preview_id).first()
    if not row:
        raise HTTPException(404, "Preview version not found")
    decision = str(data.get("status", "")).lower()
    if decision not in ("approved", "rejected"):
        raise HTTPException(422, "Preview status must be approved or rejected")
    row.status = "Approved" if decision == "approved" else "Rejected"
    row.review_notes = str(data.get("review_notes", "")).strip() or None
    audit(db, user, decision, "preview_version", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/previews/{preview_id}/publish")
def publish_preview(preview_id: int, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(PreviewVersion).filter(PreviewVersion.id == preview_id).first()
    if not row:
        raise HTTPException(404, "Preview version not found")
    if row.status != "Approved":
        raise HTTPException(409, "Only approved preview versions can be published")
    db.query(PreviewVersion).filter(
        PreviewVersion.project_id == row.project_id,
        PreviewVersion.id != row.id,
    ).update({
        "is_published": False,
        "status": "Archived",
    })
    row.is_published = True
    row.status = "Published"
    audit(db, user, "publish", "preview_version", row.id)
    db.commit()
    return {"id": row.id, "status": row.status, "is_published": True}


@app.post("/api/projects/{project_id}/meeting-requests")
def submit_meeting_request(project_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    project = db.query(Project).filter(Project.id == project_id).first()
    preferred_date = str(data.get("preferred_date", "")).strip()
    preferred_time = str(data.get("preferred_time", "")).strip()
    purpose = str(data.get("purpose", "")).strip()
    if not preferred_date or not preferred_time or len(purpose) < 3:
        raise HTTPException(422, "Preferred date, time and purpose are required")
    membership = db.query(OrganizationMembership).filter(
        OrganizationMembership.user_id == user.id,
        OrganizationMembership.organization_id == project.organization_id,
    ).first()
    organization_id = project.organization_id
    if not organization_id:
        membership = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).first()
        organization_id = membership.organization_id if membership else None
    if organization_id is None:
        raise HTTPException(422, "Organization is required")
    row = MeetingRequest(
        organization_id=organization_id,
        requester_id=user.id,
        project_id=project_id,
        preferred_date=preferred_date,
        preferred_time=preferred_time,
        purpose=purpose,
        notes=str(data.get("notes", "")).strip() or None,
        status="Requested",
    )
    db.add(row)
    audit(db, user, "submit", "meeting_request", row.id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "status": row.status}


@app.get("/api/meeting-requests")
def list_meeting_requests(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("super_admin", "admin", "project_manager", "support_agent"):
        rows = db.query(MeetingRequest).order_by(MeetingRequest.id.desc()).all()
    else:
        memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
        organization_ids = [membership.organization_id for membership in memberships]
        rows = db.query(MeetingRequest).filter(MeetingRequest.organization_id.in_(organization_ids)).all() if organization_ids else []
    return [{
        "id": r.id,
        "project_id": r.project_id,
        "preferred_date": r.preferred_date,
        "preferred_time": r.preferred_time,
        "purpose": r.purpose,
        "notes": r.notes,
        "status": r.status,
        "confirmed_date": r.confirmed_date,
        "confirmed_time": r.confirmed_time,
        "reschedule_note": r.reschedule_note,
        "calendar_status": r.calendar_status,
        "provider_event_id": r.provider_event_id,
    } for r in rows]


@app.patch("/api/meeting-requests/{meeting_id}")
def update_meeting_request(meeting_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    row = db.query(MeetingRequest).filter(MeetingRequest.id == meeting_id).first()
    if not row:
        raise HTTPException(404, "Meeting request not found")
    status = str(data.get("status", "")).strip()
    if status not in ("Under Review", "Confirmed", "Reschedule Proposed", "Cancelled", "Completed"):
        raise HTTPException(422, "Invalid meeting status")
    row.status = status
    if "confirmed_date" in data:
        row.confirmed_date = str(data["confirmed_date"]).strip() or None
    if "confirmed_time" in data:
        row.confirmed_time = str(data["confirmed_time"]).strip() or None
    if "reschedule_note" in data:
        row.reschedule_note = str(data["reschedule_note"]).strip() or None
    audit(db, user, "update", "meeting_request", row.id, status)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/admin/meeting-requests/{meeting_id}/calendar-sync")
def sync_meeting_calendar(meeting_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    row = db.query(MeetingRequest).filter(MeetingRequest.id == meeting_id).first()
    if not row:
        raise HTTPException(404, "Meeting request not found")
    action = str(data.get("action", "upsert")).lower()
    if action not in ("upsert", "cancel"):
        raise HTTPException(422, "Invalid calendar action")
    provider_url = os.getenv("CALENDAR_API_URL")
    provider_token = os.getenv("CALENDAR_API_TOKEN")
    if not provider_url or not provider_token:
        row.calendar_provider = os.getenv("CALENDAR_PROVIDER", "manual")
        row.calendar_status = "manual_required"
        audit(db, user, "calendar_sync_manual_required", "meeting_request", row.id)
        db.commit()
        return {"meeting_id": row.id, "calendar_status": "manual_required",
                "message": "Calendar credentials are not configured; internal meeting status is preserved"}
    payload = json.dumps({
        "provider_event_id": row.provider_event_id,
        "action": action,
        "title": f"ZONIC meeting {row.id}",
        "date": row.confirmed_date or row.preferred_date,
        "time": row.confirmed_time or row.preferred_time,
        "purpose": row.purpose,
        "idempotency_key": f"zonic-meeting-{row.id}-{action}",
    }).encode()
    request = URLRequest(
        provider_url,
        data=payload,
        headers={
            "Authorization": f"Bearer {provider_token}",
            "Content-Type": "application/json",
            "Idempotency-Key": f"zonic-meeting-{row.id}-{action}",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            result = json.loads(response.read())
    except HTTPError as exc:
        row.calendar_status = "failed"
        audit(db, user, "calendar_sync_failed", "meeting_request", row.id, f"HTTP {exc.code}")
        db.commit()
        raise HTTPException(502, "Calendar provider rejected the synchronization request") from exc
    except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        row.calendar_status = "failed"
        audit(db, user, "calendar_sync_failed", "meeting_request", row.id)
        db.commit()
        raise HTTPException(502, "Calendar provider could not be reached") from exc
    if not isinstance(result, dict) or result.get("status") not in ("created", "updated", "cancelled", "confirmed"):
        row.calendar_status = "failed"
        db.commit()
        raise HTTPException(502, "Calendar provider returned an unverified status")
    row.calendar_provider = os.getenv("CALENDAR_PROVIDER", "calendar")
    row.calendar_status = "cancelled" if action == "cancel" else "synchronized"
    if result.get("provider_event_id"):
        row.provider_event_id = str(result["provider_event_id"])
    audit(db, user, "calendar_sync", "meeting_request", row.id, row.calendar_status)
    db.commit()
    return {"meeting_id": row.id, "calendar_status": row.calendar_status,
            "provider_event_id": row.provider_event_id}


@app.post("/api/projects/{project_id}/instalments")
def create_project_instalment(project_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    project = ensure_project_access(db, user, project_id)
    if not project.organization_id:
        raise HTTPException(422, "Project organization is required")
    name = str(data.get("name", "")).strip()
    due_date = str(data.get("due_date", "")).strip()
    amount = data.get("amount")
    if len(name) < 2 or not due_date or not isinstance(amount, (int, float)) or amount <= 0:
        raise HTTPException(422, "Valid name, amount and due date are required")
    row = ProjectInstalment(
        project_id=project_id,
        organization_id=project.organization_id,
        name=name,
        amount=float(amount),
        due_date=due_date,
        status="Pending",
    )
    db.add(row)
    db.flush()
    schedule = PaymentSchedule(
        organization_id=project.organization_id,
        project_id=project_id,
        category="project_instalment",
        amount=float(amount),
        due_date=due_date,
        status="Pending",
    )
    db.add(schedule)
    audit(db, user, "create", "project_instalment", row.id, name)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "schedule_id": schedule.id, "name": row.name, "amount": row.amount,
            "due_date": row.due_date, "status": row.status}


@app.get("/api/projects/{project_id}/instalments")
def list_project_instalments(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    rows = db.query(ProjectInstalment).filter(ProjectInstalment.project_id == project_id).order_by(ProjectInstalment.id.asc()).all()
    return [{
        "id": r.id,
        "name": r.name,
        "amount": r.amount,
        "due_date": r.due_date,
        "status": r.status,
    } for r in rows]


@app.post("/api/projects/{project_id}/bank-transfers")
async def submit_bank_transfer(
    project_id: int,
    reference: str = Form(...),
    amount: float = Form(...),
    schedule_id: int = Form(0),
    proof: UploadFile = File(None),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    project = ensure_project_access(db, user, project_id)
    if not project.organization_id:
        raise HTTPException(422, "Project organization is required")
    schedule = None
    if schedule_id:
        schedule = db.query(PaymentSchedule).filter(
            PaymentSchedule.id == schedule_id,
            PaymentSchedule.project_id == project_id,
            PaymentSchedule.organization_id == project.organization_id,
            PaymentSchedule.status == "Pending",
        ).first()
        if not schedule:
            raise HTTPException(404, "Pending payment schedule not found for this project")
        if round(amount, 2) != round(schedule.amount, 2):
            raise HTTPException(422, "Transfer amount must match the selected payment schedule")
    reference = reference.strip()
    if len(reference) < 3 or amount <= 0:
        raise HTTPException(422, "Valid reference and amount are required")
    if db.query(BankTransfer).filter(
        BankTransfer.organization_id == project.organization_id,
        BankTransfer.reference == reference,
    ).first():
        raise HTTPException(409, "This transfer reference has already been submitted")
    proof_path = None
    if proof:
        content = await proof.read()
        if len(content) > 10 * 1024 * 1024:
            raise HTTPException(413, "Proof exceeds 10 MB limit")
        import pathlib
        storage = pathlib.Path("storage") / "bank_transfers"
        storage.mkdir(parents=True, exist_ok=True)
        safe_name = pathlib.Path(proof.filename or "proof").name
        proof_path = str(storage / f"{secrets.token_hex(12)}_{safe_name}")
        pathlib.Path(proof_path).write_bytes(content)
    row = BankTransfer(
        organization_id=project.organization_id,
        user_id=user.id,
        project_id=project_id,
        schedule_id=schedule_id or None,
        reference=reference,
        proof_path=proof_path,
        amount=float(amount),
        status="Pending",
    )
    db.add(row)
    audit(db, user, "submit", "bank_transfer", row.id, reference)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "reference": row.reference, "amount": row.amount, "status": row.status}


@app.get("/api/admin/bank-transfers")
def list_bank_transfers(user: User = Depends(require_role("super_admin", "admin", "finance_manager")), db: Session = Depends(get_db)):
    rows = db.query(BankTransfer).order_by(BankTransfer.id.desc()).all()
    return [{
        "id": r.id,
        "organization_id": r.organization_id,
        "project_id": r.project_id,
        "reference": r.reference,
        "amount": r.amount,
        "status": r.status,
        "proof_path": r.proof_path,
        "created_at": str(r.created_at),
    } for r in rows]


@app.post("/api/admin/bank-transfers/{transfer_id}/verify")
def verify_bank_transfer(transfer_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "finance_manager")), db: Session = Depends(get_db)):
    row = db.query(BankTransfer).filter(BankTransfer.id == transfer_id).first()
    if not row:
        raise HTTPException(404, "Bank transfer not found")
    if row.status == "Verified":
        return {"id": row.id, "status": row.status, "duplicate": True}
    if row.status != "Pending":
        raise HTTPException(409, "Only pending bank transfers can be verified")
    decision = str(data.get("status", "")).lower()
    if decision not in ("verified", "rejected"):
        raise HTTPException(422, "Status must be verified or rejected")
    row.status = "Verified" if decision == "verified" else "Rejected"
    row.verified_by_id = user.id
    if decision == "verified":
        schedule = None
        if row.schedule_id:
            schedule = db.query(PaymentSchedule).filter(PaymentSchedule.id == row.schedule_id).first()
            if not schedule or schedule.organization_id != row.organization_id or schedule.status != "Pending":
                raise HTTPException(409, "Associated payment schedule is no longer pending")
            if round(row.amount, 2) != round(schedule.amount, 2):
                raise HTTPException(422, "Transfer amount does not match the payment schedule")
        payment = Payment(
            user_id=row.user_id,
            organization_id=row.organization_id,
            amount=row.amount,
            status="paid",
            provider="bank_transfer",
            provider_payment_id=row.reference,
        )
        db.add(payment)
        db.flush()
        receipt_number = f"RCT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{payment.id:06d}"
        db.add(Receipt(
            organization_id=row.organization_id,
            user_id=row.user_id,
            payment_id=payment.id,
            bank_transfer_id=row.id,
            number=receipt_number,
            amount=row.amount,
            status="Issued",
        ))
        if row.project_id:
            instalment = db.query(ProjectInstalment).filter(
                ProjectInstalment.project_id == row.project_id
            ).filter(ProjectInstalment.status == "Pending").order_by(ProjectInstalment.id.asc()).first()
            if instalment:
                instalment.status = "Paid"
        if schedule:
            schedule.status = "Paid"
    audit(db, user, decision, "bank_transfer", row.id, row.reference)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.get("/api/receipts")
def list_receipts(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("super_admin", "admin", "finance_manager"):
        rows = db.query(Receipt).order_by(Receipt.id.desc()).all()
    else:
        memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
        organization_ids = [membership.organization_id for membership in memberships]
        rows = db.query(Receipt).filter(Receipt.organization_id.in_(organization_ids)).all() if organization_ids else []
    return [{
        "id": r.id,
        "number": r.number,
        "amount": r.amount,
        "status": r.status,
        "created_at": str(r.created_at),
    } for r in rows]


@app.post("/api/projects/{project_id}/warranty")
def configure_warranty(project_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    project = ensure_project_access(db, user, project_id)
    if not project.organization_id:
        raise HTTPException(422, "Project organization is required")
    duration_days = data.get("duration_days")
    start_date = str(data.get("start_date", "")).strip()
    expiry_date = str(data.get("expiry_date", "")).strip()
    if not isinstance(duration_days, int) or duration_days < 1 or not start_date or not expiry_date:
        raise HTTPException(422, "Valid warranty duration and dates are required")
    row = Warranty(
        project_id=project_id,
        organization_id=project.organization_id,
        duration_days=duration_days,
        start_date=start_date,
        expiry_date=expiry_date,
        coverage=str(data.get("coverage", "")).strip() or None,
        exclusions=str(data.get("exclusions", "")).strip() or None,
        terms=str(data.get("terms", "")).strip() or None,
        post_warranty_access_policy=str(data.get("post_warranty_access_policy", "read_only")),
        status="Active",
    )
    db.add(row)
    audit(db, user, "configure", "warranty", row.id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "start_date": row.start_date, "expiry_date": row.expiry_date, "status": row.status}


@app.get("/api/projects/{project_id}/warranty")
def get_project_warranty(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    rows = db.query(Warranty).filter(Warranty.project_id == project_id).order_by(Warranty.id.desc()).all()
    return [{
        "id": r.id,
        "duration_days": r.duration_days,
        "start_date": r.start_date,
        "expiry_date": r.expiry_date,
        "coverage": r.coverage,
        "exclusions": r.exclusions,
        "terms": r.terms,
        "post_warranty_access_policy": r.post_warranty_access_policy,
        "status": r.status,
    } for r in rows]


@app.post("/api/projects/{project_id}/maintenance")
def create_maintenance_agreement(project_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    project = ensure_project_access(db, user, project_id)
    if not project.organization_id:
        raise HTTPException(422, "Project organization is required")
    price = data.get("price")
    if not isinstance(price, (int, float)) or price <= 0:
        raise HTTPException(422, "A positive maintenance price is required")
    frequency = str(data.get("billing_frequency", "monthly"))
    if frequency not in ("monthly", "bimonthly", "quarterly", "half_yearly", "yearly", "custom"):
        raise HTTPException(422, "Invalid billing frequency")
    next_billing = str(data.get("next_billing", "")).strip() or None
    if next_billing and not parse_billing_date(next_billing):
        raise HTTPException(422, "Next billing date must use YYYY-MM-DD format")
    try:
        grace_period_days = int(data.get("grace_period_days", 7))
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, "Grace period must be a non-negative number of days") from exc
    if grace_period_days < 0:
        raise HTTPException(422, "Grace period must be a non-negative number of days")
    row = MaintenanceAgreement(
        project_id=project_id,
        organization_id=project.organization_id,
        version=1,
        price=float(price),
        currency=str(data.get("currency", "INR")),
        billing_frequency=frequency,
        scope=str(data.get("scope", "")).strip() or None,
        included_services=str(data.get("included_services", "")).strip() or None,
        excluded_services=str(data.get("excluded_services", "")).strip() or None,
        start_date=str(data.get("start_date", "")).strip() or None,
        next_billing=next_billing,
        grace_period_days=grace_period_days,
        renewal_rules=str(data.get("renewal_rules", "")).strip() or None,
        terms=str(data.get("terms", "")).strip() or None,
        portal_access_policy=str(data.get("portal_access_policy", "read_only")),
        status="Proposal",
    )
    db.add(row)
    audit(db, user, "create", "maintenance_agreement", row.id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "status": row.status, "price": row.price, "billing_frequency": row.billing_frequency}


@app.get("/api/maintenance")
def list_maintenance(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("super_admin", "admin", "finance_manager"):
        rows = db.query(MaintenanceAgreement).order_by(MaintenanceAgreement.id.desc()).all()
    else:
        memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
        organization_ids = [membership.organization_id for membership in memberships]
        rows = db.query(MaintenanceAgreement).filter(
            MaintenanceAgreement.organization_id.in_(organization_ids)
        ).all() if organization_ids else []
    return [{
        "id": r.id,
        "project_id": r.project_id,
        "project_name": r.project.name if r.project else None,
        "version": r.version,
        "price": r.price,
        "currency": r.currency,
        "billing_frequency": r.billing_frequency,
        "scope": r.scope,
        "included_services": r.included_services,
        "excluded_services": r.excluded_services,
        "start_date": r.start_date,
        "next_billing": r.next_billing,
        "grace_period_days": r.grace_period_days,
        "portal_access_policy": r.portal_access_policy,
        "status": r.status,
    } for r in rows]


@app.get("/api/warranties")
def list_warranties(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("super_admin", "admin", "finance_manager"):
        rows = db.query(Warranty).order_by(Warranty.id.desc()).all()
    else:
        memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
        organization_ids = [membership.organization_id for membership in memberships]
        rows = db.query(Warranty).filter(
            Warranty.organization_id.in_(organization_ids)
        ).order_by(Warranty.id.desc()).all() if organization_ids else []
    return [{
        "id": row.id,
        "project_id": row.project_id,
        "project_name": row.project.name if row.project else None,
        "duration_days": row.duration_days,
        "start_date": row.start_date,
        "expiry_date": row.expiry_date,
        "coverage": row.coverage,
        "status": row.status,
    } for row in rows]


@app.post("/api/maintenance/{agreement_id}/decision")
def decide_maintenance(agreement_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(MaintenanceAgreement).filter(MaintenanceAgreement.id == agreement_id).first()
    if not row:
        raise HTTPException(404, "Maintenance agreement not found")
    ensure_organization_access(db, user, row.organization_id)
    if user.role not in ("custom", "subscription", "super_admin", "admin"):
        raise HTTPException(403, "Maintenance decision is restricted")
    if row.status != "Proposal":
        raise HTTPException(409, "Agreement is no longer awaiting a client decision")
    decision = str(data.get("status", "")).lower()
    if decision not in ("accepted", "rejected"):
        raise HTTPException(422, "Status must be accepted or rejected")
    row.status = "Awaiting Initial Payment" if decision == "accepted" else "Rejected"
    if decision == "accepted":
        row.accepted_at = datetime.now(timezone.utc)
        if row.next_billing and not db.query(PaymentSchedule).filter(
            PaymentSchedule.agreement_id == row.id,
            PaymentSchedule.category == "maintenance",
        ).first():
            db.add(PaymentSchedule(
                organization_id=row.organization_id,
                project_id=row.project_id,
                agreement_id=row.id,
                category="maintenance",
                amount=row.price,
                due_date=row.next_billing,
                status="Pending",
            ))
    audit(db, user, decision, "maintenance_agreement", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/maintenance/{agreement_id}/cancellations")
def submit_maintenance_cancellation(agreement_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    agreement = db.query(MaintenanceAgreement).filter(MaintenanceAgreement.id == agreement_id).first()
    if not agreement:
        raise HTTPException(404, "Maintenance agreement not found")
    ensure_organization_access(db, user, agreement.organization_id)
    reason = str(data.get("reason", "")).strip()
    if len(reason) < 5:
        raise HTTPException(422, "A cancellation reason is required")
    if db.query(MaintenanceCancellationRequest).filter(
        MaintenanceCancellationRequest.agreement_id == agreement_id,
        MaintenanceCancellationRequest.requester_id == user.id,
        MaintenanceCancellationRequest.status == "Submitted",
    ).first():
        raise HTTPException(409, "A cancellation request is already pending")
    row = MaintenanceCancellationRequest(
        agreement_id=agreement_id,
        requester_id=user.id,
        reason=reason,
        additional_explanation=str(data.get("additional_explanation", "")).strip() or None,
        requested_end_date=str(data.get("requested_end_date", "")).strip() or None,
        status="Submitted",
    )
    db.add(row)
    audit(db, user, "request_cancellation", "maintenance_agreement", agreement_id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "status": row.status}


@app.post("/api/maintenance/cancellations/{cancellation_id}/decision")
def decide_maintenance_cancellation(cancellation_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(MaintenanceCancellationRequest).filter(MaintenanceCancellationRequest.id == cancellation_id).first()
    if not row:
        raise HTTPException(404, "Cancellation request not found")
    if row.status != "Submitted":
        raise HTTPException(409, "Cancellation request has already been decided")
    decision = str(data.get("status", "")).lower()
    if decision not in ("approved", "rejected"):
        raise HTTPException(422, "Status must be approved or rejected")
    row.status = "Approved" if decision == "approved" else "Rejected"
    if decision == "approved":
        row.effective_date = str(data.get("effective_date", "")).strip() or None
        agreement = db.query(MaintenanceAgreement).filter(MaintenanceAgreement.id == row.agreement_id).first()
        if agreement:
            agreement.status = "Cancelled"
    audit(db, user, decision, "maintenance_cancellation", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/projects/{project_id}/maintenance-reactivation")
def submit_maintenance_reactivation(project_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    project = ensure_project_access(db, user, project_id)
    if not project.organization_id:
        raise HTTPException(422, "Project organization is required")
    reason = str(data.get("reason", "")).strip()
    if len(reason) < 5:
        raise HTTPException(422, "A reactivation reason is required")
    row = MaintenanceReactivationRequest(
        project_id=project_id,
        organization_id=project.organization_id,
        requester_id=user.id,
        reason=reason,
        required_services=str(data.get("required_services", "")).strip() or None,
        status="Submitted",
    )
    db.add(row)
    audit(db, user, "request_reactivation", "maintenance", project_id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "status": row.status}


@app.post("/api/maintenance/{agreement_id}/activate")
def activate_maintenance(agreement_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "finance_manager")), db: Session = Depends(get_db)):
    row = db.query(MaintenanceAgreement).filter(MaintenanceAgreement.id == agreement_id).first()
    if not row:
        raise HTTPException(404, "Maintenance agreement not found")
    if row.status != "Awaiting Initial Payment":
        raise HTTPException(409, "Agreement is not awaiting initial payment")
    schedule = verified_maintenance_schedule(db, row.id, data)
    schedule_next_maintenance_payment(db, row, schedule)
    row.status = "Active"
    audit(db, user, "activate", "maintenance_agreement", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/maintenance/{agreement_id}/suspend")
def suspend_maintenance(agreement_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(MaintenanceAgreement).filter(MaintenanceAgreement.id == agreement_id).first()
    if not row:
        raise HTTPException(404, "Maintenance agreement not found")
    if row.status == "Suspended" and db.query(MaintenanceSuspension).filter(
        MaintenanceSuspension.agreement_id == row.id,
        MaintenanceSuspension.reactivated_at == None,
    ).first():
        raise HTTPException(409, "Maintenance agreement is already suspended")
    reason = str(data.get("reason", "")).strip()
    if len(reason) < 5:
        raise HTTPException(422, "A mandatory suspension reason is required")
    row.status = "Suspended"
    suspension = MaintenanceSuspension(
        agreement_id=row.id,
        reason=reason,
        portal_access_policy=row.portal_access_policy,
    )
    db.add(suspension)
    audit(db, user, "suspend", "maintenance_agreement", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/maintenance/{agreement_id}/reactivate")
def reactivate_maintenance(agreement_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "finance_manager")), db: Session = Depends(get_db)):
    row = db.query(MaintenanceAgreement).filter(MaintenanceAgreement.id == agreement_id).first()
    if not row:
        raise HTTPException(404, "Maintenance agreement not found")
    if row.status != "Suspended":
        raise HTTPException(409, "Agreement is not suspended")
    schedule = verified_maintenance_schedule(db, row.id, data)
    schedule_next_maintenance_payment(db, row, schedule)
    suspension = db.query(MaintenanceSuspension).filter(
        MaintenanceSuspension.agreement_id == row.id,
        MaintenanceSuspension.reactivated_at == None,
    ).first()
    if not suspension:
        raise HTTPException(409, "Active suspension record not found")
    row.status = "Active"
    suspension.reactivated_at = datetime.now(timezone.utc)
    audit(db, user, "reactivate", "maintenance_agreement", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/maintenance/{agreement_id}/override")
def override_maintenance_suspension(agreement_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(MaintenanceAgreement).filter(MaintenanceAgreement.id == agreement_id).first()
    if not row:
        raise HTTPException(404, "Maintenance agreement not found")
    reason = str(data.get("reason", "")).strip()
    if len(reason) < 5:
        raise HTTPException(422, "A mandatory administrative override reason is required")
    target_status = str(data.get("status", "")).lower()
    if target_status not in ("active", "suspended"):
        raise HTTPException(422, "Override status must be active or suspended")
    if target_status == "active":
        if row.status != "Suspended":
            raise HTTPException(409, "Only suspended agreements can be restored by override")
        schedule = db.query(PaymentSchedule).filter(
            PaymentSchedule.agreement_id == row.id,
            PaymentSchedule.category == "maintenance",
            PaymentSchedule.status == "Paid",
        ).order_by(PaymentSchedule.id.desc()).first()
        if not schedule:
            raise HTTPException(422, "Administrative restoration still requires a verified paid schedule")
        transfer = db.query(BankTransfer).filter(
            BankTransfer.schedule_id == schedule.id,
            BankTransfer.status == "Verified",
        ).first()
        if not transfer:
            raise HTTPException(422, "Administrative restoration still requires a finance-verified transfer")
    row.status = "Active" if target_status == "active" else "Suspended"
    suspension = db.query(MaintenanceSuspension).filter(
        MaintenanceSuspension.agreement_id == row.id,
        MaintenanceSuspension.reactivated_at == None,
    ).first()
    if target_status == "active" and suspension:
        suspension.reactivated_at = datetime.now(timezone.utc)
    audit(db, user, f"override_{target_status}", "maintenance_agreement", row.id, reason)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.post("/api/internal/automation/maintenance")
def run_maintenance_automation(
    request: Request,
    db: Session = Depends(get_db),
):
    configured_token = os.getenv("SCHEDULER_TOKEN")
    supplied_token = request.headers.get("X-Automation-Token", "")
    if not configured_token:
        raise HTTPException(503, "Maintenance scheduler authentication is not configured")
    if not supplied_token or not hmac.compare_digest(supplied_token, configured_token):
        raise HTTPException(401, "Invalid automation token")
    today = datetime.now(timezone.utc).date()
    now = datetime.now(timezone.utc)
    reminders_created = 0
    agreements_suspended = 0
    invalid_dates = []
    agreements = db.query(MaintenanceAgreement).filter(
        MaintenanceAgreement.status.in_(("Awaiting Initial Payment", "Active"))
    ).all()
    for agreement in agreements:
        schedule = db.query(PaymentSchedule).filter(
            PaymentSchedule.agreement_id == agreement.id,
            PaymentSchedule.category == "maintenance",
            PaymentSchedule.status == "Pending",
        ).order_by(PaymentSchedule.due_date.asc()).first()
        if not schedule:
            continue
        due_date = parse_billing_date(schedule.due_date)
        if not due_date:
            invalid_dates.append({"agreement_id": agreement.id, "schedule_id": schedule.id})
            continue
        if due_date > today:
            continue
        reminder_key = f"maintenance-reminder:{schedule.id}:{due_date.isoformat()}"
        reminder = db.query(ScheduledAction).filter(ScheduledAction.idempotency_key == reminder_key).first()
        if not reminder:
            db.add(ScheduledAction(
                action_type="maintenance_payment_reminder",
                idempotency_key=reminder_key,
                entity_type="maintenance_agreement",
                entity_id=agreement.id,
                scheduled_for=datetime.combine(due_date, datetime.min.time(), timezone.utc),
                status="completed",
                executed_at=now,
                result="In-app reminder created; external email delivery is not implied",
            ))
            memberships = db.query(OrganizationMembership).filter(
                OrganizationMembership.organization_id == agreement.organization_id
            ).all()
            for membership in memberships:
                db.add(Notification(
                    user_id=membership.user_id,
                    title="Maintenance payment due",
                    body=f"Agreement {agreement.id} payment of {agreement.currency} {agreement.price:.2f} was due {due_date.isoformat()}.",
                ))
            reminders_created += 1
        grace_end = due_date + timedelta(days=max(0, agreement.grace_period_days or 0))
        if agreement.status != "Active" or today < grace_end:
            continue
        suspension_key = f"maintenance-suspension:{schedule.id}:{due_date.isoformat()}"
        suspension_action = db.query(ScheduledAction).filter(
            ScheduledAction.idempotency_key == suspension_key
        ).first()
        if suspension_action:
            continue
        agreement.status = "Suspended"
        db.add(MaintenanceSuspension(
            agreement_id=agreement.id,
            reason="Payment remained pending after the configured grace period",
            portal_access_policy=agreement.portal_access_policy,
        ))
        db.add(ScheduledAction(
            action_type="maintenance_suspend_after_grace",
            idempotency_key=suspension_key,
            entity_type="maintenance_agreement",
            entity_id=agreement.id,
            scheduled_for=datetime.combine(grace_end, datetime.min.time(), timezone.utc),
            status="completed",
            executed_at=now,
            result="Agreement status suspended; project portal access is not modified",
        ))
        memberships = db.query(OrganizationMembership).filter(
            OrganizationMembership.organization_id == agreement.organization_id
        ).all()
        for membership in memberships:
            db.add(Notification(
                user_id=membership.user_id,
                title="Maintenance agreement suspended",
                body=f"Agreement {agreement.id} was suspended after the configured grace period. Contact ZONIC to arrange payment.",
            ))
        agreements_suspended += 1

    warranty_reminders = 0
    warranties = db.query(Warranty).filter(Warranty.status == "Active").all()
    for warranty in warranties:
        expiry = parse_billing_date(warranty.expiry_date)
        if not expiry:
            continue
        days_remaining = (expiry - today).days
        if days_remaining not in (15, 7, 3, 0) and days_remaining >= 0:
            continue
        if days_remaining < 0:
            continue
        event_name = "warranty_expiry_day" if days_remaining == 0 else f"warranty_expiry_{days_remaining}_day"
        key = f"{event_name}:{warranty.id}:{expiry.isoformat()}"
        if db.query(ScheduledAction).filter(ScheduledAction.idempotency_key == key).first():
            continue
        db.add(ScheduledAction(
            action_type=event_name,
            idempotency_key=key,
            entity_type="warranty",
            entity_id=warranty.id,
            scheduled_for=datetime.combine(expiry, datetime.min.time(), timezone.utc),
            status="completed",
            executed_at=now,
            result="In-app warranty reminder created",
        ))
        memberships = db.query(OrganizationMembership).filter(
            OrganizationMembership.organization_id == warranty.organization_id
        ).all()
        title = "Warranty expires today" if days_remaining == 0 else f"Warranty expires in {days_remaining} days"
        body = f"Warranty {warranty.id} expires on {expiry.isoformat()}. Review covered services and maintenance options."
        for membership in memberships:
            db.add(Notification(user_id=membership.user_id, title=title, body=body))
        warranty_reminders += 1
    db.commit()
    return {
        "processed": len(agreements),
        "reminders_created": reminders_created,
        "agreements_suspended": agreements_suspended,
        "warranty_reminders_created": warranty_reminders,
        "invalid_dates": invalid_dates,
    }


@app.get("/api/products")
def products(db: Session = Depends(get_db)):
    rows = db.query(Product).filter(Product.available == True, Product.status == "published").all()
    result = []
    for p in rows:
        category = db.query(Category).filter(Category.id == p.category_id).first()
        result.append({"id": p.id, "name": p.name, "description": p.description,
                       "category": category.name if category else "Other",
                       "image_url": p.image_url,
                       "plans": [{"id": pl.id, "name": pl.name, "price": pl.price,
                                  "billing_frequency": pl.billing_frequency, "features": pl.features.split("\n")}
                                 for pl in p.plans]})
    return result


@app.get("/api/subscriptions")
def subscriptions(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(Subscription).filter(Subscription.user_id == user.id).all()
    return [{"id": s.id, "status": s.status, "next_billing": s.next_billing,
             "product": s.product.name if s.product else None,
             "plan": s.plan.name if s.plan else None,
             "price": s.plan.price if s.plan else 0,
             "entitlement_status": s.entitlement_status} for s in rows]


@app.post("/api/subscriptions/purchase")
def purchase(data: PurchaseInput, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role != "subscription":
        raise HTTPException(403, "Subscription client access required")
    plan = db.query(Plan).filter(Plan.id == data.plan_id).first()
    if not plan:
        raise HTTPException(404, "Plan not found")
    if not plan.product or not plan.product.available or plan.product.status != "published":
        raise HTTPException(404, "Plan is not available for purchase")
    existing = db.query(Subscription).filter(Subscription.user_id == user.id,
                                              Subscription.plan_id == data.plan_id,
                                              Subscription.status.in_(("active", "pending", "demo"))).first()
    if existing:
        if existing.status == "pending" and not data.simulate:
            pending_payment = db.query(Payment).filter(
                Payment.subscription_id == existing.id,
                Payment.provider == "razorpay",
                Payment.status == "pending",
                Payment.provider_order_id != None,
            ).first()
            if pending_payment:
                return {
                    "subscription_id": existing.id,
                    "payment_id": pending_payment.id,
                    "status": existing.status,
                    "entitlement_status": existing.entitlement_status,
                    "simulated": False,
                    "checkout": {
                        "key_id": os.getenv("RAZORPAY_KEY_ID"),
                        "order_id": pending_payment.provider_order_id,
                        "amount": int(round(pending_payment.amount * 100)),
                        "currency": "INR",
                    },
                    "message": "Existing checkout order reused; payment and product access await provider verification",
                }
        raise HTTPException(409, "An active or pending subscription already exists for this plan")
    if data.simulate and os.getenv("ENVIRONMENT", "production") != "development":
        raise HTTPException(409, "Payment simulation is available only in development")
    membership = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).first()
    organization_id = membership.organization_id if membership else None
    subscription = Subscription(user_id=user.id, organization_id=organization_id,
                                product_id=plan.product_id, plan_id=plan.id,
                                status="demo" if data.simulate else "pending",
                                entitlement_status="demo" if data.simulate else "inactive")
    db.add(subscription)
    db.flush()
    if data.simulate:
        payment = Payment(user_id=user.id, organization_id=organization_id,
                          subscription_id=subscription.id, amount=plan.price,
                          status="simulated", provider="simulation")
        db.add(payment)
    else:
        order = create_razorpay_order(plan.price, f"zonic-sub-{subscription.id}", subscription.id)
        payment = Payment(user_id=user.id, organization_id=organization_id,
                          subscription_id=subscription.id, amount=plan.price,
                          status="pending", provider="razorpay", provider_order_id=order["id"])
        db.add(payment)
    db.commit()
    db.refresh(subscription)
    return {"subscription_id": subscription.id, "payment_id": payment.id,
            "status": subscription.status, "entitlement_status": subscription.entitlement_status,
            "simulated": data.simulate,
            "checkout": None if data.simulate else {
                "key_id": os.getenv("RAZORPAY_KEY_ID"),
                "order_id": order["id"],
                "amount": order["amount"],
                "currency": order["currency"],
            },
            "message": "Development simulation only; product access is not activated" if data.simulate
            else "Checkout created; payment and product access await provider verification"}


@app.post("/api/webhooks/razorpay")
async def razorpay_webhook(request: Request, db: Session = Depends(get_db)):
    secret = os.getenv("RAZORPAY_WEBHOOK_SECRET")
    signature = request.headers.get("X-Razorpay-Signature", "")
    body = await request.body()
    if not secret:
        raise HTTPException(503, "Razorpay webhook verification is not configured")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(signature, expected):
        raise HTTPException(400, "Invalid Razorpay webhook signature")
    try:
        event = json.loads(body)
        event_type = event.get("event")
        entity = event["payload"]["payment"]["entity"]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise HTTPException(400, "Invalid Razorpay webhook payload") from exc
    if event_type not in ("payment.captured", "payment.failed"):
        return {"received": True, "ignored": True}
    payment = db.query(Payment).filter(
        Payment.provider == "razorpay",
        Payment.provider_order_id == entity.get("order_id"),
    ).first()
    if not payment:
        raise HTTPException(404, "Checkout order not found")
    if event_type == "payment.captured":
        expected_amount = int(round(payment.amount * 100))
        if entity.get("amount") != expected_amount or entity.get("currency") != "INR":
            raise HTTPException(400, "Captured payment does not match the checkout amount")
        if payment.status == "captured":
            return {"received": True, "duplicate": True}
        payment.status = "captured"
        payment.provider_payment_id = entity.get("id")
        payment.verified_at = datetime.now(timezone.utc)
        subscription = db.query(Subscription).filter(Subscription.id == payment.subscription_id).first()
        if subscription:
            subscription.status = "paid_pending_provisioning"
            subscription.entitlement_status = "pending_provisioning"
            subscription.entitlement_updated_at = datetime.now(timezone.utc)
            subscription.entitlement_provider = os.getenv("ENTITLEMENT_PROVIDER", "manual")
            subscription.entitlement_sync_status = "manual_required" if not os.getenv("ENTITLEMENT_API_URL") else "pending"
            sync = EntitlementSync(
                subscription_id=subscription.id,
                action="provision",
                provider=subscription.entitlement_provider,
                provider_reference=payment.provider_payment_id,
                status=subscription.entitlement_sync_status,
                attempt_count=0,
                error=None if subscription.entitlement_sync_status == "pending" else "External entitlement provider is not configured",
            )
            db.add(sync)
    else:
        if payment.status == "captured":
            return {"received": True, "ignored": True}
        payment.status = "failed"
        subscription = db.query(Subscription).filter(Subscription.id == payment.subscription_id).first()
        if subscription:
            subscription.status = "payment_failed"
    db.commit()
    return {"received": True, "status": payment.status}


@app.get("/api/invoices")
def invoices(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("super_admin", "admin", "finance_manager"):
        rows = db.query(Invoice).all()
    else:
        rows = db.query(Invoice).filter(Invoice.user_id == user.id).all()
    return [{"id": i.id, "number": i.number, "project_name": i.project_name, "amount": i.amount,
             "status": i.status, "due_date": i.due_date} for i in rows]


@app.get("/api/tickets")
def tickets(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role in ("super_admin", "admin", "support_agent"):
        rows = db.query(SupportTicket).all()
    else:
        rows = db.query(SupportTicket).filter(SupportTicket.user_id == user.id).all()
    return [{"id": t.id, "subject": t.subject, "category": t.category, "message": t.message,
             "status": t.status, "created_at": str(t.created_at)} for t in rows]


@app.post("/api/tickets")
def create_ticket(data: TicketInput, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if str(data.category).lower() in ("maintenance", "covered maintenance"):
        memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
        organization_ids = [membership.organization_id for membership in memberships]
        suspended = db.query(MaintenanceAgreement).filter(
            MaintenanceAgreement.organization_id.in_(organization_ids),
            MaintenanceAgreement.status == "Suspended",
        ).first() if organization_ids else None
        if suspended:
            if str(data.category).lower() != "emergency maintenance":
                raise HTTPException(409, "Covered maintenance requests are blocked while maintenance is suspended")
    ticket = SupportTicket(user_id=user.id, subject=data.subject, category=data.category, message=data.message)
    db.add(ticket)
    db.commit()
    db.refresh(ticket)
    return {"id": ticket.id, "status": ticket.status}


@app.post("/api/public/enquiries")
async def submit_public_enquiry(
    name: str = Form(...),
    email: str = Form(...),
    company: str = Form(""),
    interest_type: str = Form("general"),
    interest_id: int = Form(0),
    description: str = Form(...),
    budget: str = Form(""),
    attachment: UploadFile = File(None),
    db: Session = Depends(get_db),
):
    name = name.strip()
    email = email.strip().lower()
    description = description.strip()
    if len(name) < 2 or len(description) < 10 or "@" not in email:
        raise HTTPException(422, "A valid name, email and project description are required")

    attachment_name = None
    attachment_path = None
    if attachment:
        allowed = {
            "application/pdf", "image/png", "image/jpeg", "text/plain",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        }
        if attachment.content_type not in allowed:
            raise HTTPException(415, "Unsupported attachment type")
        content = await attachment.read()
        if len(content) > 10 * 1024 * 1024:
            raise HTTPException(413, "Attachment exceeds 10 MB limit")
        import pathlib
        storage = pathlib.Path("storage") / "enquiries"
        storage.mkdir(parents=True, exist_ok=True)
        safe_name = pathlib.Path(attachment.filename or "attachment").name
        stored_name = f"{secrets.token_hex(12)}_{safe_name}"
        path = storage / stored_name
        path.write_bytes(content)
        attachment_name = safe_name
        attachment_path = str(path)

    row = Enquiry(
        name=name,
        email=email,
        company=company.strip() or None,
        interest_type=interest_type.strip() or "general",
        interest_id=interest_id or None,
        description=description,
        budget=budget.strip() or None,
        attachment_name=attachment_name,
        attachment_path=attachment_path,
        status="New",
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "status": row.status, "message": "Your enquiry has been submitted."}


@app.get("/api/admin/enquiries")
def list_enquiries(user: User = Depends(require_role("super_admin", "admin", "support_agent")), db: Session = Depends(get_db)):
    rows = db.query(Enquiry).order_by(Enquiry.id.desc()).all()
    return [{
        "id": r.id,
        "name": r.name,
        "email": r.email,
        "company": r.company,
        "interest_type": r.interest_type,
        "interest_id": r.interest_id,
        "description": r.description,
        "budget": r.budget,
        "attachment_name": r.attachment_name,
        "status": r.status,
        "assigned_to_id": r.assigned_to_id,
        "internal_notes": r.internal_notes,
        "created_at": str(r.created_at),
    } for r in rows]


@app.patch("/api/admin/enquiries/{enquiry_id}")
def update_enquiry(enquiry_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "support_agent")), db: Session = Depends(get_db)):
    row = db.query(Enquiry).filter(Enquiry.id == enquiry_id).first()
    if not row:
        raise HTTPException(404, "Enquiry not found")
    if "status" in data:
        if data["status"] not in ("New", "Assigned", "Contacted", "Qualified", "Proposal Sent", "Converted", "Closed"):
            raise HTTPException(422, "Invalid enquiry status")
        row.status = data["status"]
    if "assigned_to_id" in data:
        row.assigned_to_id = data["assigned_to_id"] if data["assigned_to_id"] else None
    if "internal_notes" in data:
        row.internal_notes = str(data["internal_notes"])
    audit(db, user, "update", "enquiry", row.id, row.status)
    db.commit()
    return {"id": row.id, "status": row.status, "assigned_to_id": row.assigned_to_id}


@app.get("/api/notifications")
def notifications(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(Notification).filter(Notification.user_id == user.id).order_by(Notification.id.desc()).all()
    return [{"id": n.id, "title": n.title, "body": n.body, "read": n.read} for n in rows]


@app.patch("/api/notifications/{notification_id}/read")
def mark_notification_read(notification_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    notification = db.query(Notification).filter(Notification.id == notification_id, Notification.user_id == user.id).first()
    if not notification:
        raise HTTPException(404, "Notification not found")
    notification.read = True
    db.commit()
    return {"ok": True}


@app.get("/api/settings/notifications")
def get_notification_preferences(user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(NotificationPreference).filter(NotificationPreference.user_id == user.id).first()
    if not row:
        row = NotificationPreference(user_id=user.id)
        db.add(row)
        db.commit()
        db.refresh(row)
    return {"email_updates": row.email_updates, "project_updates": row.project_updates,
            "billing_updates": row.billing_updates}


@app.patch("/api/settings/notifications")
def update_notification_preferences(data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(NotificationPreference).filter(NotificationPreference.user_id == user.id).first()
    if not row:
        row = NotificationPreference(user_id=user.id)
        db.add(row)
    for key in ("email_updates", "project_updates", "billing_updates"):
        if key in data:
            if not isinstance(data[key], bool):
                raise HTTPException(422, f"{key} must be a boolean")
            setattr(row, key, data[key])
    db.commit()
    db.refresh(row)
    return {"email_updates": row.email_updates, "project_updates": row.project_updates,
            "billing_updates": row.billing_updates}


@app.get("/api/projects/{project_id}/milestones")
def project_milestones(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    rows = db.query(Milestone).filter(Milestone.project_id == project_id).all()
    return [{"id": r.id, "title": r.title, "description": r.description, "due_date": r.due_date, "status": r.status} for r in rows]


@app.post("/api/projects/{project_id}/milestones")
def create_milestone(project_id: int, data: MilestoneInput, user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    row = Milestone(project_id=project_id, title=data.title, description=data.description, due_date=data.due_date, status=data.status)
    db.add(row)
    audit(db, user, "create", "milestone", project_id, data.title)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "title": row.title, "status": row.status}


@app.patch("/api/projects/{project_id}/milestones/{milestone_id}")
def update_milestone(project_id: int, milestone_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    row = db.query(Milestone).filter(Milestone.id == milestone_id, Milestone.project_id == project_id).first()
    if not row:
        raise HTTPException(404, "Milestone not found")
    if "status" in data and user.role not in ("super_admin", "admin") and data["status"] != "Submitted for Review":
        raise HTTPException(403, "Project managers may only submit milestones for administrative review")
    if data.get("status") == "Submitted for Review" and row.status in ("Submitted for Review", "Completed"):
        raise HTTPException(409, "Milestone is already under review or complete")
    for key in ("title", "description", "due_date", "status"):
        if key in data:
            setattr(row, key, data[key])
    audit(db, user, "update", "milestone", row.id)
    db.commit()
    return {"id": row.id, "title": row.title, "status": row.status}


@app.get("/api/projects/{project_id}/tasks")
def project_tasks(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    query = db.query(Task).filter(Task.project_id == project_id)
    if user.role == "developer":
        query = query.filter(Task.assignee_id == user.id)
    rows = query.all()
    return [{
        "id": r.id,
        "title": r.title,
        "description": r.description,
        "status": r.status,
        "priority": r.priority,
        "due_date": r.due_date,
        "assignee_id": r.assignee_id,
        "submitted_status": r.submitted_status,
        "submission_notes": r.submission_notes,
    } for r in rows]


@app.post("/api/projects/{project_id}/tasks")
def create_task(project_id: int, data: TaskInput, user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    row = Task(project_id=project_id, title=data.title, description=data.description, status=data.status, priority=data.priority, due_date=data.due_date)
    db.add(row)
    audit(db, user, "create", "task", project_id, data.title)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "title": row.title, "status": row.status}


@app.patch("/api/projects/{project_id}/tasks/{task_id}")
def update_task(project_id: int, task_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager", "developer")), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    row = db.query(Task).filter(Task.id == task_id, Task.project_id == project_id).first()
    if not row:
        raise HTTPException(404, "Task not found")
    if user.role == "developer":
        if row.assignee_id != user.id:
            raise HTTPException(403, "Developers can only update tasks assigned to them")
        if set(data) - {"status", "submission_notes"}:
            raise HTTPException(403, "Developers may only report internal task progress")
        if "status" in data:
            if data["status"] not in ("To Do", "In Progress", "Blocked"):
                raise HTTPException(422, "Invalid internal task status")
            row.status = data["status"]
        if "submission_notes" in data:
            notes = str(data["submission_notes"]).strip()
            if not notes:
                raise HTTPException(422, "Review notes are required when submitting a task")
            row.submission_notes = notes
            row.submitted_status = "Submitted for Review"
        audit(db, user, "report_progress", "task", row.id)
        db.commit()
        return {"id": row.id, "status": row.status, "submitted_status": row.submitted_status}
    for key in ("title", "description", "status", "priority", "due_date"):
        if key in data:
            setattr(row, key, data[key])
    audit(db, user, "update", "task", row.id)
    db.commit()
    return {"id": row.id, "title": row.title, "status": row.status}


@app.post("/api/projects/{project_id}/tasks/{task_id}/assign")
def assign_task(project_id: int, task_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    task = db.query(Task).filter(Task.id == task_id, Task.project_id == project_id).first()
    if not task:
        raise HTTPException(404, "Task not found")
    assignee_id = data.get("assignee_id")
    assignee = db.query(User).filter(User.id == assignee_id, User.is_active == True).first()
    if not assignee or assignee.role != "developer":
        raise HTTPException(422, "An active developer must be assigned")
    membership = db.query(ProjectMember).filter(
        ProjectMember.project_id == project_id,
        ProjectMember.user_id == assignee.id,
    ).first()
    if not membership:
        raise HTTPException(422, "Developer must be assigned to this project first")
    task.assignee_id = assignee.id
    audit(db, user, "assign", "task", task.id, str(assignee.id))
    db.commit()
    return {"id": task.id, "assignee_id": task.assignee_id}


@app.post("/api/projects/{project_id}/team")
def assign_project_team_member(project_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager")), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    member_id = data.get("user_id")
    role = str(data.get("role", "developer"))
    member = db.query(User).filter(User.id == member_id, User.is_active == True).first()
    if not member or role not in ("developer", "project_manager"):
        raise HTTPException(422, "Active developer or project manager and a valid project role are required")
    if member.role != role:
        raise HTTPException(422, "Project role must match the team member's account role")
    row = db.query(ProjectMember).filter(
        ProjectMember.project_id == project_id,
        ProjectMember.user_id == member.id,
    ).first()
    if row:
        row.role = role
    else:
        row = ProjectMember(project_id=project_id, user_id=member.id, role=role)
        db.add(row)
    audit(db, user, "assign", "project_member", project_id, f"{member.id}:{role}")
    db.commit()
    return {"project_id": project_id, "user_id": member.id, "role": role}


@app.get("/api/projects/{project_id}/updates")
def project_updates(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    rows = db.query(ProjectUpdate).filter(ProjectUpdate.project_id == project_id).order_by(ProjectUpdate.id.desc()).all()
    return [{"id": r.id, "title": r.title, "body": r.body, "created_at": str(r.created_at)} for r in rows]


@app.post("/api/projects/{project_id}/updates")
def create_project_update(project_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager", "developer")), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    title = str(data.get("title", "")).strip()
    if not 2 <= len(title) <= 200:
        raise HTTPException(422, "Update title must be between 2 and 200 characters")
    row = ProjectUpdate(project_id=project_id, author_id=user.id, title=title, body=str(data.get("body", "")))
    db.add(row)
    audit(db, user, "create", "project_update", project_id, title)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "title": row.title, "body": row.body}


@app.post("/api/projects/{project_id}/final-delivery")
def submit_final_delivery(project_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "project_manager", "developer")), db: Session = Depends(get_db)):
    project = ensure_project_access(db, user, project_id)
    if project.handover_status not in ("In Progress", "Revision Required"):
        raise HTTPException(409, "Project is not accepting a new final delivery")
    if user.role == "developer":
        assigned_task = db.query(Task).filter(
            Task.project_id == project_id,
            Task.assignee_id == user.id,
        ).first()
        if not assigned_task:
            raise HTTPException(403, "Developer must be assigned to this project")
    delivery_url = str(data.get("delivery_url", "")).strip()
    if not delivery_url.startswith(("https://", "http://")):
        raise HTTPException(422, "A valid external delivery URL is required")
    project.final_delivery_url = delivery_url
    project.handover_notes = str(data.get("notes", "")).strip() or None
    project.handover_status = "Submitted for Review"
    audit(db, user, "submit_final_delivery", "project", project.id)
    db.commit()
    return {"project_id": project.id, "handover_status": project.handover_status}


@app.post("/api/projects/{project_id}/handover/review")
def review_final_delivery(project_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    project = ensure_project_access(db, user, project_id)
    decision = str(data.get("decision", "")).lower()
    if project.handover_status != "Submitted for Review":
        raise HTTPException(409, "Project has no final delivery awaiting review")
    if decision not in ("approve", "reject"):
        raise HTTPException(422, "Decision must be approve or reject")
    notes = str(data.get("notes", "")).strip()
    if decision == "reject" and len(notes) < 3:
        raise HTTPException(422, "Review notes are required when rejecting delivery")
    project.handover_status = "Client Testing" if decision == "approve" else "Revision Required"
    project.handover_notes = notes or project.handover_notes
    audit(db, user, f"handover_{decision}", "project", project.id, notes)
    db.commit()
    return {"project_id": project.id, "handover_status": project.handover_status}


@app.post("/api/projects/{project_id}/handover/decision")
def client_handover_decision(project_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    project = ensure_project_access(db, user, project_id)
    if user.role not in ("custom", "subscription"):
        raise HTTPException(403, "Client acceptance is restricted to organization members")
    if project.handover_status != "Client Testing":
        raise HTTPException(409, "Final delivery is not awaiting client testing")
    decision = str(data.get("decision", "")).lower()
    if decision not in ("accepted", "changes_requested"):
        raise HTTPException(422, "Decision must be accepted or changes_requested")
    notes = str(data.get("notes", "")).strip()
    if decision == "changes_requested" and len(notes) < 3:
        raise HTTPException(422, "Feedback is required when requesting changes")
    project.handover_status = "Client Accepted" if decision == "accepted" else "Revision Required"
    project.handover_notes = notes or project.handover_notes
    audit(db, user, f"client_handover_{decision}", "project", project.id, notes)
    db.commit()
    return {"project_id": project.id, "handover_status": project.handover_status}


@app.post("/api/projects/{project_id}/complete")
def complete_project(project_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    project = ensure_project_access(db, user, project_id)
    if project.handover_status != "Client Accepted":
        raise HTTPException(409, "Client acceptance is required before project completion")
    payment_resolution = str(data.get("payment_resolution", "")).strip()
    if len(payment_resolution) < 5:
        raise HTTPException(422, "Record how outstanding payments were handled before completion")
    project.status = "Completed"
    project.progress = 100
    project.completed_at = datetime.now(timezone.utc)
    project.handover_status = "Completed"
    project.handover_notes = payment_resolution
    audit(db, user, "complete", "project", project.id, payment_resolution)
    db.commit()
    return {"project_id": project.id, "status": project.status, "completed_at": project.completed_at.isoformat()}


@app.post("/api/projects/{project_id}/milestones/{milestone_id}/approval")
def decide_milestone(project_id: int, milestone_id: int, data: ApprovalInput, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    milestone = db.query(Milestone).filter(Milestone.id == milestone_id, Milestone.project_id == project_id).first()
    if not milestone:
        raise HTTPException(404, "Milestone not found")
    if milestone.status != "Submitted for Review":
        raise HTTPException(409, "Milestone is not awaiting administrative review")
    if data.status not in ("approved", "rejected"):
        raise HTTPException(422, "Invalid approval status")
    approval = Approval(project_id=project_id, milestone_id=milestone_id, requester_id=user.id, status=data.status, comment=data.comment)
    db.add(approval)
    milestone.status = "Completed" if data.status == "approved" else "Revision Requested"
    audit(db, user, data.status, "milestone", milestone_id, data.comment or "")
    db.commit()
    return {"status": approval.status}


@app.post("/api/projects/{project_id}/milestones/{milestone_id}/feedback")
def milestone_feedback(project_id: int, milestone_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    if user.role not in ("custom", "subscription"):
        raise HTTPException(403, "Client feedback is restricted to organization members")
    milestone = db.query(Milestone).filter(
        Milestone.id == milestone_id,
        Milestone.project_id == project_id,
    ).first()
    if not milestone:
        raise HTTPException(404, "Milestone not found")
    comment = str(data.get("comment", "")).strip()
    if len(comment) < 2:
        raise HTTPException(422, "Feedback comment is required")
    approval = Approval(
        project_id=project_id,
        milestone_id=milestone_id,
        requester_id=user.id,
        status="client_feedback",
        comment=comment,
    )
    db.add(approval)
    audit(db, user, "feedback", "milestone", milestone_id)
    db.commit()
    return {"id": approval.id, "status": "feedback_received"}


@app.post("/api/projects/{project_id}/documents")
async def upload_document(project_id: int, category: str = "Project Documents", file: UploadFile = File(...), user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    allowed = {"application/pdf", "image/png", "image/jpeg", "text/plain", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}
    if file.content_type not in allowed:
        raise HTTPException(415, "Unsupported document type")
    content = await file.read()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(413, "Document exceeds 10 MB limit")
    import pathlib
    storage = pathlib.Path("storage") / "documents"
    storage.mkdir(parents=True, exist_ok=True)
    safe_name = pathlib.Path(file.filename or "document").name
    token = secrets.token_hex(12)
    path = storage / f"{token}_{safe_name}"
    path.write_bytes(content)
    row = Document(project_id=project_id, uploader_id=user.id, name=safe_name, category=category,
                   storage_path=str(path), mime_type=file.content_type, size=len(content))
    db.add(row)
    audit(db, user, "upload", "document", project_id, safe_name)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "name": row.name, "category": row.category, "size": row.size}


@app.get("/api/projects/{project_id}/documents")
def project_documents(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    rows = db.query(Document).filter(Document.project_id == project_id).order_by(Document.id.desc()).all()
    return [{"id": r.id, "name": r.name, "category": r.category, "mime_type": r.mime_type, "size": r.size, "version": r.version, "created_at": str(r.created_at)} for r in rows]


@app.get("/api/documents/{document_id}")
def download_document(document_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(Document).filter(Document.id == document_id).first()
    if not row:
        raise HTTPException(404, "Document not found")
    ensure_project_access(db, user, row.project_id)
    if not os.path.exists(row.storage_path):
        raise HTTPException(404, "Stored document not found")
    return FileResponse(row.storage_path, filename=row.name, media_type=row.mime_type)


@app.get("/api/projects/{project_id}/messages")
def project_messages(project_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    conversation = db.query(Conversation).filter(Conversation.project_id == project_id).first()
    if not conversation:
        return []
    rows = db.query(Message).filter(Message.conversation_id == conversation.id).order_by(Message.id.asc()).all()
    return [{"id": r.id, "body": r.body, "sender_id": r.sender_id, "read": r.read, "created_at": str(r.created_at)} for r in rows]


@app.post("/api/projects/{project_id}/messages")
def send_project_message(project_id: int, data: MessageInput, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_project_access(db, user, project_id)
    conversation = db.query(Conversation).filter(Conversation.project_id == project_id).first()
    if not conversation:
        conversation = Conversation(project_id=project_id)
        db.add(conversation)
        db.flush()
    row = Message(conversation_id=conversation.id, sender_id=user.id, body=data.body)
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "body": row.body, "sender_id": row.sender_id}


@app.get("/api/tickets/{ticket_id}/messages")
def ticket_messages(ticket_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ticket = db.query(SupportTicket).filter(SupportTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(404, "Ticket not found")
    if user.role not in ("super_admin", "admin", "support_agent") and ticket.user_id != user.id:
        raise HTTPException(403, "Ticket access denied")
    rows = db.query(TicketMessage).filter(TicketMessage.ticket_id == ticket_id).order_by(TicketMessage.id.asc()).all()
    return [{"id": r.id, "sender_id": r.sender_id, "body": r.body, "created_at": str(r.created_at)} for r in rows]


@app.post("/api/tickets/{ticket_id}/messages")
def reply_ticket(ticket_id: int, data: TicketReplyInput, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ticket = db.query(SupportTicket).filter(SupportTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(404, "Ticket not found")
    if user.role not in ("super_admin", "admin", "support_agent") and ticket.user_id != user.id:
        raise HTTPException(403, "Ticket access denied")
    row = TicketMessage(ticket_id=ticket_id, sender_id=user.id, body=data.body)
    db.add(row)
    audit(db, user, "reply", "support_ticket", ticket_id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "body": row.body}


@app.patch("/api/tickets/{ticket_id}")
def update_ticket(ticket_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "support_agent")), db: Session = Depends(get_db)):
    ticket = db.query(SupportTicket).filter(SupportTicket.id == ticket_id).first()
    if not ticket:
        raise HTTPException(404, "Ticket not found")
    if "status" in data:
        if data["status"] not in ("Open", "In Progress", "Resolved", "Closed"):
            raise HTTPException(422, "Invalid ticket status")
        ticket.status = data["status"]
    audit(db, user, "update", "support_ticket", ticket_id)
    db.commit()
    return {"id": ticket.id, "status": ticket.status}


@app.post("/api/subscriptions/{subscription_id}/cancel")
def cancel_subscription(subscription_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(Subscription).filter(Subscription.id == subscription_id).first()
    if not row:
        raise HTTPException(404, "Subscription not found")
    if user.role not in ("super_admin", "admin") and row.user_id != user.id:
        raise HTTPException(403, "Subscription access denied")
    raise HTTPException(409, "Provider-backed cancellation is not configured; no cancellation was performed")


@app.post("/api/subscriptions/{subscription_id}/change-plan")
def change_subscription_plan(subscription_id: int, data: SubscriptionChangeInput, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(Subscription).filter(Subscription.id == subscription_id).first()
    if not row:
        raise HTTPException(404, "Subscription not found")
    if user.role not in ("super_admin", "admin") and row.user_id != user.id:
        raise HTTPException(403, "Subscription access denied")
    raise HTTPException(409, "Provider-backed plan changes are not configured; no plan change was performed")


@app.get("/api/subscriptions/{subscription_id}/launch")
def launch_subscription_product(subscription_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(Subscription).filter(Subscription.id == subscription_id).first()
    if not row:
        raise HTTPException(404, "Subscription not found")
    if row.user_id != user.id:
        membership = db.query(OrganizationMembership).filter(
            OrganizationMembership.organization_id == row.organization_id,
            OrganizationMembership.user_id == user.id,
        ).first() if row.organization_id else None
        if not membership:
            raise HTTPException(403, "Subscription access denied")
    if row.status != "active" or row.entitlement_status != "active":
        raise HTTPException(403, "Product access is not active")
    if not row.product or not row.product.launch_url:
        raise HTTPException(409, "No product launch URL is configured")
    return {"url": row.product.launch_url}


@app.post("/api/admin/subscriptions/{subscription_id}/entitlements/reconcile")
def reconcile_subscription_entitlement(subscription_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "finance_manager")), db: Session = Depends(get_db)):
    subscription = db.query(Subscription).filter(Subscription.id == subscription_id).first()
    if not subscription:
        raise HTTPException(404, "Subscription not found")
    action = str(data.get("action", "provision")).lower()
    if action not in ("provision", "revoke", "suspend"):
        raise HTTPException(422, "Invalid entitlement action")
    provider_url = os.getenv("ENTITLEMENT_API_URL")
    provider_token = os.getenv("ENTITLEMENT_API_TOKEN")
    sync = EntitlementSync(
        subscription_id=subscription.id,
        action=action,
        provider=os.getenv("ENTITLEMENT_PROVIDER", "manual"),
        status="manual_required",
        attempt_count=0,
        error="External entitlement provider is not configured",
    )
    if not provider_url or not provider_token:
        db.add(sync)
        subscription.entitlement_sync_status = "manual_required"
        subscription.entitlement_sync_error = "External entitlement provider is not configured"
        db.commit()
        return {"subscription_id": subscription.id, "status": "manual_required",
                "message": "No external entitlement provider is configured; no entitlement state was changed"}
    payload = json.dumps({
        "subscription_id": subscription.id,
        "organization_id": subscription.organization_id,
        "product_id": subscription.product_id,
        "plan_id": subscription.plan_id,
        "action": action,
        "idempotency_key": f"zonic-entitlement-{subscription.id}-{action}",
    }).encode()
    request = URLRequest(
        provider_url,
        data=payload,
        headers={
            "Authorization": f"Bearer {provider_token}",
            "Content-Type": "application/json",
            "Idempotency-Key": f"zonic-entitlement-{subscription.id}-{action}",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            result = json.loads(response.read())
    except HTTPError as exc:
        sync.status = "failed"
        sync.error = f"Provider returned HTTP {exc.code}"
        subscription.entitlement_sync_status = "failed"
        subscription.entitlement_sync_error = sync.error
        db.add(sync)
        db.commit()
        raise HTTPException(502, "External entitlement provider rejected the reconciliation request") from exc
    except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        sync.status = "failed"
        sync.error = "Provider unavailable or returned invalid JSON"
        subscription.entitlement_sync_status = "failed"
        subscription.entitlement_sync_error = sync.error
        db.add(sync)
        db.commit()
        raise HTTPException(502, "External entitlement provider could not be reached") from exc
    external_id = result.get("external_entitlement_id") if isinstance(result, dict) else None
    confirmed = isinstance(result, dict) and result.get("status") in ("active", "suspended", "revoked", "confirmed")
    if not confirmed:
        sync.status = "failed"
        sync.error = "Provider response did not confirm entitlement state"
        subscription.entitlement_sync_status = "failed"
        subscription.entitlement_sync_error = sync.error
        db.add(sync)
        db.commit()
        raise HTTPException(502, "External entitlement provider returned an unverified state")
    sync.status = "confirmed"
    sync.provider_reference = external_id
    subscription.entitlement_sync_status = "confirmed"
    subscription.entitlement_sync_error = None
    subscription.entitlement_synced_at = datetime.now(timezone.utc)
    subscription.entitlement_external_id = external_id
    if action == "provision":
        subscription.status = "active"
        subscription.entitlement_status = "active"
    else:
        subscription.status = "cancelled" if action == "revoke" else "suspended"
        subscription.entitlement_status = "revoked" if action == "revoke" else "suspended"
    subscription.entitlement_updated_at = datetime.now(timezone.utc)
    db.add(sync)
    audit(db, user, f"entitlement_{action}", "subscription", subscription.id)
    db.commit()
    return {"subscription_id": subscription.id, "status": subscription.entitlement_status,
            "external_entitlement_id": external_id}


@app.get("/api/admin/clients")
def admin_clients(
    q: Optional[str] = None,
    page: int = 1,
    page_size: int = 20,
    user: User = Depends(require_role("super_admin", "admin", "project_manager", "support_agent")),
    db: Session = Depends(get_db),
):
    if page < 1 or page_size < 1 or page_size > 100:
        raise HTTPException(422, "Invalid pagination")
    query = db.query(User).filter(User.role.in_(("custom", "subscription")))
    if q:
        term = f"%{q.strip()}%"
        query = query.filter(
            (User.name.ilike(term)) | (User.email.ilike(term)) | (User.company.ilike(term))
        )
    total = query.count()
    rows = query.order_by(User.id.asc()).offset((page - 1) * page_size).limit(page_size).all()
    return {
        "items": [{"id": r.id, "name": r.name, "email": r.email, "role": r.role,
                   "company": r.company, "is_active": r.is_active} for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@app.get("/api/organizations/me")
def my_organizations(user: User = Depends(current_user), db: Session = Depends(get_db)):
    memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
    result = []
    for membership in memberships:
        organization = db.query(Organization).filter(Organization.id == membership.organization_id).first()
        if organization:
            result.append({
                "id": organization.id,
                "name": organization.name,
                "role": membership.role,
                "is_primary": membership.is_primary,
            })
    return result


@app.get("/api/admin/organizations")
def admin_organizations(user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    rows = db.query(Organization).order_by(Organization.id.desc()).all()
    result = []
    for organization in rows:
        member_count = db.query(OrganizationMembership).filter(
            OrganizationMembership.organization_id == organization.id
        ).count()
        result.append({
            "id": organization.id,
            "name": organization.name,
            "owner_id": organization.owner_id,
            "member_count": member_count,
            "created_at": str(organization.created_at),
        })
    return result


@app.get("/api/organizations/{organization_id}/members")
def organization_members(organization_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_organization_access(db, user, organization_id)
    rows = db.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id == organization_id
    ).order_by(OrganizationMembership.id.asc()).all()
    return [{
        "id": row.id,
        "user_id": row.user_id,
        "name": row.user.name if row.user else None,
        "email": row.user.email if row.user else None,
        "account_role": row.user.role if row.user else None,
        "account_status": "active" if row.user and row.user.is_active else "suspended",
        "membership_role": row.role,
        "is_primary": row.is_primary,
    } for row in rows]


@app.get("/api/organizations/{organization_id}/invitations")
def organization_invitations(organization_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ensure_organization_access(db, user, organization_id)
    membership = db.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.user_id == user.id,
    ).first()
    if user.role not in ("super_admin", "admin") and (not membership or membership.role != "organization_owner"):
        raise HTTPException(403, "Organization owner permission required")
    rows = db.query(Invitation).filter(
        Invitation.organization_id == organization_id
    ).order_by(Invitation.id.desc()).all()
    return [{
        "id": row.id,
        "email": row.email,
        "role": row.role,
        "status": row.status,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
    } for row in rows]


@app.post("/api/organizations/{organization_id}/invitations")
def invite_organization_member(organization_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    organization = ensure_organization_access(db, user, organization_id)
    membership = db.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.user_id == user.id,
    ).first()
    if user.role not in ("super_admin", "admin") and (not membership or membership.role != "organization_owner"):
        raise HTTPException(403, "Organization owner permission required")
    email = str(data.get("email", "")).strip().lower()
    account_role = str(data.get("account_role", "custom"))
    if "@" not in email or account_role not in ("custom", "subscription"):
        raise HTTPException(422, "A valid email and client account role are required")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(409, "A user with this email already exists")
    pending = db.query(Invitation).filter(
        Invitation.email == email,
        Invitation.organization_id == organization_id,
        Invitation.status == "pending",
    ).first()
    if pending:
        raise HTTPException(409, "A pending invitation already exists")
    row = Invitation(
        email=email,
        role=account_role,
        organization_id=organization.id,
        membership_role="organization_member",
        token=secrets.token_urlsafe(32),
        status="pending",
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    db.add(row)
    db.flush()
    audit(db, user, "invite_member", "organization", organization_id, email)
    db.commit()
    result = {"id": row.id, "email": row.email, "status": row.status, "role": row.role,
              "expires_at": row.expires_at.isoformat() if row.expires_at else None,
              "delivery_status": send_invitation_email(row.email, row.token)}
    if os.getenv("ENVIRONMENT", "production") == "development":
        result["token"] = row.token
    return result


@app.patch("/api/organizations/{organization_id}/members/{member_id}")
def update_organization_member(organization_id: int, member_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    organization = ensure_organization_access(db, user, organization_id)
    actor_membership = db.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.user_id == user.id,
    ).first()
    if user.role not in ("super_admin", "admin") and (not actor_membership or actor_membership.role != "organization_owner"):
        raise HTTPException(403, "Organization owner permission required")
    member = db.query(OrganizationMembership).filter(
        OrganizationMembership.id == member_id,
        OrganizationMembership.organization_id == organization.id,
    ).first()
    if not member:
        raise HTTPException(404, "Organization member not found")
    if "membership_role" in data:
        raise HTTPException(409, "Use the ownership transfer action to change organization ownership")
    if data.get("remove") is True:
        if member.is_primary:
            raise HTTPException(409, "Transfer organization ownership before removing the primary owner")
        db.delete(member)
    audit(db, user, "update_membership", "organization", organization_id, str(member.user_id))
    db.commit()
    return {"id": member_id, "removed": data.get("remove") is True, "membership_role": member.role if db.query(OrganizationMembership).filter(OrganizationMembership.id == member_id).first() else None}


@app.post("/api/organizations/{organization_id}/transfer-ownership")
def transfer_organization_ownership(organization_id: int, data: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    organization = ensure_organization_access(db, user, organization_id)
    actor_membership = db.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.user_id == user.id,
        OrganizationMembership.role == "organization_owner",
    ).first()
    if user.role not in ("super_admin", "admin") and not actor_membership:
        raise HTTPException(403, "Organization owner permission required")
    target_user_id = data.get("user_id")
    target = db.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.user_id == target_user_id,
    ).first()
    if not target:
        raise HTTPException(404, "Target must be an existing organization member")
    if target.user_id == user.id and actor_membership:
        raise HTTPException(409, "You are already an organization owner")
    current_primary = db.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id == organization_id,
        OrganizationMembership.is_primary == True,
    ).first()
    if current_primary:
        current_primary.is_primary = False
        current_primary.role = "organization_member"
    target.is_primary = True
    target.role = "organization_owner"
    organization.owner_id = target.user_id
    audit(db, user, "transfer_ownership", "organization", organization_id, str(target.user_id))
    db.commit()
    return {"organization_id": organization_id, "owner_id": organization.owner_id}


@app.get("/api/admin/clients/{user_id}/360")
def admin_client_360(user_id: int, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    client = db.query(User).filter(User.id == user_id, User.role.in_(("custom", "subscription"))).first()
    if not client:
        raise HTTPException(404, "Client not found")
    memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == client.id).all()
    organization_ids = [membership.organization_id for membership in memberships]
    organizations = db.query(Organization).filter(Organization.id.in_(organization_ids)).all() if organization_ids else []
    projects = db.query(Project).filter(
        (Project.organization_id.in_(organization_ids)) if organization_ids else (Project.id == -1)
    ).all()
    subscriptions = db.query(Subscription).filter(
        (Subscription.organization_id.in_(organization_ids)) if organization_ids else (Subscription.id == -1)
    ).all()
    invoices = db.query(Invoice).filter(
        (Invoice.organization_id.in_(organization_ids)) if organization_ids else (Invoice.id == -1)
    ).all()
    payments = db.query(Payment).filter(
        (Payment.organization_id.in_(organization_ids)) if organization_ids else (Payment.id == -1)
    ).all()
    warranties = db.query(Warranty).filter(
        (Warranty.organization_id.in_(organization_ids)) if organization_ids else (Warranty.id == -1)
    ).all()
    maintenance = db.query(MaintenanceAgreement).filter(
        (MaintenanceAgreement.organization_id.in_(organization_ids)) if organization_ids else (MaintenanceAgreement.id == -1)
    ).all()
    documents = db.query(Document).join(Project, Project.id == Document.project_id).filter(
        (Project.organization_id.in_(organization_ids)) if organization_ids else (Project.id == -1)
    ).all()
    tickets = db.query(SupportTicket).filter(SupportTicket.user_id == client.id).all()
    activity = db.query(AuditLog).filter(AuditLog.actor_id == client.id).order_by(AuditLog.id.desc()).limit(30).all()
    member_rows = db.query(OrganizationMembership).filter(
        OrganizationMembership.organization_id.in_(organization_ids)
    ).all() if organization_ids else []
    pending_invitations = db.query(Invitation).filter(
        Invitation.organization_id.in_(organization_ids),
        Invitation.status == "pending",
    ).order_by(Invitation.id.desc()).all() if organization_ids else []
    project_ids = [row.id for row in projects]
    project_members = db.query(ProjectMember).filter(
        ProjectMember.project_id.in_(project_ids)
    ).all() if project_ids else []
    project_managers: dict[int, list[str]] = defaultdict(list)
    for member in project_members:
        if member.user and (member.user.role == "project_manager" or member.role == "project_manager"):
            project_managers[member.project_id].append(member.user.name)
    payment_rows = db.query(Payment).filter(
        (Payment.organization_id.in_(organization_ids)) if organization_ids else (Payment.id == -1)
    ).order_by(Payment.id.desc()).all()
    payment_ids = [row.id for row in payment_rows]
    payment_receipts = db.query(Receipt).filter(
        Receipt.payment_id.in_(payment_ids)
    ).all() if payment_ids else []
    receipts_by_payment = {row.payment_id: row.number for row in payment_receipts}
    project_names = {row.id: row.name for row in projects}
    return {
        "client": {"id": client.id, "name": client.name, "email": client.email, "role": client.role, "company": client.company, "is_active": client.is_active},
        "organizations": [{"id": row.id, "name": row.name, "created_at": row.created_at.isoformat() if row.created_at else None} for row in organizations],
        "members": [{
            "user_id": row.user_id,
            "organization": row.organization.name if row.organization else None,
            "name": row.user.name if row.user else None,
            "email": row.user.email if row.user else None,
            "membership_role": row.role,
            "account_status": "Active" if row.user and row.user.is_active else "Suspended",
            "invitation_status": None,
        } for row in member_rows],
        "invitations": [{
            "id": row.id,
            "email": row.email,
            "role": row.role,
            "status": row.status,
            "expires_at": row.expires_at.isoformat() if row.expires_at else None,
            "organization": row.organization.name if row.organization else None,
        } for row in pending_invitations],
        "projects": [{
            "id": row.id,
            "name": row.name,
            "status": row.status,
            "progress": row.progress,
            "start_date": row.start_date,
            "delivery_date": row.delivery_date,
            "completed_at": row.completed_at.isoformat() if row.completed_at else None,
            "project_manager": ", ".join(sorted(set(project_managers.get(row.id, [])))) or None,
        } for row in projects],
        "maintenance": [{
            "id": row.id,
            "project_id": row.project_id,
            "project_name": project_names.get(row.project_id),
            "price": row.price,
            "currency": row.currency,
            "frequency": row.billing_frequency,
            "scope": row.scope,
            "included_services": row.included_services,
            "status": row.status,
            "start_date": row.start_date,
            "next_billing": row.next_billing,
        } for row in maintenance],
        "warranties": [{
            "id": row.id,
            "project_id": row.project_id,
            "project_name": project_names.get(row.project_id),
            "start_date": row.start_date,
            "expiry_date": row.expiry_date,
            "coverage": row.coverage,
            "status": row.status,
        } for row in warranties],
        "invoices": [{
            "id": row.id, "number": row.number, "project_name": row.project_name,
            "amount": row.amount, "currency": "INR", "status": row.status,
            "due_date": row.due_date, "created_at": row.created_at.isoformat() if row.created_at else None,
        } for row in invoices],
        "payments": [{
            "id": row.id,
            "amount": row.amount,
            "currency": "INR",
            "status": row.status,
            "provider": row.provider,
            "reference": row.provider_payment_id or row.provider_order_id,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "receipt_number": receipts_by_payment.get(row.id),
        } for row in payment_rows],
        "subscriptions": [{"id": row.id, "product": row.product.name if row.product else None, "status": row.status,
                           "entitlement_status": row.entitlement_status,
                           "entitlement_sync_status": getattr(row, "entitlement_sync_status", "not_configured"),
                           "entitlement_external_id": getattr(row, "entitlement_external_id", None),
                           "next_billing": row.next_billing} for row in subscriptions],
        "documents": [{
            "id": row.id, "project_id": row.project_id, "project_name": project_names.get(row.project_id),
            "name": row.name, "category": row.category, "mime_type": row.mime_type, "size": row.size,
            "version": row.version, "created_at": row.created_at.isoformat() if row.created_at else None,
        } for row in documents],
        "support_tickets": [{"id": row.id, "subject": row.subject, "status": row.status} for row in tickets],
        "activity": [{"id": row.id, "action": row.action, "entity": row.entity, "entity_id": row.entity_id, "created_at": str(row.created_at)} for row in activity],
    }


@app.patch("/api/admin/users/{user_id}")
def update_admin_user(user_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")
    allowed_roles = ("super_admin", "admin", "project_manager", "developer", "finance_manager", "content_manager", "support_agent", "custom", "subscription")
    if "role" in data:
        if data["role"] not in allowed_roles:
            raise HTTPException(422, "Invalid role")
        if data["role"] == "super_admin" and user.role != "super_admin":
            raise HTTPException(403, "Only a super admin can grant super admin access")
        if target.role == "super_admin" and user.role != "super_admin":
            raise HTTPException(403, "Only a super admin can modify another super admin")
    for key in ("name", "email", "role", "company", "phone", "is_active"):
        if key in data:
            setattr(target, key, data[key])
    audit(db, user, "update", "user", target.id)
    db.commit()
    db.refresh(target)
    return {"id": target.id, "name": target.name, "email": target.email, "role": target.role, "is_active": target.is_active}


@app.get("/api/admin/team")
def admin_team(user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    roles = ("super_admin", "admin", "project_manager", "developer", "finance_manager", "content_manager", "support_agent")
    rows = db.query(User).filter(User.role.in_(roles)).all()
    return [{"id": r.id, "name": r.name, "email": r.email, "role": r.role, "is_active": r.is_active} for r in rows]


@app.post("/api/admin/team")
def create_team_member(data: AdminUserInput, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    if db.query(User).filter(User.email == str(data.email).lower()).first():
        raise HTTPException(409, "Email already exists")
    if data.role not in ("admin", "project_manager", "developer", "finance_manager", "content_manager", "support_agent"):
        raise HTTPException(422, "Invalid team role")
    invitation = Invitation(
        email=str(data.email).lower(),
        role=data.role,
        token=secrets.token_urlsafe(32),
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    db.add(invitation)
    audit(db, user, "create", "team_invitation", invitation.id)
    db.commit()
    db.refresh(invitation)
    result = {"id": invitation.id, "email": invitation.email, "role": invitation.role,
              "status": invitation.status,
              "delivery_status": send_invitation_email(invitation.email, invitation.token)}
    if os.getenv("ENVIRONMENT", "production") == "development":
        result["token"] = invitation.token
    return result


@app.post("/api/admin/invitations")
def create_invitation(data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    email = str(data.get("email", "")).strip().lower()
    role = str(data.get("role", "custom"))
    if "@" not in email or role not in ("custom", "subscription", "project_manager", "developer", "finance_manager", "content_manager", "support_agent"):
        raise HTTPException(422, "Valid email and role are required")
    row = Invitation(email=email, role=role, token=secrets.token_urlsafe(24),
                     expires_at=datetime.now(timezone.utc) + timedelta(days=7))
    db.add(row)
    audit(db, user, "create", "invitation", row.id)
    db.commit()
    db.refresh(row)
    result = {"id": row.id, "email": row.email, "role": row.role, "status": row.status,
              "delivery_status": send_invitation_email(row.email, row.token)}
    if os.getenv("ENVIRONMENT", "production") == "development":
        result["token"] = row.token
    return result


@app.post("/api/auth/invitations/accept")
def accept_invitation(data: dict, db: Session = Depends(get_db)):
    token = str(data.get("token", "")).strip()
    name = str(data.get("name", "")).strip()
    password = str(data.get("password", ""))
    if len(name) < 2:
        raise HTTPException(422, "Name must contain at least 2 characters")
    if len(password) < 8:
        raise HTTPException(422, "Password must contain at least 8 characters")
    invitation = db.query(Invitation).filter(Invitation.token == token, Invitation.status == "pending").first()
    if not invitation:
        raise HTTPException(404, "Invitation not found or already used")
    if invitation.expires_at and invitation.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(400, "Invitation has expired")
    if db.query(User).filter(User.email == invitation.email.lower()).first():
        raise HTTPException(409, "An account already exists for this email")
    role = invitation.role if invitation.role in (
        "custom", "subscription", "admin", "project_manager", "developer",
        "finance_manager", "content_manager", "support_agent",
    ) else "custom"
    user = User(name=name, email=invitation.email.lower(), password_hash=ph.hash(password), role=role)
    db.add(user)
    db.flush()
    if invitation.organization_id:
        db.add(OrganizationMembership(
            organization_id=invitation.organization_id,
            user_id=user.id,
            role=invitation.membership_role or "organization_member",
            is_primary=False,
        ))
    elif role in ("custom", "subscription"):
        organization = Organization(name=f"{name} Organization", owner_id=user.id)
        db.add(organization)
        db.flush()
        db.add(OrganizationMembership(
            organization_id=organization.id,
            user_id=user.id,
            role="organization_owner",
            is_primary=True,
        ))
    invitation.status = "accepted"
    db.commit()
    db.refresh(user)
    return {"id": user.id, "email": user.email, "role": user.role}


@app.get("/api/admin/invitations")
def list_invitations(user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    rows = db.query(Invitation).order_by(Invitation.id.desc()).all()
    return [{"id": r.id, "email": r.email, "role": r.role, "status": r.status, "expires_at": str(r.expires_at)} for r in rows]


@app.post("/api/admin/invitations/{invitation_id}/resend")
def resend_invitation(invitation_id: int, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(Invitation).filter(Invitation.id == invitation_id).first()
    if not row:
        raise HTTPException(404, "Invitation not found")
    if row.status != "pending":
        raise HTTPException(409, "Only pending invitations can be resent")
    row.token = secrets.token_urlsafe(32)
    row.expires_at = datetime.now(timezone.utc) + timedelta(days=7)
    audit(db, user, "resend", "invitation", row.id)
    db.commit()
    result = {"id": row.id, "email": row.email, "status": row.status,
              "delivery_status": send_invitation_email(row.email, row.token)}
    if os.getenv("ENVIRONMENT", "production") == "development":
        result["token"] = row.token
    return result


@app.post("/api/admin/invitations/{invitation_id}/revoke")
def revoke_invitation(invitation_id: int, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(Invitation).filter(Invitation.id == invitation_id).first()
    if not row:
        raise HTTPException(404, "Invitation not found")
    if row.status != "pending":
        raise HTTPException(409, "Only pending invitations can be revoked")
    row.status = "revoked"
    audit(db, user, "revoke", "invitation", row.id)
    db.commit()
    return {"id": row.id, "status": row.status}


@app.get("/api/admin/subscriptions")
def admin_subscriptions(user: User = Depends(require_role("super_admin", "admin", "finance_manager")), db: Session = Depends(get_db)):
    rows = db.query(Subscription).all()
    return [{"id": r.id, "customer": r.user.name if r.user else "", "customer_email": r.user.email if r.user else "",
             "product": r.product.name if r.product else "", "plan": r.plan.name if r.plan else "",
             "status": r.status, "entitlement_status": r.entitlement_status,
             "next_billing": r.next_billing} for r in rows]


@app.get("/api/admin/payments")
def admin_payments(user: User = Depends(require_role("super_admin", "admin", "finance_manager")), db: Session = Depends(get_db)):
    rows = db.query(Payment).order_by(Payment.id.desc()).all()
    return [{"id": r.id, "customer_id": r.user_id, "amount": r.amount, "status": r.status,
             "provider": r.provider, "provider_order_id": r.provider_order_id,
             "created_at": str(r.created_at)} for r in rows]


@app.get("/api/admin/audit-logs")
def admin_audit_logs(user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(200).all()
    return [{"id": r.id, "actor_id": r.actor_id, "action": r.action, "entity": r.entity,
             "entity_id": r.entity_id, "details": r.details, "created_at": str(r.created_at)} for r in rows]


@app.post("/api/admin/products")
def create_product(data: AdminProductInput, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    if data.status not in ("draft", "published", "unpublished"):
        raise HTTPException(422, "Invalid product status")
    row = Product(
        name=data.name, description=data.description, category_id=data.category_id,
        available=data.available, image_url=data.image_url, target_audience=data.target_audience,
        features=data.features, demo_url=data.demo_url,
        documentation_url=data.documentation_url, status=data.status,
    )
    db.add(row)
    audit(db, user, "create", "product", row.id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "name": row.name, "available": row.available}


@app.get("/api/admin/products")
def list_admin_products(user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    rows = db.query(Product).order_by(Product.id.desc()).all()
    result = []
    for product in rows:
        category = db.query(Category).filter(Category.id == product.category_id).first()
        result.append({
            "id": product.id,
            "name": product.name,
            "description": product.description,
            "category": category.name if category else "Other",
            "category_id": product.category_id,
            "available": product.available,
            "status": product.status,
            "image_url": product.image_url,
            "target_audience": product.target_audience,
            "features": product.features,
            "demo_url": product.demo_url,
            "documentation_url": product.documentation_url,
            "plans": [{"id": plan.id, "name": plan.name, "price": plan.price,
                       "billing_frequency": plan.billing_frequency, "features": plan.features}
                      for plan in product.plans],
        })
    return result


@app.patch("/api/admin/products/{product_id}")
def update_product(product_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    row = db.query(Product).filter(Product.id == product_id).first()
    if not row:
        raise HTTPException(404, "Product not found")
    for key in ("name", "description", "category_id", "available", "image_url",
                "target_audience", "features", "demo_url", "documentation_url"):
        if key in data:
            setattr(row, key, data[key])
    if "status" in data:
        if data["status"] not in ("draft", "published", "unpublished"):
            raise HTTPException(422, "Invalid product status")
        row.status = data["status"]
    audit(db, user, "update", "product", row.id)
    db.commit()
    return {"id": row.id, "name": row.name, "available": row.available}


@app.get("/api/categories")
def list_categories(db: Session = Depends(get_db)):
    return [{"id": r.id, "name": r.name} for r in db.query(Category).all()]


@app.post("/api/admin/categories")
def create_category(data: dict, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    name = str(data.get("name", "")).strip()
    if not name:
        raise HTTPException(422, "Category name is required")
    if db.query(Category).filter(Category.name == name).first():
        raise HTTPException(409, "Category already exists")
    row = Category(name=name)
    db.add(row)
    audit(db, user, "create", "category", row.id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "name": row.name}


@app.post("/api/admin/plans")
def create_plan(data: AdminPlanInput, user: User = Depends(require_role("super_admin", "admin")), db: Session = Depends(get_db)):
    if not db.query(Product).filter(Product.id == data.product_id).first():
        raise HTTPException(404, "Product not found")
    if data.billing_frequency not in ("monthly", "yearly"):
        raise HTTPException(422, "Billing frequency must be monthly or yearly")
    row = Plan(product_id=data.product_id, name=data.name, billing_frequency=data.billing_frequency,
               price=data.price, features=data.features or "")
    db.add(row)
    audit(db, user, "create", "plan", row.id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "name": row.name, "price": row.price}


@app.get("/api/public/products")
def public_products(db: Session = Depends(get_db)):
    rows = db.query(Product).filter(Product.available == True, Product.status == "published").all()
    result = []
    for product in rows:
        category = db.query(Category).filter(Category.id == product.category_id).first()
        result.append({
            "id": product.id,
            "name": product.name,
            "description": product.description,
            "category": category.name if category else "Other",
            "image_url": product.image_url,
            "target_audience": product.target_audience,
            "features": product.features,
            "demo_url": product.demo_url,
            "documentation_url": product.documentation_url,
            "plans": [{
                "id": plan.id,
                "name": plan.name,
                "billing_frequency": plan.billing_frequency,
                "price": plan.price,
            } for plan in product.plans],
        })
    return result


@app.get("/api/public/products/{product_id}")
def public_product_detail(product_id: int, db: Session = Depends(get_db)):
    product = db.query(Product).filter(
        Product.id == product_id,
        Product.available == True,
        Product.status == "published",
    ).first()
    if not product:
        raise HTTPException(404, "Published product not found")
    category = db.query(Category).filter(Category.id == product.category_id).first()
    return {
        "id": product.id,
        "name": product.name,
        "description": product.description,
        "category": category.name if category else "Other",
        "image_url": product.image_url,
        "target_audience": product.target_audience,
        "features": product.features,
        "demo_url": product.demo_url,
        "documentation_url": product.documentation_url,
        "plans": [{
            "id": plan.id,
            "name": plan.name,
            "billing_frequency": plan.billing_frequency,
            "price": plan.price,
            "features": plan.features,
        } for plan in product.plans],
    }


@app.get("/api/public/services")
def public_services(db: Session = Depends(get_db)):
    rows = db.query(Service).filter(Service.status == "published").order_by(Service.id.asc()).all()
    return [{
        "id": row.id,
        "slug": row.slug,
        "name": row.name,
        "summary": row.summary,
        "description": row.description,
        "problems_addressed": row.problems_addressed,
        "target_audience": row.target_audience,
        "process": row.process,
        "deliverables": row.deliverables,
    } for row in rows]


@app.get("/api/public/services/{slug}")
def public_service_detail(slug: str, db: Session = Depends(get_db)):
    row = db.query(Service).filter(Service.slug == slug, Service.status == "published").first()
    if not row:
        raise HTTPException(404, "Published service not found")
    return {
        "slug": row.slug,
        "name": row.name,
        "summary": row.summary,
        "description": row.description,
        "problems_addressed": row.problems_addressed,
        "target_audience": row.target_audience,
        "process": row.process,
        "deliverables": row.deliverables,
    }


@app.get("/api/public/pages/{slug}")
def public_page_detail(slug: str, db: Session = Depends(get_db)):
    row = db.query(CMSPage).filter(CMSPage.slug == slug, CMSPage.status == "published").first()
    if not row:
        raise HTTPException(404, "Published page not found")
    return {"slug": row.slug, "title": row.title, "content": row.content}


@app.get("/api/public/articles")
def public_articles(db: Session = Depends(get_db)):
    rows = db.query(Article).filter(Article.status == "published").order_by(Article.published_at.desc()).all()
    return [{"slug": row.slug, "title": row.title, "summary": row.summary,
             "published_at": str(row.published_at) if row.published_at else None} for row in rows]


@app.get("/api/public/articles/{slug}")
def public_article_detail(slug: str, db: Session = Depends(get_db)):
    row = db.query(Article).filter(Article.slug == slug, Article.status == "published").first()
    if not row:
        raise HTTPException(404, "Published article not found")
    return {"slug": row.slug, "title": row.title, "summary": row.summary, "content": row.content,
            "published_at": str(row.published_at) if row.published_at else None}


@app.post("/api/admin/articles")
def create_article(data: dict, user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    slug = str(data.get("slug", "")).strip().lower()
    title = str(data.get("title", "")).strip()
    if len(title) < 2 or not slug:
        raise HTTPException(422, "Article slug and title are required")
    if db.query(Article).filter(Article.slug == slug).first():
        raise HTTPException(409, "Article slug already exists")
    status = str(data.get("status", "draft"))
    if status not in ("draft", "published", "unpublished"):
        raise HTTPException(422, "Invalid article status")
    row = Article(
        slug=slug,
        title=title,
        summary=str(data.get("summary", "")).strip() or None,
        content=str(data.get("content", "")).strip() or None,
        status=status,
        published_at=datetime.now(timezone.utc) if status == "published" else None,
    )
    db.add(row)
    db.flush()
    db.add(ContentRevision(entity_type="article", entity_id=row.id, actor_id=user.id,
                           action="create", snapshot=json.dumps(data)))
    audit(db, user, "create", "article", row.id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "slug": row.slug, "title": row.title, "status": row.status}


@app.patch("/api/admin/articles/{article_id}")
def update_article(article_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    row = db.query(Article).filter(Article.id == article_id).first()
    if not row:
        raise HTTPException(404, "Article not found")
    for key in ("title", "summary", "content"):
        if key in data:
            setattr(row, key, str(data[key]).strip() or None)
    if "status" in data:
        if data["status"] not in ("draft", "published", "unpublished"):
            raise HTTPException(422, "Invalid article status")
        row.status = data["status"]
        row.published_at = datetime.now(timezone.utc) if row.status == "published" else None
    db.add(ContentRevision(entity_type="article", entity_id=row.id, actor_id=user.id,
                           action="update", snapshot=json.dumps(data)))
    audit(db, user, "update", "article", row.id)
    db.commit()
    return {"id": row.id, "slug": row.slug, "title": row.title, "status": row.status}


@app.get("/api/admin/articles")
def list_admin_articles(user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    rows = db.query(Article).order_by(Article.id.desc()).all()
    return [{"id": row.id, "slug": row.slug, "title": row.title, "summary": row.summary,
             "content": row.content, "status": row.status,
             "published_at": str(row.published_at) if row.published_at else None} for row in rows]


@app.post("/api/admin/services")
def create_service(data: dict, user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    name = str(data.get("name", "")).strip()
    slug = str(data.get("slug", "")).strip().lower()
    if len(name) < 2 or not slug:
        raise HTTPException(422, "Service name and slug are required")
    if db.query(Service).filter(Service.slug == slug).first():
        raise HTTPException(409, "Service slug already exists")
    row = Service(
        slug=slug,
        name=name,
        summary=str(data.get("summary", "")).strip() or None,
        description=str(data.get("description", "")).strip() or None,
        problems_addressed=str(data.get("problems_addressed", "")).strip() or None,
        target_audience=str(data.get("target_audience", "")).strip() or None,
        process=str(data.get("process", "")).strip() or None,
        deliverables=str(data.get("deliverables", "")).strip() or None,
        status=str(data.get("status", "draft")),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    audit(db, user, "create", "service", row.id)
    db.commit()
    return {"id": row.id, "slug": row.slug, "name": row.name, "status": row.status}


@app.get("/api/admin/services")
def list_admin_services(user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    rows = db.query(Service).order_by(Service.id.desc()).all()
    return [{"id": r.id, "slug": r.slug, "name": r.name, "status": r.status} for r in rows]


@app.post("/api/admin/pages")
def create_page(data: dict, user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    slug = str(data.get("slug", "")).strip().lower()
    title = str(data.get("title", "")).strip()
    if not slug or len(title) < 2:
        raise HTTPException(422, "Page slug and title are required")
    if db.query(CMSPage).filter(CMSPage.slug == slug).first():
        raise HTTPException(409, "Page slug already exists")
    row = CMSPage(
        slug=slug,
        title=title,
        content=str(data.get("content", "")).strip() or None,
        status=str(data.get("status", "draft")),
    )
    if row.status == "published":
        row.published_at = datetime.now(timezone.utc)
    db.add(row)
    audit(db, user, "create", "cms_page", row.id)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "slug": row.slug, "title": row.title, "status": row.status}


@app.patch("/api/admin/pages/{page_id}")
def update_page(page_id: int, data: dict, user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    row = db.query(CMSPage).filter(CMSPage.id == page_id).first()
    if not row:
        raise HTTPException(404, "Page not found")
    for key in ("title", "content"):
        if key in data:
            setattr(row, key, str(data[key]).strip())
    if "status" in data:
        if data["status"] not in ("draft", "published", "unpublished"):
            raise HTTPException(422, "Invalid page status")
        row.status = data["status"]
        if row.status == "published":
            row.published_at = datetime.now(timezone.utc)
        elif row.status == "unpublished":
            row.published_at = None
    db.add(ContentRevision(entity_type="cms_page", entity_id=row.id, actor_id=user.id,
                           action="update", snapshot=str(data)))
    audit(db, user, "update", "cms_page", row.id)
    db.commit()
    return {"id": row.id, "slug": row.slug, "title": row.title, "status": row.status}


@app.get("/api/admin/pages")
def list_admin_pages(user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    rows = db.query(CMSPage).order_by(CMSPage.id.desc()).all()
    return [{"id": r.id, "slug": r.slug, "title": r.title, "content": r.content,
             "status": r.status, "published_at": str(r.published_at) if r.published_at else None} for r in rows]


@app.get("/api/admin/media")
def list_admin_media(user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    rows = db.query(MediaAsset).order_by(MediaAsset.id.desc()).all()
    return [{"id": row.id, "name": row.name, "mime_type": row.mime_type, "size": row.size,
             "created_at": str(row.created_at)} for row in rows]


@app.post("/api/admin/media")
async def upload_cms_media(
    file: UploadFile = File(...),
    user: User = Depends(require_role("super_admin", "admin", "content_manager")),
    db: Session = Depends(get_db),
):
    allowed = {
        "image/png": b"\x89PNG\r\n\x1a\n",
        "image/jpeg": b"\xff\xd8\xff",
    }
    if file.content_type not in allowed and file.content_type != "image/webp":
        raise HTTPException(415, "Only PNG, JPEG and WebP images are supported")
    content = await file.read()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(413, "Media file exceeds 10 MB limit")
    valid_signature = (
        content.startswith(allowed[file.content_type])
        if file.content_type in allowed
        else len(content) >= 12 and content.startswith(b"RIFF") and content[8:12] == b"WEBP"
    )
    if not valid_signature:
        raise HTTPException(415, "File content does not match the declared image type")
    import pathlib
    storage = pathlib.Path("storage") / "media"
    storage.mkdir(parents=True, exist_ok=True)
    safe_name = pathlib.Path(file.filename or "image").name
    path = storage / f"{secrets.token_hex(16)}_{safe_name}"
    path.write_bytes(content)
    row = MediaAsset(
        name=safe_name,
        mime_type=file.content_type,
        storage_path=str(path),
        size=len(content),
    )
    db.add(row)
    db.flush()
    audit(db, user, "upload", "media_asset", row.id, safe_name)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "name": row.name, "mime_type": row.mime_type, "size": row.size}


@app.get("/api/admin/media/{media_id}")
def download_cms_media(media_id: int, user: User = Depends(require_role("super_admin", "admin", "content_manager")), db: Session = Depends(get_db)):
    row = db.query(MediaAsset).filter(MediaAsset.id == media_id).first()
    if not row or not os.path.exists(row.storage_path):
        raise HTTPException(404, "Media file not found")
    return FileResponse(row.storage_path, filename=row.name, media_type=row.mime_type)


@app.get("/api/health")
def health():
    payment_ready = bool(os.getenv("RAZORPAY_KEY_ID") and os.getenv("RAZORPAY_KEY_SECRET"))
    return {
        "status": "healthy",
        "database": os.getenv("DATABASE_URL", "sqlite"),
        "payment_mode": "razorpay" if payment_ready else "unconfigured",
    }
