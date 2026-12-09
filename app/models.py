from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from .database import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    email = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)
    role = Column(String, nullable=False, default="custom")
    phone = Column(String)
    company = Column(String)
    avatar_url = Column(String)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    projects = relationship("ProjectMember", back_populates="user")
    subscriptions = relationship("Subscription", back_populates="user")


class Session(Base):
    __tablename__ = "sessions"
    id = Column(Integer, primary_key=True)
    token = Column(String, unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    expires_at = Column(DateTime(timezone=True))


class Organization(Base):
    __tablename__ = "organizations"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    owner_id = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    memberships = relationship("OrganizationMembership", back_populates="organization")


class OrganizationMembership(Base):
    __tablename__ = "organization_memberships"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role = Column(String, nullable=False, default="organization_member")
    is_primary = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    organization = relationship("Organization", back_populates="memberships")
    user = relationship("User")
    __table_args__ = (UniqueConstraint("organization_id", "user_id", name="uq_org_membership"),)


class Category(Base):
    __tablename__ = "product_categories"
    id = Column(Integer, primary_key=True)
    name = Column(String, unique=True, nullable=False)


class CMSPage(Base):
    __tablename__ = "cms_pages"
    id = Column(Integer, primary_key=True)
    slug = Column(String, unique=True, nullable=False)
    title = Column(String, nullable=False)
    content = Column(Text)
    status = Column(String, nullable=False, default="draft")
    published_at = Column(DateTime(timezone=True))
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class Service(Base):
    __tablename__ = "services"
    id = Column(Integer, primary_key=True)
    slug = Column(String, unique=True, nullable=False)
    name = Column(String, nullable=False)
    summary = Column(Text)
    description = Column(Text)
    problems_addressed = Column(Text)
    target_audience = Column(Text)
    process = Column(Text)
    deliverables = Column(Text)
    status = Column(String, nullable=False, default="draft")
    published_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Article(Base):
    __tablename__ = "articles"
    id = Column(Integer, primary_key=True)
    slug = Column(String, unique=True, nullable=False)
    title = Column(String, nullable=False)
    summary = Column(Text)
    content = Column(Text)
    status = Column(String, nullable=False, default="draft")
    published_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class MediaAsset(Base):
    __tablename__ = "media_assets"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    mime_type = Column(String)
    storage_path = Column(String, nullable=False)
    size = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class ContentRevision(Base):
    __tablename__ = "content_revisions"
    id = Column(Integer, primary_key=True)
    entity_type = Column(String, nullable=False)
    entity_id = Column(Integer, nullable=False)
    actor_id = Column(Integer, ForeignKey("users.id"))
    action = Column(String, nullable=False)
    snapshot = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Product(Base):
    __tablename__ = "products"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    description = Column(Text)
    category_id = Column(Integer, ForeignKey("product_categories.id"))
    available = Column(Boolean, default=True)
    image_url = Column(String)
    target_audience = Column(Text)
    features = Column(Text)
    launch_url = Column(String)
    demo_url = Column(String)
    documentation_url = Column(String)
    status = Column(String, nullable=False, default="draft")
    plans = relationship("Plan", back_populates="product")


class Plan(Base):
    __tablename__ = "plans"
    id = Column(Integer, primary_key=True)
    product_id = Column(Integer, ForeignKey("products.id", ondelete="CASCADE"), nullable=False)
    name = Column(String, nullable=False)
    billing_frequency = Column(String, default="monthly")
    price = Column(Float, nullable=False)
    features = Column(Text)
    product = relationship("Product", back_populates="plans")


class Subscription(Base):
    __tablename__ = "subscriptions"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    product_id = Column(Integer, ForeignKey("products.id"))
    plan_id = Column(Integer, ForeignKey("plans.id"))
    status = Column(String, default="pending")
    next_billing = Column(String)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"))
    entitlement_status = Column(String, nullable=False, default="inactive")
    entitlement_updated_at = Column(DateTime(timezone=True))
    provider_subscription_id = Column(String)
    entitlement_provider = Column(String)
    entitlement_external_id = Column(String)
    entitlement_sync_status = Column(String, nullable=False, default="not_configured")
    entitlement_sync_error = Column(Text)
    entitlement_synced_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    user = relationship("User", back_populates="subscriptions")
    product = relationship("Product")
    plan = relationship("Plan")


class EntitlementSync(Base):
    __tablename__ = "entitlement_syncs"
    id = Column(Integer, primary_key=True)
    subscription_id = Column(Integer, ForeignKey("subscriptions.id", ondelete="CASCADE"), nullable=False)
    action = Column(String, nullable=False)
    provider = Column(String)
    provider_reference = Column(String)
    status = Column(String, nullable=False, default="pending")
    attempt_count = Column(Integer, nullable=False, default=0)
    error = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class Project(Base):
    __tablename__ = "projects"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    description = Column(Text)
    status = Column(String, default="Planning")
    progress = Column(Integer, default=0)
    start_date = Column(String)
    delivery_date = Column(String)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"))
    completed_at = Column(DateTime(timezone=True))
    handover_status = Column(String, nullable=False, default="In Progress")
    final_delivery_url = Column(String)
    handover_notes = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    members = relationship("ProjectMember", back_populates="project")
    milestones = relationship("Milestone", back_populates="project")
    tasks = relationship("Task", back_populates="project")


class ProjectMember(Base):
    __tablename__ = "project_members"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"))
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"))
    role = Column(String, default="member")
    project = relationship("Project", back_populates="members")
    user = relationship("User", back_populates="projects")
    __table_args__ = (UniqueConstraint("project_id", "user_id", name="uq_project_member"),)


class Milestone(Base):
    __tablename__ = "milestones"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"))
    title = Column(String, nullable=False)
    description = Column(Text)
    due_date = Column(String)
    status = Column(String, default="Pending")
    project = relationship("Project", back_populates="milestones")


class Task(Base):
    __tablename__ = "tasks"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"))
    title = Column(String, nullable=False)
    description = Column(Text)
    status = Column(String, default="To Do")
    priority = Column(String, default="Medium")
    due_date = Column(String)
    assignee_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"))
    submitted_status = Column(String, nullable=False, default="Not Submitted")
    submission_notes = Column(Text)
    project = relationship("Project", back_populates="tasks")


class ProjectRequest(Base):
    __tablename__ = "project_requests"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    requester_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    budget = Column(String)
    status = Column(String, nullable=False, default="Submitted")
    review_notes = Column(Text)
    rejection_reason = Column(Text)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="SET NULL"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class Proposal(Base):
    __tablename__ = "proposals"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    enquiry_id = Column(Integer, ForeignKey("enquiries.id", ondelete="SET NULL"))
    project_request_id = Column(Integer, ForeignKey("project_requests.id", ondelete="SET NULL"))
    title = Column(String, nullable=False)
    scope = Column(Text)
    deliverables = Column(Text)
    timeline = Column(Text)
    pricing = Column(Text)
    payment_terms = Column(Text)
    conditions = Column(Text)
    status = Column(String, nullable=False, default="Draft")
    version = Column(Integer, nullable=False, default=1)
    expires_at = Column(DateTime(timezone=True))
    accepted_at = Column(DateTime(timezone=True))
    created_by_id = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class ChangeRequest(Base):
    __tablename__ = "change_requests"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    requester_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    priority = Column(String, nullable=False, default="Medium")
    requested_outcome = Column(Text)
    attachment_path = Column(String)
    status = Column(String, nullable=False, default="Submitted")
    scope_assessment = Column(Text)
    cost_assessment = Column(Text)
    timeline_assessment = Column(Text)
    revised_terms = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class PreviewVersion(Base):
    __tablename__ = "preview_versions"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    submitted_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    version_number = Column(String, nullable=False)
    deployment_reference = Column(String)
    preview_url = Column(String)
    status = Column(String, nullable=False, default="Submitted")
    is_published = Column(Boolean, nullable=False, default=False)
    review_notes = Column(Text)
    feedback = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class MeetingRequest(Base):
    __tablename__ = "meeting_requests"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    requester_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="SET NULL"))
    preferred_date = Column(String, nullable=False)
    preferred_time = Column(String, nullable=False)
    purpose = Column(String, nullable=False)
    notes = Column(Text)
    status = Column(String, nullable=False, default="Requested")
    confirmed_date = Column(String)
    confirmed_time = Column(String)
    reschedule_note = Column(Text)
    calendar_provider = Column(String)
    provider_event_id = Column(String)
    calendar_status = Column(String, nullable=False, default="not_configured")
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Invoice(Base):
    __tablename__ = "invoices"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"))
    number = Column(String, unique=True, nullable=False)
    project_name = Column(String)
    amount = Column(Float, nullable=False)
    status = Column(String, default="Pending")
    due_date = Column(String)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Warranty(Base):
    __tablename__ = "warranties"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    duration_days = Column(Integer, nullable=False)
    start_date = Column(String, nullable=False)
    expiry_date = Column(String, nullable=False)
    coverage = Column(Text)
    exclusions = Column(Text)
    terms = Column(Text)
    post_warranty_access_policy = Column(String, nullable=False, default="read_only")
    status = Column(String, nullable=False, default="Active")
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class MaintenanceAgreement(Base):
    __tablename__ = "maintenance_agreements"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    version = Column(Integer, nullable=False, default=1)
    price = Column(Float, nullable=False)
    currency = Column(String, nullable=False, default="INR")
    billing_frequency = Column(String, nullable=False, default="monthly")
    scope = Column(Text)
    included_services = Column(Text)
    excluded_services = Column(Text)
    start_date = Column(String)
    next_billing = Column(String)
    grace_period_days = Column(Integer, nullable=False, default=7)
    renewal_rules = Column(Text)
    terms = Column(Text)
    portal_access_policy = Column(String, nullable=False, default="read_only")
    status = Column(String, nullable=False, default="Proposal")
    accepted_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class MaintenanceCancellationRequest(Base):
    __tablename__ = "maintenance_cancellation_requests"
    id = Column(Integer, primary_key=True)
    agreement_id = Column(Integer, ForeignKey("maintenance_agreements.id", ondelete="CASCADE"), nullable=False)
    requester_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    reason = Column(Text, nullable=False)
    additional_explanation = Column(Text)
    requested_end_date = Column(String)
    status = Column(String, nullable=False, default="Submitted")
    effective_date = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class MaintenanceReactivationRequest(Base):
    __tablename__ = "maintenance_reactivation_requests"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    requester_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    reason = Column(Text, nullable=False)
    required_services = Column(Text)
    status = Column(String, nullable=False, default="Submitted")
    proposal_agreement_id = Column(Integer, ForeignKey("maintenance_agreements.id", ondelete="SET NULL"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class MaintenanceSuspension(Base):
    __tablename__ = "maintenance_suspensions"
    id = Column(Integer, primary_key=True)
    agreement_id = Column(Integer, ForeignKey("maintenance_agreements.id", ondelete="CASCADE"), nullable=False)
    reason = Column(String, nullable=False)
    suspended_at = Column(DateTime(timezone=True), server_default=func.now())
    portal_access_policy = Column(String, nullable=False)
    reactivated_at = Column(DateTime(timezone=True))


class Payment(Base):
    __tablename__ = "payments"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    amount = Column(Float, nullable=False)
    status = Column(String, default="simulated")
    provider = Column(String, default="simulation")
    provider_order_id = Column(String)
    provider_payment_id = Column(String)
    subscription_id = Column(Integer, ForeignKey("subscriptions.id", ondelete="SET NULL"))
    verified_at = Column(DateTime(timezone=True))
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class ProjectInstalment(Base):
    __tablename__ = "project_instalments"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    name = Column(String, nullable=False)
    amount = Column(Float, nullable=False)
    due_date = Column(String, nullable=False)
    status = Column(String, nullable=False, default="Pending")
    invoice_id = Column(Integer, ForeignKey("invoices.id", ondelete="SET NULL"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class PaymentSchedule(Base):
    __tablename__ = "payment_schedules"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"))
    agreement_id = Column(Integer)
    category = Column(String, nullable=False)
    amount = Column(Float, nullable=False)
    due_date = Column(String, nullable=False)
    status = Column(String, nullable=False, default="Pending")
    reminder_history = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class BankTransfer(Base):
    __tablename__ = "bank_transfers"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="SET NULL"))
    schedule_id = Column(Integer, ForeignKey("payment_schedules.id", ondelete="SET NULL"))
    reference = Column(String, nullable=False)
    proof_path = Column(String)
    amount = Column(Float, nullable=False)
    status = Column(String, nullable=False, default="Pending")
    verified_by_id = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Receipt(Base):
    __tablename__ = "receipts"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    payment_id = Column(Integer, ForeignKey("payments.id", ondelete="SET NULL"))
    bank_transfer_id = Column(Integer, ForeignKey("bank_transfers.id", ondelete="SET NULL"))
    number = Column(String, unique=True, nullable=False)
    amount = Column(Float, nullable=False)
    status = Column(String, nullable=False, default="Issued")
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class SupportTicket(Base):
    __tablename__ = "support_tickets"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"))
    subject = Column(String, nullable=False)
    category = Column(String, default="General")
    message = Column(Text)
    status = Column(String, default="Open")
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Enquiry(Base):
    __tablename__ = "enquiries"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    email = Column(String, nullable=False)
    company = Column(String)
    interest_type = Column(String)
    interest_id = Column(Integer)
    description = Column(Text, nullable=False)
    budget = Column(String)
    attachment_name = Column(String)
    attachment_path = Column(String)
    status = Column(String, nullable=False, default="New")
    assigned_to_id = Column(Integer, ForeignKey("users.id"))
    internal_notes = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Notification(Base):
    __tablename__ = "notifications"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"))
    title = Column(String, nullable=False)
    body = Column(Text)
    read = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class ProjectUpdate(Base):
    __tablename__ = "project_updates"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    author_id = Column(Integer, ForeignKey("users.id"))
    title = Column(String, nullable=False)
    body = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Approval(Base):
    __tablename__ = "approvals"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    milestone_id = Column(Integer, ForeignKey("milestones.id", ondelete="CASCADE"))
    requester_id = Column(Integer, ForeignKey("users.id"))
    status = Column(String, default="pending")
    comment = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Document(Base):
    __tablename__ = "documents"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"))
    uploader_id = Column(Integer, ForeignKey("users.id"))
    name = Column(String, nullable=False)
    category = Column(String, default="Project Documents")
    storage_path = Column(String, nullable=False)
    mime_type = Column(String)
    size = Column(Integer, default=0)
    version = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Conversation(Base):
    __tablename__ = "conversations"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Message(Base):
    __tablename__ = "messages"
    id = Column(Integer, primary_key=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False)
    sender_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    body = Column(Text, nullable=False)
    read = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class TicketMessage(Base):
    __tablename__ = "ticket_messages"
    id = Column(Integer, primary_key=True)
    ticket_id = Column(Integer, ForeignKey("support_tickets.id", ondelete="CASCADE"), nullable=False)
    sender_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    body = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Invitation(Base):
    __tablename__ = "invitations"
    id = Column(Integer, primary_key=True)
    email = Column(String, nullable=False)
    role = Column(String, nullable=False)
    token = Column(String, unique=True, nullable=False)
    status = Column(String, default="pending")
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"))
    membership_role = Column(String)
    expires_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    actor_id = Column(Integer, ForeignKey("users.id"))
    action = Column(String, nullable=False)
    entity = Column(String)
    entity_id = Column(Integer)
    details = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class PasswordReset(Base):
    __tablename__ = "password_resets"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token = Column(String, unique=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used = Column(Boolean, default=False)


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True)
    email_updates = Column(Boolean, default=True, nullable=False)
    project_updates = Column(Boolean, default=True, nullable=False)
    billing_updates = Column(Boolean, default=True, nullable=False)


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    channel = Column(String, nullable=False, default="in_app")
    template = Column(String, nullable=False)
    body = Column(Text)
    status = Column(String, nullable=False, default="pending")
    attempt_count = Column(Integer, nullable=False, default=0)
    last_error = Column(Text)
    provider_message_id = Column(String)
    delivery_status = Column(String, nullable=False, default="queued")
    external_status_updated_at = Column(DateTime(timezone=True))
    next_attempt_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class ScheduledAction(Base):
    __tablename__ = "scheduled_actions"
    id = Column(Integer, primary_key=True)
    action_type = Column(String, nullable=False)
    idempotency_key = Column(String, unique=True)
    entity_type = Column(String)
    entity_id = Column(Integer)
    scheduled_for = Column(DateTime(timezone=True), nullable=False)
    status = Column(String, nullable=False, default="pending")
    executed_at = Column(DateTime(timezone=True))
    result = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
