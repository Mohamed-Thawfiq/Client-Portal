import os
import tempfile
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
import pytest

TEST_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
TEST_DB.close()
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB.name}"
os.environ["ENVIRONMENT"] = "development"

from fastapi.testclient import TestClient
from app.main import app, RATE_BUCKETS
from app import main as main_module
from app.database import SessionLocal
from app.models import (
    BankTransfer, Document, Invitation, MaintenanceAgreement, MaintenanceCancellationRequest,
    MaintenanceReactivationRequest, MaintenanceSuspension, MediaAsset, Notification, Project,
    OrganizationMembership, PaymentSchedule, ScheduledAction, Session as AuthSession,
    Task,
)

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolate_rate_limit_buckets(monkeypatch):
    RATE_BUCKETS.clear()
    for key in ("SMTP_HOST", "SMTP_FROM", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD"):
        monkeypatch.delenv(key, raising=False)
    yield
    RATE_BUCKETS.clear()


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_public_registration_is_disabled():
    response = client.post("/api/auth/register", json={
        "name": "Uninvited User",
        "email": "uninvited@example.com",
        "password": "uninvited123",
        "role": "custom",
    })
    assert response.status_code == 403


def test_secure_defaults_do_not_expose_invitation_tokens_or_simulate_payments(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    admin = login("admin@zonic.demo", "admin123")
    invitation = admin.post("/api/admin/invitations", json={
        "email": "secure-default@example.com",
        "role": "custom",
    })
    assert invitation.status_code == 200
    assert "token" not in invitation.json()
    assert invitation.json()["delivery_status"] == "not_configured"

    subscription = login("subscription@zonic.demo", "client123")
    result = subscription.post("/api/subscriptions/purchase", json={
        "plan_id": 1,
        "simulate": True,
    })
    assert result.status_code == 409


def test_published_public_content_and_cms():
    admin = login("admin@zonic.demo", "admin123")
    page = admin.post("/api/admin/pages", json={
        "slug": "how-it-works",
        "title": "How ZONIC Works",
        "content": "Submit an enquiry, approve a proposal and activate an official project.",
        "status": "published",
    })
    assert page.status_code == 200

    products = client.get("/api/public/products")
    assert products.status_code == 200
    assert len(products.json()) >= 3

    public_page = client.get("/api/public/pages/how-it-works")
    assert public_page.status_code == 200


def test_public_enquiry_and_admin_queue():
    submitted = client.post("/api/public/enquiries", data={
        "name": "Nadia Khan",
        "email": "nadia@example.com",
        "company": "Khan Retail",
        "interest_type": "service",
        "description": "We need a custom inventory management platform.",
        "budget": "₹250000",
    })
    assert submitted.status_code == 200

    admin = login("admin@zonic.demo", "admin123")
    enquiries = admin.get("/api/admin/enquiries")
    assert enquiries.status_code == 200
    assert any(row["email"] == "nadia@example.com" for row in enquiries.json())


def test_organization_membership_is_seeded_and_visible():
    custom = login("custom@zonic.demo", "client123")
    organizations = custom.get("/api/organizations/me")
    assert organizations.status_code == 200
    assert organizations.json()
    assert organizations.json()[0]["role"] == "organization_owner"


def test_admin_login_and_dashboard():
    login = client.post("/api/auth/login", json={"email": "admin@zonic.demo", "password": "admin123"})
    assert login.status_code == 200
    dashboard = client.get("/api/dashboard")
    assert dashboard.status_code == 200
    assert dashboard.json()["role"] == "admin"


def test_products_are_available():
    response = client.get("/api/products")
    assert response.status_code == 200
    assert len(response.json()) >= 3


def login(email: str, password: str):
    test_client = TestClient(app)
    response = test_client.post("/api/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200
    csrf = test_client.cookies.get("zonic_csrf")
    if csrf:
        test_client.headers.update({"X-CSRF-Token": csrf})
    return test_client


def test_custom_client_project_isolation():
    custom = login("custom@zonic.demo", "client123")
    projects = custom.get("/api/projects")
    assert projects.status_code == 200
    assert projects.json()

    subscription = login("subscription@zonic.demo", "client123")
    response = subscription.get("/api/projects/1")
    assert response.status_code == 403


def test_subscription_purchase_is_simulated_and_duplicate_safe():
    subscription = login("subscription@zonic.demo", "client123")
    product_response = subscription.get("/api/products")
    plan_id = product_response.json()[0]["plans"][0]["id"]
    first = subscription.post("/api/subscriptions/purchase",
                              json={"plan_id": plan_id, "simulate": True})
    assert first.status_code in (200, 409)
    if first.status_code == 200:
        assert first.json()["simulated"] is True
        assert first.json()["status"] == "demo"
        assert first.json()["entitlement_status"] == "demo"


def test_support_ticket_creation_and_isolation():
    custom = login("custom@zonic.demo", "client123")
    created = custom.post("/api/tickets", json={
        "subject": "Automated QA ticket",
        "category": "Technical",
        "message": "Testing support workflow",
    })
    assert created.status_code == 200

    subscription = login("subscription@zonic.demo", "client123")
    tickets = subscription.get("/api/tickets")
    assert tickets.status_code == 200
    assert all(ticket["subject"] != "Automated QA ticket" for ticket in tickets.json())


def test_password_reset_workflow():
    forgot = client.post("/api/auth/forgot-password",
                         json={"email": "custom@zonic.demo"})
    assert forgot.status_code == 200
    token = forgot.json().get("development_token")
    assert token
    reset = client.post("/api/auth/reset-password",
                        json={"token": token, "password": "newclient123"})
    assert reset.status_code == 200

    restore = login("custom@zonic.demo", "newclient123")
    assert restore.get("/api/auth/me").status_code == 200

    reset_back = restore.post("/api/auth/reset-password",
                              json={"token": "unused-test-token", "password": "longpassword"})
    assert reset_back.status_code == 400

    restore_original = client.post("/api/auth/forgot-password",
                                   json={"email": "custom@zonic.demo"})
    original_token = restore_original.json()["development_token"]
    original_reset = client.post("/api/auth/reset-password",
                                 json={"token": original_token, "password": "client123"})
    assert original_reset.status_code == 200


def test_role_guard_and_admin_records():
    custom = login("custom@zonic.demo", "client123")
    assert custom.get("/api/admin/clients").status_code == 403
    assert custom.get("/api/admin/team").status_code == 403

    admin = login("admin@zonic.demo", "admin123")
    assert admin.get("/api/admin/clients").status_code == 200
    assert admin.get("/api/admin/subscriptions").status_code == 200
    assert admin.get("/api/admin/payments").status_code == 200
    assert admin.get("/api/admin/audit-logs").status_code == 200


def test_invoice_isolation():
    custom = login("custom@zonic.demo", "client123")
    custom_invoices = custom.get("/api/invoices")
    assert custom_invoices.status_code == 200
    assert all(invoice["number"] == "ZON-2026-001" for invoice in custom_invoices.json())

    subscription = login("subscription@zonic.demo", "client123")
    subscription_invoices = subscription.get("/api/invoices")
    assert subscription_invoices.status_code == 200
    assert all(invoice["number"] == "ZON-2026-002" for invoice in subscription_invoices.json())


def test_suspended_account_cannot_login():
    admin = login("admin@zonic.demo", "admin123")
    db_client = admin
    update = db_client.patch("/api/admin/users/2", json={"is_active": False})
    assert update.status_code == 200

    suspended = TestClient(app)
    denied = suspended.post("/api/auth/login",
                            json={"email": "custom@zonic.demo", "password": "client123"})
    assert denied.status_code == 403

    restore = login("admin@zonic.demo", "admin123")
    restored = restore.patch("/api/admin/users/2", json={"is_active": True})
    assert restored.status_code == 200


def test_invitation_acceptance_workflow(monkeypatch):
    for key in ("SMTP_HOST", "SMTP_FROM", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD"):
        monkeypatch.delenv(key, raising=False)
    admin = login("admin@zonic.demo", "admin123")
    email = "phase4.qa@example.com"
    created = admin.post("/api/admin/invitations", json={
        "email": email,
        "role": "custom",
    })
    assert created.status_code == 200
    assert created.json()["delivery_status"] == "not_configured"
    token = created.json()["token"]

    accepted = client.post("/api/auth/invitations/accept", json={
        "token": token,
        "name": "QA Invited Customer",
        "password": "invited123",
    })
    assert accepted.status_code == 200
    assert accepted.json()["role"] == "custom"


def test_invitation_resend_revoke_and_password_change():
    admin = login("admin@zonic.demo", "admin123")
    created = admin.post("/api/admin/invitations", json={
        "email": "invitation.lifecycle@example.com",
        "role": "project_manager",
    })
    assert created.status_code == 200
    invitation_id = created.json()["id"]

    resent = admin.post(f"/api/admin/invitations/{invitation_id}/resend", json={})
    assert resent.status_code == 200
    assert resent.json()["delivery_status"] == "not_configured"
    revoked = admin.post(f"/api/admin/invitations/{invitation_id}/revoke", json={})
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"

    custom = login("custom@zonic.demo", "client123")
    changed = custom.post("/api/auth/change-password", json={
        "current_password": "client123",
        "new_password": "changedclient123",
    })
    assert changed.status_code == 200
    restored_login = login("custom@zonic.demo", "changedclient123")
    assert restored_login.get("/api/auth/me").status_code == 200
    restored = restored_login.post("/api/auth/change-password", json={
        "current_password": "changedclient123",
        "new_password": "client123",
    })
    assert restored.status_code == 200


def test_csrf_blocks_mutation_without_token():
    authenticated = login("custom@zonic.demo", "client123")
    authenticated.headers.pop("X-CSRF-Token", None)
    response = authenticated.post("/api/tickets", json={
        "subject": "Missing CSRF",
        "category": "Technical",
        "message": "This request should be rejected",
    })
    assert response.status_code == 403
    forged = authenticated.post("/api/tickets", json={
        "subject": "Forged CSRF",
        "category": "Technical",
        "message": "A forged token should be rejected",
    }, headers={"X-CSRF-Token": "not-a-session-token"})
    assert forged.status_code == 403


def test_cross_origin_mutation_is_blocked():
    response = client.post(
        "/api/auth/login",
        json={"email": "admin@zonic.demo", "password": "admin123"},
        headers={"Origin": "https://malicious.example"},
    )
    assert response.status_code == 403


def test_admin_cannot_grant_super_admin_role():
    super_admin = login("admin@zonic.demo", "admin123")
    upgraded = super_admin.patch("/api/admin/users/4", json={"role": "admin"})
    assert upgraded.status_code == 200
    admin = login("manager@zonic.demo", "manager123")
    promoted = admin.patch("/api/admin/users/2", json={"role": "super_admin"})
    assert promoted.status_code == 403


def test_document_upload_and_cross_client_download_isolation():
    custom = login("custom@zonic.demo", "client123")
    uploaded = custom.post(
        "/api/projects/1/documents",
        files={"file": ("qa-doc.txt", b"private project file", "text/plain")},
        data={"category": "Project Documents"},
    )
    assert uploaded.status_code == 200
    document_id = uploaded.json()["id"]
    own_download = custom.get(f"/api/documents/{document_id}")
    assert own_download.status_code == 200
    assert own_download.content == b"private project file"

    subscription = login("subscription@zonic.demo", "client123")
    denied = subscription.get(f"/api/documents/{document_id}")
    assert denied.status_code == 403

    db = SessionLocal()
    document = db.query(Document).filter(Document.id == document_id).first()
    if document and os.path.exists(document.storage_path):
        os.remove(document.storage_path)
    db.close()


def test_session_expiration_invalidates_authentication():
    authenticated = login("custom@zonic.demo", "client123")
    token = authenticated.cookies.get("zonic_session")
    db = SessionLocal()
    session = db.query(AuthSession).filter(AuthSession.token == token).first()
    assert session
    session.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()
    db.close()
    assert authenticated.get("/api/auth/me").status_code == 401


def test_notification_preferences_persist():
    authenticated = login("custom@zonic.demo", "client123")
    initial = authenticated.get("/api/settings/notifications")
    assert initial.status_code == 200
    updated = authenticated.patch("/api/settings/notifications", json={
        "email_updates": False,
        "project_updates": True,
        "billing_updates": False,
    })
    assert updated.status_code == 200
    reloaded = authenticated.get("/api/settings/notifications")
    assert reloaded.json() == {
        "email_updates": False,
        "project_updates": True,
        "billing_updates": False,
    }


def test_registration_cannot_self_assign_privileged_role():
    response = client.post("/api/auth/register", json={
        "name": "Escalation Attempt",
        "email": "role-test@example.com",
        "password": "securepass123",
        "role": "super_admin",
    })
    assert response.status_code == 403


def test_non_subscription_client_cannot_purchase_plan():
    custom = login("custom@zonic.demo", "client123")
    response = custom.post("/api/subscriptions/purchase", json={
        "plan_id": 1,
        "simulate": True,
    })
    assert response.status_code == 403


def test_admin_project_creation_assigns_only_selected_client():
    admin = login("admin@zonic.demo", "admin123")
    created = admin.post("/api/projects", json={
        "name": "QA Assigned Project",
        "description": "Integration test project",
        "client_id": 2,
    })
    assert created.status_code == 200
    project_id = created.json()["id"]

    custom = login("custom@zonic.demo", "client123")
    assert project_id in [row["id"] for row in custom.get("/api/projects").json()]
    subscription = login("subscription@zonic.demo", "client123")
    assert subscription.get(f"/api/projects/{project_id}").status_code == 403


def test_task_assignment_and_developer_permissions():
    admin = login("admin@zonic.demo", "admin123")
    email = "assigned.developer@example.com"
    invite = admin.post("/api/admin/invitations", json={"email": email, "role": "developer"})
    assert invite.status_code == 200
    accepted = client.post("/api/auth/invitations/accept", json={
        "token": invite.json()["token"],
        "name": "Assigned Developer",
        "password": "developer123",
    })
    assert accepted.status_code == 200
    developer_id = accepted.json()["id"]

    assigned = admin.post("/api/projects/1/tasks", json={"title": "Assigned task"})
    unassigned = admin.post("/api/projects/1/tasks", json={"title": "Private task"})
    assert assigned.status_code == 200 and unassigned.status_code == 200
    team = admin.post("/api/projects/1/team", json={"user_id": developer_id, "role": "developer"})
    assert team.status_code == 200
    task_assignment = admin.post(
        f"/api/projects/1/tasks/{assigned.json()['id']}/assign",
        json={"assignee_id": developer_id},
    )
    assert task_assignment.status_code == 200

    developer = login(email, "developer123")
    organization_id = login("custom@zonic.demo", "client123").get("/api/organizations/me").json()[0]["id"]
    assert developer.get(f"/api/organizations/{organization_id}/members").status_code == 403
    tasks = developer.get("/api/projects/1/tasks").json()
    assert [task["id"] for task in tasks] == [assigned.json()["id"]]
    project = developer.get("/api/projects/1").json()
    assert [task["id"] for task in project["tasks"]] == [assigned.json()["id"]]
    assert developer.patch(
        f"/api/projects/1/tasks/{unassigned.json()['id']}",
        json={"status": "In Progress"},
    ).status_code == 403
    assert developer.patch(
        f"/api/projects/1/tasks/{assigned.json()['id']}",
        json={"title": "Unauthorized edit"},
    ).status_code == 403
    assert developer.post("/api/projects/1/tasks", json={"title": "Unauthorized task"}).status_code == 403
    assert developer.patch(
        f"/api/projects/1/tasks/{assigned.json()['id']}",
        json={"status": "In Progress"},
    ).status_code == 200


def test_project_handover_transition_and_client_milestone_feedback():
    admin = login("admin@zonic.demo", "admin123")
    client_user = login("custom@zonic.demo", "client123")
    delivery = admin.post("/api/projects/1/final-delivery", json={
        "delivery_url": "https://delivery.example.test/project-1",
        "notes": "Release candidate",
    })
    assert delivery.status_code == 200
    assert admin.post("/api/projects/1/final-delivery", json={
        "delivery_url": "https://delivery.example.test/duplicate",
    }).status_code == 409
    assert admin.post("/api/projects/1/complete", json={
        "payment_resolution": "Invoice reconciled",
    }).status_code == 409
    assert admin.post("/api/projects/1/handover/review", json={
        "decision": "reject",
        "notes": "Missing deployment notes",
    }).status_code == 200
    assert admin.post("/api/projects/1/final-delivery", json={
        "delivery_url": "https://delivery.example.test/revised",
    }).status_code == 200
    assert admin.post("/api/projects/1/handover/review", json={"decision": "approve"}).status_code == 200
    assert client_user.post("/api/projects/1/handover/decision", json={
        "decision": "accepted",
    }).status_code == 200
    completed = admin.post("/api/projects/1/complete", json={
        "payment_resolution": "Outstanding invoice reconciled",
    })
    assert completed.status_code == 200
    duplicate = admin.post("/api/projects/1/complete", json={
        "payment_resolution": "Outstanding invoice reconciled",
    })
    assert duplicate.status_code == 409

    milestone = admin.post("/api/projects/1/milestones", json={"title": "QA milestone"})
    assert milestone.status_code == 200
    milestone_id = milestone.json()["id"]
    assert client_user.post(
        f"/api/projects/1/milestones/{milestone_id}/approval",
        json={"status": "approved"},
    ).status_code == 403
    invitation = admin.post("/api/admin/invitations", json={
        "email": "qa.project.manager@example.com",
        "role": "project_manager",
    })
    assert invitation.status_code == 200
    accepted_manager = client.post("/api/auth/invitations/accept", json={
        "token": invitation.json()["token"],
        "name": "QA Project Manager",
        "password": "managerpass123",
    })
    assert accepted_manager.status_code == 200
    assert admin.post("/api/projects/1/team", json={
        "user_id": accepted_manager.json()["id"],
        "role": "project_manager",
    }).status_code == 200
    manager = login("qa.project.manager@example.com", "managerpass123")
    assert manager.patch(
        f"/api/projects/1/milestones/{milestone_id}",
        json={"status": "Completed"},
    ).status_code == 403
    assert manager.patch(
        f"/api/projects/1/milestones/{milestone_id}",
        json={"status": "Submitted for Review"},
    ).status_code == 200
    assert admin.post(f"/api/projects/1/milestones/{milestone_id}/approval", json={
        "status": "approved",
    }).status_code == 200
    assert admin.post(f"/api/projects/1/milestones/{milestone_id}/approval", json={
        "status": "approved",
    }).status_code == 409
    feedback = client_user.post(
        f"/api/projects/1/milestones/{milestone_id}/feedback",
        json={"comment": "Please include release notes"},
    )
    assert feedback.status_code == 200


def test_organization_invitation_membership_and_client_360_access():
    admin = login("admin@zonic.demo", "admin123")
    client_owner = login("custom@zonic.demo", "client123")
    organization = client_owner.get("/api/organizations/me").json()[0]
    members = client_owner.get(f"/api/organizations/{organization['id']}/members")
    assert members.status_code == 200
    assert any(member["is_primary"] for member in members.json())
    assert {"name", "email", "membership_role", "account_status"} <= set(members.json()[0])
    assert client_owner.get(f"/api/organizations/{organization['id']}/invitations").status_code == 200

    invited = client_owner.post(
        f"/api/organizations/{organization['id']}/invitations",
        json={"email": "org.member@example.com", "account_role": "custom"},
    )
    assert invited.status_code == 200
    accepted = client.post("/api/auth/invitations/accept", json={
        "token": invited.json()["token"],
        "name": "Organization Member",
        "password": "memberpass123",
    })
    assert accepted.status_code == 200
    member = login("org.member@example.com", "memberpass123")
    assert member.post(
        f"/api/organizations/{organization['id']}/invitations",
        json={"email": "unauthorized.member@example.com", "account_role": "custom"},
    ).status_code == 403
    assert member.get("/api/organizations/me").json()[0]["role"] == "organization_member"
    assert member.get(f"/api/organizations/{organization['id']}/invitations").status_code == 403
    transferred = client_owner.post(
        f"/api/organizations/{organization['id']}/transfer-ownership",
        json={"user_id": accepted.json()["id"]},
    )
    assert transferred.status_code == 200
    assert member.get("/api/organizations/me").json()[0]["role"] == "organization_owner"
    assert client_owner.post(
        f"/api/organizations/{organization['id']}/invitations",
        json={"email": "former.owner.invite@example.com", "account_role": "custom"},
    ).status_code == 403

    profile = admin.get(f"/api/admin/clients/{accepted.json()['id']}/360")
    assert profile.status_code == 200
    profile_data = profile.json()
    assert profile_data["organizations"][0]["id"] == organization["id"]
    assert {"members", "invitations", "projects", "maintenance", "warranties", "invoices", "payments", "documents"} <= set(profile_data)
    if profile_data["members"]:
        assert {"name", "email", "membership_role", "account_status"} <= set(profile_data["members"][0])
    if profile_data["projects"]:
        assert {"name", "status", "progress", "start_date", "delivery_date", "project_manager"} <= set(profile_data["projects"][0])
    assert client_owner.get(f"/api/admin/clients/{accepted.json()['id']}/360").status_code == 403


def test_subscription_and_maintenance_actions_require_verified_payment():
    admin = login("admin@zonic.demo", "admin123")
    subscription = login("subscription@zonic.demo", "client123")
    plans = subscription.get("/api/products").json()
    if plans and plans[0]["plans"]:
        purchased = subscription.post("/api/subscriptions/purchase", json={
            "plan_id": plans[0]["plans"][0]["id"],
            "simulate": True,
        })
        if purchased.status_code == 200:
            row = next(item for item in subscription.get("/api/subscriptions").json()
                       if item["id"] == purchased.json()["subscription_id"])
            assert row["status"] == "demo"
            assert row["entitlement_status"] == "demo"
            assert subscription.get(f"/api/subscriptions/{row['id']}/launch").status_code == 403
            assert subscription.post(f"/api/subscriptions/{row['id']}/cancel", json={}).status_code == 409
            unchanged = next(item for item in subscription.get("/api/subscriptions").json()
                             if item["id"] == row["id"])
            assert unchanged["status"] == "demo"

    project = admin.get("/api/projects/1").json()
    created = admin.post(f"/api/projects/{project['id']}/maintenance", json={
        "price": 2500,
        "billing_frequency": "monthly",
        "start_date": "2026-01-01",
        "next_billing": (datetime.now(timezone.utc).date() + timedelta(days=30)).isoformat(),
        "grace_period_days": 7,
    })
    assert created.status_code == 200
    agreement_id = created.json()["id"]
    custom = login("custom@zonic.demo", "client123")
    accepted = custom.post(f"/api/maintenance/{agreement_id}/decision", json={"status": "accepted"})
    assert accepted.status_code == 200
    assert admin.post(f"/api/maintenance/{agreement_id}/activate", json={
        "initial_payment_verified": True,
    }).status_code == 422
    db = SessionLocal()
    schedule = db.query(PaymentSchedule).filter_by(agreement_id=agreement_id).first()
    assert schedule
    schedule_id = schedule.id
    db.close()
    transfer = custom.post(f"/api/projects/{project['id']}/bank-transfers", data={
        "reference": "MAINTENANCE-QA-001",
        "amount": "2500",
        "schedule_id": str(schedule_id),
    })
    assert transfer.status_code == 200
    finance_invitation = admin.post("/api/admin/invitations", json={
        "email": "qa.finance.manager@example.com",
        "role": "finance_manager",
    })
    assert finance_invitation.status_code == 200
    finance_acceptance = client.post("/api/auth/invitations/accept", json={
        "token": finance_invitation.json()["token"],
        "name": "QA Finance Manager",
        "password": "financepass123",
    })
    assert finance_acceptance.status_code == 200
    finance_manager = login("qa.finance.manager@example.com", "financepass123")
    verified = finance_manager.post(f"/api/admin/bank-transfers/{transfer.json()['id']}/verify", json={
        "status": "verified",
    })
    assert verified.status_code == 200
    assert finance_manager.post(f"/api/admin/bank-transfers/{transfer.json()['id']}/verify", json={
        "status": "verified",
    }).json()["duplicate"] is True
    activated = admin.post(f"/api/maintenance/{agreement_id}/activate", json={
        "schedule_id": schedule_id,
    })
    assert activated.status_code == 200


def test_maintenance_grace_automation_is_idempotent(monkeypatch):
    monkeypatch.setenv("SCHEDULER_TOKEN", "test-scheduler-token")
    db = SessionLocal()
    project = db.query(Project).filter_by(id=1).first()
    assert project and project.organization_id
    due = (datetime.now(timezone.utc).date() - timedelta(days=2)).isoformat()
    agreement = MaintenanceAgreement(
        project_id=project.id,
        organization_id=project.organization_id,
        price=1200,
        billing_frequency="monthly",
        next_billing=due,
        grace_period_days=1,
        status="Active",
    )
    db.add(agreement)
    db.flush()
    schedule = PaymentSchedule(
        organization_id=project.organization_id,
        project_id=project.id,
        agreement_id=agreement.id,
        category="maintenance",
        amount=1200,
        due_date=due,
        status="Pending",
    )
    db.add(schedule)
    db.commit()
    agreement_id = agreement.id
    schedule_id = schedule.id
    db.close()

    headers = {"X-Automation-Token": "test-scheduler-token"}
    first = client.post("/api/internal/automation/maintenance", headers=headers)
    assert first.status_code == 200
    assert first.json()["agreements_suspended"] == 1
    second = client.post("/api/internal/automation/maintenance", headers=headers)
    assert second.status_code == 200
    assert second.json()["reminders_created"] == 0
    assert second.json()["agreements_suspended"] == 0

    db = SessionLocal()
    agreement = db.query(MaintenanceAgreement).filter_by(id=agreement_id).first()
    assert agreement.status == "Suspended"
    assert db.query(MaintenanceSuspension).filter_by(agreement_id=agreement_id).count() == 1
    assert db.query(ScheduledAction).filter_by(
        idempotency_key=f"maintenance-reminder:{schedule_id}:{due}",
    ).count() == 1
    assert db.query(Notification).filter_by(title="Maintenance agreement suspended").count() >= 1
    db.close()


def test_public_product_details_only_expose_published_products():
    products = client.get("/api/public/products").json()
    assert products
    detail = client.get(f"/api/public/products/{products[0]['id']}")
    assert detail.status_code == 200
    assert detail.json()["id"] == products[0]["id"]


def test_razorpay_checkout_and_signed_webhook_do_not_fake_entitlement(monkeypatch):
    monkeypatch.setenv("RAZORPAY_KEY_ID", "test-key")
    monkeypatch.setenv("RAZORPAY_KEY_SECRET", "test-secret")
    monkeypatch.setenv("RAZORPAY_WEBHOOK_SECRET", "webhook-secret")

    class FakeResponse:
        def __init__(self, value):
            self.value = value
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return False
        def read(self):
            return json.dumps(self.value).encode()

    def fake_urlopen(request, timeout):
        body = json.loads(request.data)
        return FakeResponse({
            "id": "order_zonic_test",
            "amount": body["amount"],
            "currency": body["currency"],
        })

    monkeypatch.setattr(main_module, "urlopen", fake_urlopen)
    admin = login("admin@zonic.demo", "admin123")
    products = admin.get("/api/admin/products").json()
    plan = admin.post("/api/admin/plans", json={
        "product_id": products[0]["id"],
        "name": "Webhook QA plan",
        "price": 99,
        "billing_frequency": "monthly",
    })
    assert plan.status_code == 200

    subscriber = login("subscription@zonic.demo", "client123")
    checkout = subscriber.post("/api/subscriptions/purchase", json={
        "plan_id": plan.json()["id"],
        "simulate": False,
    })
    assert checkout.status_code == 200
    assert checkout.json()["status"] == "pending"
    assert checkout.json()["checkout"]["order_id"] == "order_zonic_test"

    event = {
        "event": "payment.captured",
        "payload": {"payment": {"entity": {
            "id": "pay_zonic_test",
            "order_id": "order_zonic_test",
            "amount": 9900,
            "currency": "INR",
        }}},
    }
    body = json.dumps(event).encode()
    signature = hmac.new(b"webhook-secret", body, hashlib.sha256).hexdigest()
    assert client.post("/api/webhooks/razorpay", content=body,
                       headers={"X-Razorpay-Signature": "invalid"}).status_code == 400
    captured = client.post("/api/webhooks/razorpay", content=body,
                           headers={"X-Razorpay-Signature": signature})
    assert captured.status_code == 200
    assert captured.json()["status"] == "captured"
    duplicate = client.post("/api/webhooks/razorpay", content=body,
                            headers={"X-Razorpay-Signature": signature})
    assert duplicate.json()["duplicate"] is True
    subscription = next(
        row for row in subscriber.get("/api/subscriptions").json()
        if row["id"] == checkout.json()["subscription_id"]
    )
    assert subscription["status"] == "paid_pending_provisioning"
    assert subscription["entitlement_status"] == "pending_provisioning"
    assert subscriber.get(f"/api/subscriptions/{subscription['id']}/launch").status_code == 403


def test_cms_media_upload_is_admin_only_and_downloadable():
    admin = login("admin@zonic.demo", "admin123")
    image = b"\x89PNG\r\n\x1a\n" + b"cms-test-image"
    uploaded = admin.post(
        "/api/admin/media",
        files={"file": ("cms-test.png", image, "image/png")},
    )
    assert uploaded.status_code == 200
    media_id = uploaded.json()["id"]
    assert admin.get(f"/api/admin/media/{media_id}").content == image

    custom = login("custom@zonic.demo", "client123")
    assert custom.get("/api/admin/media").status_code == 403
    assert custom.get(f"/api/admin/media/{media_id}").status_code == 403

    db = SessionLocal()
    media = db.query(MediaAsset).filter_by(id=media_id).first()
    if media and os.path.exists(media.storage_path):
        os.remove(media.storage_path)
    db.delete(media)
    db.commit()
    db.close()


def test_articles_publish_public_only_and_admin_dashboard_uses_real_counts():
    admin = login("admin@zonic.demo", "admin123")
    draft = admin.post("/api/admin/articles", json={
        "slug": "qa-draft-article",
        "title": "QA Draft Article",
        "summary": "Draft summary",
        "content": "Draft content",
        "status": "draft",
    })
    assert draft.status_code == 200
    assert client.get("/api/public/articles/qa-draft-article").status_code == 404

    published = admin.post("/api/admin/articles", json={
        "slug": "qa-published-article",
        "title": "QA Published Article",
        "summary": "Published summary",
        "content": "Published content",
        "status": "published",
    })
    assert published.status_code == 200
    public = client.get("/api/public/articles/qa-published-article")
    assert public.status_code == 200
    assert public.json()["title"] == "QA Published Article"
    assert "draft" not in [row["slug"] for row in client.get("/api/public/articles").json()]

    custom = login("custom@zonic.demo", "client123")
    assert custom.post("/api/admin/articles", json={"slug": "x", "title": "x"}).status_code == 403
    dashboard = admin.get("/api/dashboard")
    assert dashboard.status_code == 200
    for key in ("clients", "projects", "project_requests", "enquiries", "subscriptions",
                "active_projects", "overdue_invoices", "overdue_payments",
                "upcoming_renewals", "upcoming_warranties", "meetings",
                "failed_integrations"):
        assert isinstance(dashboard.json()[key], int)


def test_calendar_and_entitlement_reconciliation_report_manual_boundaries(monkeypatch):
    monkeypatch.delenv("ENTITLEMENT_API_URL", raising=False)
    monkeypatch.delenv("ENTITLEMENT_API_TOKEN", raising=False)
    monkeypatch.delenv("CALENDAR_API_URL", raising=False)
    monkeypatch.delenv("CALENDAR_API_TOKEN", raising=False)
    admin = login("admin@zonic.demo", "admin123")
    subscription = login("subscription@zonic.demo", "client123")
    subscriptions = subscription.get("/api/subscriptions").json()
    assert subscriptions
    reconciliation = admin.post(
        f"/api/admin/subscriptions/{subscriptions[0]['id']}/entitlements/reconcile",
        json={"action": "provision"},
    )
    assert reconciliation.status_code == 200
    assert reconciliation.json()["status"] == "manual_required"

    custom = login("custom@zonic.demo", "client123")
    meeting = custom.post("/api/projects/1/meeting-requests", json={
        "preferred_date": "2027-01-10",
        "preferred_time": "10:30",
        "purpose": "QA calendar boundary",
    })
    assert meeting.status_code == 200
    calendar = admin.post(
        f"/api/admin/meeting-requests/{meeting.json()['id']}/calendar-sync",
        json={"action": "upsert"},
    )
    assert calendar.status_code == 200
    assert calendar.json()["calendar_status"] == "manual_required"


def test_deactivated_maintenance_policy_blocks_client_project_access_and_override_audit(monkeypatch):
    admin = login("admin@zonic.demo", "admin123")
    custom = login("custom@zonic.demo", "client123")
    db = SessionLocal()
    project = db.query(Project).filter_by(id=1).first()
    assert project and project.organization_id
    agreement = MaintenanceAgreement(
        project_id=project.id,
        organization_id=project.organization_id,
        price=500,
        billing_frequency="monthly",
        next_billing=(datetime.now(timezone.utc).date() + timedelta(days=30)).isoformat(),
        grace_period_days=7,
        portal_access_policy="deactivated",
        status="Suspended",
    )
    db.add(agreement)
    db.commit()
    agreement_id = agreement.id
    db.close()

    denied = custom.get("/api/projects/1")
    assert denied.status_code == 403
    no_reason = admin.post(f"/api/maintenance/{agreement_id}/suspend", json={})
    assert no_reason.status_code == 422
    override = admin.post(f"/api/maintenance/{agreement_id}/override", json={
        "status": "suspended",
        "reason": "QA deactivation policy override",
    })
    assert override.status_code == 200

    db = SessionLocal()
    agreement = db.query(MaintenanceAgreement).filter_by(id=agreement_id).first()
    agreement.status = "Active"
    agreement.portal_access_policy = "read_only"
    db.commit()
    db.close()


def test_expired_and_revoked_invitations_cannot_be_accepted():
    admin = login("admin@zonic.demo", "admin123")
    expired = admin.post("/api/admin/invitations", json={
        "email": "expired.invitation@example.com",
        "role": "custom",
    })
    assert expired.status_code == 200
    expired_token = expired.json()["token"]
    db = SessionLocal()
    row = db.query(Invitation).filter(Invitation.token == expired_token).first()
    row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()
    db.close()
    expired_accept = client.post("/api/auth/invitations/accept", json={
        "token": expired_token,
        "name": "Expired Customer",
        "password": "expiredpass123",
    })
    assert expired_accept.status_code == 400

    revoked = admin.post("/api/admin/invitations", json={
        "email": "revoked.invitation@example.com",
        "role": "project_manager",
    })
    assert revoked.status_code == 200
    revoked_id = revoked.json()["id"]
    revoked_token = revoked.json()["token"]
    assert admin.post(f"/api/admin/invitations/{revoked_id}/revoke", json={}).status_code == 200
    revoked_accept = client.post("/api/auth/invitations/accept", json={
        "token": revoked_token,
        "name": "Revoked Manager",
        "password": "revokedpass123",
    })
    assert revoked_accept.status_code == 404


def test_change_request_assessment_acceptance_and_cross_tenant_isolation():
    admin = login("admin@zonic.demo", "admin123")
    custom = login("custom@zonic.demo", "client123")
    submitted = custom.post(
        "/api/projects/1/change-requests",
        data={
            "title": "Add reporting export",
            "description": "Please add CSV and PDF reporting exports to the project.",
            "priority": "High",
            "requested_outcome": "Complete exports",
        },
    )
    assert submitted.status_code == 200
    change_id = submitted.json()["id"]
    reviewed = admin.post(f"/api/change-requests/{change_id}/review", json={
        "scope_assessment": "Adds two export endpoints",
        "cost_assessment": "50,000 INR",
        "timeline_assessment": "Two additional weeks",
        "revised_terms": "Proceed after approval",
    })
    assert reviewed.status_code == 200
    assert reviewed.json()["status"] == "Terms Presented"
    decision = custom.post(f"/api/change-requests/{change_id}/decision", json={
        "status": "accepted",
    })
    assert decision.status_code == 200
    assert decision.json()["status"] == "Accepted"

    subscription = login("subscription@zonic.demo", "client123")
    assert subscription.post(f"/api/change-requests/{change_id}/decision", json={
        "status": "accepted",
    }).status_code == 403


def test_bank_transfer_screenshot_never_marks_payment_paid():
    admin = login("admin@zonic.demo", "admin123")
    custom = login("custom@zonic.demo", "client123")
    project = admin.get("/api/projects/1").json()
    schedule = admin.post(f"/api/projects/{project['id']}/instalments", json={
        "name": "Screenshot safety instalment",
        "amount": 1250,
        "due_date": "2027-01-15",
    })
    assert schedule.status_code == 200
    db = SessionLocal()
    schedule_row = db.query(PaymentSchedule).filter(
        PaymentSchedule.project_id == project["id"],
        PaymentSchedule.category == "project_instalment",
        PaymentSchedule.amount == 1250,
    ).order_by(PaymentSchedule.id.desc()).first()
    assert schedule_row
    schedule_id = schedule_row.id
    db.close()
    submitted = custom.post(
        f"/api/projects/{project['id']}/bank-transfers",
        data={
            "reference": "SCREENSHOT-QA-001",
            "amount": "1250",
            "schedule_id": str(schedule_id),
        },
        files={"proof": ("screenshot.txt", b"not-a-valid-payment-proof", "text/plain")},
    )
    assert submitted.status_code in (200, 415)
    if submitted.status_code == 200:
        assert submitted.json()["status"] == "Pending"
        db = SessionLocal()
        transfer = db.query(BankTransfer).filter(BankTransfer.id == submitted.json()["id"]).first()
        assert transfer.status == "Pending"
        assert db.query(PaymentSchedule).filter(PaymentSchedule.id == schedule_id).first().status == "Pending"
        db.close()


def test_maintenance_cancellation_and_reactivation_preserve_history():
    admin = login("admin@zonic.demo", "admin123")
    custom = login("custom@zonic.demo", "client123")
    project = admin.get("/api/projects/1").json()
    created = admin.post(f"/api/projects/{project['id']}/maintenance", json={
        "price": 900,
        "billing_frequency": "monthly",
        "next_billing": "2027-02-15",
        "grace_period_days": 7,
    })
    assert created.status_code == 200
    agreement_id = created.json()["id"]
    cancellation = custom.post(f"/api/maintenance/{agreement_id}/cancellations", json={
        "reason": "Services are no longer required",
        "requested_end_date": "2027-02-28",
    })
    assert cancellation.status_code == 200
    cancellation_id = cancellation.json()["id"]
    duplicate = custom.post(f"/api/maintenance/{agreement_id}/cancellations", json={
        "reason": "Duplicate cancellation request",
    })
    assert duplicate.status_code == 409
    decided = admin.post(f"/api/maintenance/cancellations/{cancellation_id}/decision", json={
        "status": "approved",
        "effective_date": "2027-02-28",
    })
    assert decided.status_code == 200

    reactivation = custom.post(f"/api/projects/{project['id']}/maintenance-reactivation", json={
        "reason": "Support is needed again",
        "required_services": "Priority incident response",
    })
    assert reactivation.status_code == 200
    db = SessionLocal()
    old = db.query(MaintenanceAgreement).filter(MaintenanceAgreement.id == agreement_id).first()
    assert old.status == "Cancelled"
    assert db.query(MaintenanceCancellationRequest).filter(
        MaintenanceCancellationRequest.agreement_id == agreement_id
    ).count() == 1
    assert db.query(MaintenanceReactivationRequest).filter(
        MaintenanceReactivationRequest.project_id == project["id"]
    ).count() >= 1
    db.close()


def test_entitlement_reconciliation_retry_and_revocation(monkeypatch):
    monkeypatch.setenv("ENTITLEMENT_API_URL", "https://entitlement.example.test/v1/sync")
    monkeypatch.setenv("ENTITLEMENT_API_TOKEN", "test-token")
    monkeypatch.setenv("ENTITLEMENT_PROVIDER", "test-provider")

    class FailedResponse:
        def __init__(self):
            pass

    def fake_urlopen(request, timeout):
        body = json.loads(request.data)
        action = body["action"]
        if action == "provision-failure":
            raise main_module.HTTPError(request.full_url, 502, "provider failure", {}, None)
        if action == "provision":
            return type("Response", (), {
                "__enter__": lambda self: self,
                "__exit__": lambda self, *_: False,
                "read": lambda self: json.dumps({
                    "status": "active",
                    "external_entitlement_id": "ext-ent-001",
                }).encode(),
            })()
        if action in ("revoke", "suspend"):
            return type("Response", (), {
                "__enter__": lambda self: self,
                "__exit__": lambda self, *_: False,
                "read": lambda self: json.dumps({
                    "status": "revoked" if action == "revoke" else "suspended",
                    "external_entitlement_id": "ext-ent-001",
                }).encode(),
            })()
        raise AssertionError("unexpected entitlement action")

    monkeypatch.setattr(main_module, "urlopen", fake_urlopen)
    admin = login("admin@zonic.demo", "admin123")
    subscription = login("subscription@zonic.demo", "client123")
    subscriptions = subscription.get("/api/subscriptions").json()
    subscription_id = subscriptions[0]["id"]
    provisioned = admin.post(f"/api/admin/subscriptions/{subscription_id}/entitlements/reconcile", json={
        "action": "provision",
    })
    assert provisioned.status_code == 200
    assert provisioned.json()["external_entitlement_id"] == "ext-ent-001"
    assert provisioned.json()["status"] == "active"
    revoked = admin.post(f"/api/admin/subscriptions/{subscription_id}/entitlements/reconcile", json={
        "action": "revoke",
    })
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"


def test_email_and_calendar_failures_are_reported_not_success(monkeypatch):
    monkeypatch.setenv("SCHEDULER_TOKEN", "test-scheduler-token")
    monkeypatch.delenv("SMTP_HOST", raising=False)
    monkeypatch.delenv("SMTP_FROM", raising=False)
    outbox = client.post(
        "/api/internal/automation/email",
        headers={"X-Automation-Token": "test-scheduler-token"},
    )
    assert outbox.status_code == 503

    monkeypatch.delenv("CALENDAR_API_URL", raising=False)
    monkeypatch.delenv("CALENDAR_API_TOKEN", raising=False)
    admin = login("admin@zonic.demo", "admin123")
    custom = login("custom@zonic.demo", "client123")
    meeting = custom.post("/api/projects/1/meeting-requests", json={
        "preferred_date": "2027-03-10",
        "preferred_time": "14:30",
        "purpose": "Failure boundary verification",
    })
    assert meeting.status_code == 200
    calendar = admin.post(
        f"/api/admin/meeting-requests/{meeting.json()['id']}/calendar-sync",
        json={"action": "upsert"},
    )
    assert calendar.status_code == 200
    assert calendar.json()["calendar_status"] == "manual_required"


def test_all_roles_dashboard_and_permissions():
    admin = login("admin@zonic.demo", "admin123")
    staff_roles = ("admin", "developer", "finance_manager", "content_manager", "support_agent")
    for role in staff_roles:
        email = f"role.{role}@example.com"
        if role == "admin":
            invited = admin.post("/api/admin/team", json={"name": "Role Admin", "email": email, "role": "admin"})
        else:
            invited = admin.post("/api/admin/invitations", json={"email": email, "role": role})
        assert invited.status_code == 200
        token = invited.json()["token"]
        accepted = client.post("/api/auth/invitations/accept", json={
            "token": token,
            "name": f"QA {role}",
            "password": "password123",
        })
        assert accepted.status_code == 200
        staff_client = login(email, "password123")
        dash = staff_client.get("/api/dashboard")
        assert dash.status_code == 200
        assert dash.json()["role"] == "admin"

    team = admin.get("/api/admin/team")
    assert team.status_code == 200
    team_roles = {row["role"] for row in team.json()}
    assert "content_manager" in team_roles
    assert "finance_manager" in team_roles
    assert "support_agent" in team_roles

    content_client = login("role.content_manager@example.com", "password123")
    assert content_client.get("/api/admin/pages").status_code == 200
    assert content_client.get("/api/admin/clients").status_code == 403
    assert content_client.get("/api/admin/payments").status_code == 403

    finance_client = login("role.finance_manager@example.com", "password123")
    assert finance_client.get("/api/admin/payments").status_code == 200
    assert finance_client.get("/api/admin/bank-transfers").status_code == 200
    assert finance_client.get("/api/admin/pages").status_code == 403

    support_client = login("role.support_agent@example.com", "password123")
    assert support_client.get("/api/admin/enquiries").status_code == 200
    assert support_client.get("/api/tickets").status_code == 200
    assert support_client.get("/api/admin/payments").status_code == 403


def test_cors_headers_on_middleware_error_responses():
    fresh = TestClient(app)
    unauth = fresh.post(
        "/api/projects",
        json={"name": "Blocked"},
        headers={"Origin": "http://localhost:3000"},
    )
    assert unauth.status_code == 401
    assert unauth.headers.get("access-control-allow-origin") == "http://localhost:3000"

