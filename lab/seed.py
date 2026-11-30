"""Populate only the synthetic lab fixtures; reruns restore demo rows."""
from sqlalchemy.orm import Session

from lab.db import get_engine
from lab.models import ProjectRow, TenantRow, UserRow


def seed(session: Session) -> None:
    session.merge(TenantRow(id="company-a", name="Company A"))
    session.merge(TenantRow(id="company-b", name="Company B"))
    session.flush()
    session.merge(UserRow(id=1, name="Alice", tenant_id="company-a"))
    session.merge(UserRow(id=2, name="Bob", tenant_id="company-b"))
    session.merge(ProjectRow(id=101, name="Website Redesign", tenant_id="company-a"))
    session.merge(ProjectRow(id=201, name="Customer Portal", tenant_id="company-b"))
    session.commit()


if __name__ == "__main__":
    with Session(get_engine()) as session:
        seed(session)
    print("Synthetic lab data seeded")
