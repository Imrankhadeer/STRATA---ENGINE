import uuid

from sqlalchemy.orm import Session

from backend.models import Tenant, TenantDefensePolicyModel


def provision_tenant(db: Session, tenant_id: str, name: str) -> Tenant:
    """Create a workspace and its observe-only policy in the caller's transaction."""
    tenant = Tenant(id=tenant_id, name=name, is_active=True)
    db.add(tenant)
    db.flush()
    db.add(TenantDefensePolicyModel(
        id=f'pol-{uuid.uuid4().hex[:16]}', tenant_id=tenant_id, default_mode='observe',
        is_active=True, configuration={'default_mode': 'observe'},
    ))
    return tenant
