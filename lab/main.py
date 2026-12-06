"""Local-only API with password authentication and tenant-scoped RBAC."""
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Path, Response
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints
import jwt
import secrets
from lab.auth import HASHER, LIFETIME, issue_token, token_user_id, verify_password
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.requests import Request
from starlette.responses import JSONResponse
import logging

from lab.db import get_session
from lab.models import DocumentRow, ProjectRow, TenantRow, UserRow

app = FastAPI(title="FlawOps Lab — Local training only", version="0.6.0")
bearer = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)
DB = Annotated[Session, Depends(get_session)]


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    # The interactive documentation still uses external Swagger assets.
    # Do not silently break it with an API-only default-deny CSP.
    if "text/html" not in response.headers.get("content-type", "").lower():
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    return response


class User(BaseModel):
    model_config = ConfigDict(frozen=True, from_attributes=True)
    name: str
    tenant_id: str
    username: str
    role: str


class Project(BaseModel):
    model_config = ConfigDict(frozen=True, from_attributes=True)
    id: int
    name: str
    tenant_id: str


ProjectId = Annotated[int, Path(ge=1, le=2147483647)]


class ProjectWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(min_length=1, max_length=256)


class Token(BaseModel):
    access_token: str
    token_type: str = 'bearer'
    expires_in: int = LIFETIME


# Perform comparable password hashing work for unknown accounts.
DUMMY_HASH = HASHER.hash(secrets.token_urlsafe(32))


def unauthorized() -> HTTPException:
    return HTTPException(401, 'Invalid credentials', headers={'WWW-Authenticate': 'Bearer'})


@app.exception_handler(RequestValidationError)
def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Do not echo passwords or other raw request input in validation errors.
    return JSONResponse(status_code=422, content={'detail': 'Invalid request'})


@app.post('/auth/login', response_model=Token)
def login(data: Login, db: DB, response: Response) -> Token:
    user = db.scalar(select(UserRow).where(UserRow.username == data.username))
    encoded = user.password_hash if user and user.password_hash else DUMMY_HASH
    valid = verify_password(data.password.get_secret_value(), encoded)
    if not valid or user is None or not user.password_hash:
        raise unauthorized()
    response.headers['Cache-Control'] = 'no-store'
    return Token(access_token=issue_token(user.id))


@app.exception_handler(SQLAlchemyError)
def database_error(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    # Do not log raw SQL, parameters, credentials or exception text.
    logger.error("Database operation failed: %s", type(exc).__name__)
    return JSONResponse(status_code=503, content={"detail": "Database unavailable"})


def current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    db: DB,
) -> User:
    if credentials is None:
        raise unauthorized()
    try:
        user_id = token_user_id(credentials.credentials)
    except jwt.InvalidTokenError:
        raise unauthorized() from None
    user = db.get(UserRow, user_id)
    if user is None or not user.username or not user.password_hash or user.role not in {'admin', 'employee'}:
        raise unauthorized()
    return User.model_validate(user)


def require_admin(user: Annotated[User, Depends(current_user)]) -> User:
    if user.role != 'admin':
        raise HTTPException(403, 'Administrator role required')
    return user


Admin = Annotated[User, Depends(require_admin)]


@app.get('/admin/users')
def list_users(user: Admin, db: DB) -> list[User]:
    statement = select(UserRow).where(UserRow.tenant_id == user.tenant_id,
                                       UserRow.username.is_not(None),
                                       UserRow.password_hash.is_not(None)).order_by(UserRow.id)
    return [User.model_validate(row) for row in db.scalars(statement)]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/me")
def me(user: Annotated[User, Depends(current_user)]) -> User:
    return user


@app.get("/projects")
def list_projects(user: Annotated[User, Depends(current_user)], db: DB) -> list[Project]:
    statement = select(ProjectRow).where(ProjectRow.tenant_id == user.tenant_id).order_by(ProjectRow.id)
    return [Project.model_validate(row) for row in db.scalars(statement)]


@app.get("/projects/{project_id}")
def get_project(project_id: ProjectId, user: Annotated[User, Depends(current_user)], db: DB) -> Project:
    statement = select(ProjectRow).where(
        ProjectRow.id == project_id,
        ProjectRow.tenant_id == user.tenant_id,
    )
    project = db.scalar(statement)
    if project is None:
        raise HTTPException(404, "Project not found")
    return Project.model_validate(project)


@app.post("/projects", status_code=201)
def create_project(data: ProjectWrite, user: Admin, db: DB) -> Project:
    # The authenticated account determines ownership, never the request body.
    row = ProjectRow(name=data.name, tenant_id=user.tenant_id)
    db.add(row)
    db.flush()
    result = Project.model_validate(row)
    db.commit()
    return result


@app.patch("/projects/{project_id}")
def rename_project(project_id: ProjectId, data: ProjectWrite, user: Admin, db: DB) -> Project:
    # Authorize and update in one statement rather than read-then-write.
    statement = (update(ProjectRow)
                 .where(ProjectRow.id == project_id, ProjectRow.tenant_id == user.tenant_id)
                 .values(name=data.name).returning(ProjectRow))
    row = db.scalar(statement)
    if row is None:
        raise HTTPException(404, "Project not found")
    result = Project.model_validate(row)
    db.commit()
    return result


@app.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: ProjectId, user: Admin, db: DB) -> Response:
    statement = (delete(ProjectRow)
                 .where(ProjectRow.id == project_id, ProjectRow.tenant_id == user.tenant_id)
                 .returning(ProjectRow.id))
    if db.scalar(statement) is None:
        raise HTTPException(404, "Project not found")
    db.commit()
    return Response(status_code=204)


class DocumentWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=150, pattern=r"^[^\x00]+$")]
    content: Annotated[str, StringConstraints(min_length=1, max_length=10000, pattern=r"^[^\x00]+$")]


class DocumentSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    title: str


class Document(DocumentSummary):
    content: str


DocumentId = Annotated[int, Path(ge=1, le=2147483647)]
Member = Annotated[User, Depends(current_user)]


def owned_project(project_id: int, user: User):
    return select(ProjectRow.id).where(
        ProjectRow.id == project_id, ProjectRow.tenant_id == user.tenant_id
    )


def document_scope(project_id: int, user: User):
    # Both the parent and the authenticated tenant must match.
    return DocumentRow.project_id == owned_project(project_id, user).scalar_subquery()


@app.get("/projects/{project_id}/documents")
def list_documents(project_id: ProjectId, user: Member, db: DB) -> list[DocumentSummary]:
    # Lock the parent for this transaction so it cannot disappear mid-request.
    if db.scalar(owned_project(project_id, user).with_for_update(read=True)) is None:
        raise HTTPException(404, "Project not found")
    rows = db.scalars(select(DocumentRow).where(document_scope(project_id, user)).order_by(DocumentRow.id))
    return [DocumentSummary.model_validate(row) for row in rows]


@app.post("/projects/{project_id}/documents", status_code=201)
def create_document(project_id: ProjectId, data: DocumentWrite, user: Admin, db: DB) -> Document:
    if db.scalar(owned_project(project_id, user).with_for_update(read=True)) is None:
        raise HTTPException(404, "Project not found")
    row = DocumentRow(project_id=project_id, title=data.title, content=data.content)
    db.add(row)
    db.flush()
    result = Document.model_validate(row)
    db.commit()
    return result


@app.get("/projects/{project_id}/documents/{document_id}")
def get_document(project_id: ProjectId, document_id: DocumentId, user: Member, db: DB) -> Document:
    row = db.scalar(select(DocumentRow).where(
        DocumentRow.id == document_id, document_scope(project_id, user)
    ))
    if row is None:
        raise HTTPException(404, "Document not found")
    return Document.model_validate(row)


@app.patch("/projects/{project_id}/documents/{document_id}")
def edit_document(project_id: ProjectId, document_id: DocumentId, data: DocumentWrite,
                  user: Admin, db: DB) -> Document:
    statement = (update(DocumentRow).where(
        DocumentRow.id == document_id, document_scope(project_id, user)
    ).values(title=data.title, content=data.content).returning(DocumentRow))
    row = db.scalar(statement)
    if row is None:
        raise HTTPException(404, "Document not found")
    result = Document.model_validate(row)
    db.commit()
    return result


@app.delete("/projects/{project_id}/documents/{document_id}", status_code=204)
def delete_document(project_id: ProjectId, document_id: DocumentId, user: Admin, db: DB) -> Response:
    statement = delete(DocumentRow).where(
        DocumentRow.id == document_id, document_scope(project_id, user)
    ).returning(DocumentRow.id)
    if db.scalar(statement) is None:
        raise HTTPException(404, "Document not found")
    db.commit()
    return Response(status_code=204)


# User administration: identity and tenant are always assigned server-side.
Username = Annotated[str, StringConstraints(min_length=3, max_length=64,
                                           pattern=r'^[a-z][a-z0-9_]*$')]


class EmployeeCreate(BaseModel):
    model_config = ConfigDict(extra='forbid')
    username: Username
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1,
                                           max_length=100, pattern=r'^[^\x00]+$')]
    password: SecretStr = Field(min_length=16, max_length=256)


class RoleChange(BaseModel):
    model_config = ConfigDict(extra='forbid')
    role: Literal['admin', 'employee']


def lock_user_administration(user: User, db: Session) -> None:
    # Serialize user-management writes per tenant on PostgreSQL (READ COMMITTED).
    # Recheck the caller's current role after waiting for the lock.
    tenant = db.scalar(select(TenantRow.id).where(
        TenantRow.id == user.tenant_id).with_for_update())
    if tenant is None:
        raise unauthorized()
    actor = db.scalar(select(UserRow).where(
        UserRow.username == user.username, UserRow.tenant_id == user.tenant_id
    ).execution_options(populate_existing=True))
    if actor is None or not actor.password_hash or actor.role != 'admin':
        raise HTTPException(403, 'Administrator role required')


@app.post('/admin/users', status_code=201)
def create_employee(data: EmployeeCreate, user: Admin, db: DB) -> User:
    encoded = HASHER.hash(data.password.get_secret_value())
    lock_user_administration(user, db)
    row = UserRow(name=data.name, username=data.username, password_hash=encoded,
                  tenant_id=user.tenant_id, role='employee')
    db.add(row)
    try:
        db.flush()
        result = User.model_validate(row)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        # The global unique username constraint is authoritative, even if two
        # different tenants create an account at the same time.
        original = exc.orig
        if (getattr(original, 'sqlstate', None) == '23505'
                and getattr(getattr(original, 'diag', None), 'constraint_name', None) == 'ix_users_username') or (
                getattr(original, 'sqlite_errorname', None) == 'SQLITE_CONSTRAINT_UNIQUE'
                and 'users.username' in str(original)):
            raise HTTPException(409, 'Username unavailable') from None
        raise
    return result


@app.patch('/admin/users/{username}/role')
def change_user_role(username: Annotated[str, Path(min_length=3, max_length=64, pattern=r'^[a-z][a-z0-9_]*$')],
                     data: RoleChange, user: Admin, db: DB) -> User:
    lock_user_administration(user, db)
    if username == user.username:
        raise HTTPException(403, 'Cannot change your own role')
    statement = (update(UserRow).where(
        UserRow.username == username,
        UserRow.tenant_id == user.tenant_id,
        UserRow.password_hash.is_not(None),
    ).values(role=data.role).returning(UserRow))
    row = db.scalar(statement)
    if row is None:
        raise HTTPException(404, 'User not found')
    result = User.model_validate(row)
    db.commit()
    return result
