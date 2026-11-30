"""Local-only API with password authentication and tenant-scoped RBAC."""
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, SecretStr
import jwt
import secrets
from lab.auth import HASHER, LIFETIME, issue_token, token_user_id, verify_password
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.requests import Request
from starlette.responses import JSONResponse
import logging

from lab.db import get_session
from lab.models import ProjectRow, UserRow

app = FastAPI(title="Sentinel Lab — Local training only", version="0.3.0")
bearer = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)
DB = Annotated[Session, Depends(get_session)]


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


@app.get('/admin/users')
def list_users(user: Annotated[User, Depends(current_user)], db: DB) -> list[User]:
    if user.role != 'admin':
        raise HTTPException(403, 'Administrator role required')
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
def get_project(project_id: int, user: Annotated[User, Depends(current_user)], db: DB) -> Project:
    statement = select(ProjectRow).where(
        ProjectRow.id == project_id,
        ProjectRow.tenant_id == user.tenant_id,
    )
    project = db.scalar(statement)
    if project is None:
        raise HTTPException(404, "Project not found")
    return Project.model_validate(project)
