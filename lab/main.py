"""Local-only API; demo credentials are not production authentication."""
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.requests import Request
from starlette.responses import JSONResponse
import logging

from lab.db import get_session
from lab.models import ProjectRow, UserRow

app = FastAPI(title="Sentinel Lab — Local training only", version="0.2.0")
bearer = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)
DB = Annotated[Session, Depends(get_session)]


class User(BaseModel):
    model_config = ConfigDict(frozen=True, from_attributes=True)
    name: str
    tenant_id: str


class Project(BaseModel):
    model_config = ConfigDict(frozen=True, from_attributes=True)
    id: int
    name: str
    tenant_id: str


# Synthetic public tokens; replace with real authentication in the next step.
DEMO_IDENTITIES = {"alice-demo": 1, "bob-demo": 2}


@app.exception_handler(SQLAlchemyError)
def database_error(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    # Do not log raw SQL, parameters, credentials or exception text.
    logger.error("Database operation failed: %s", type(exc).__name__)
    return JSONResponse(status_code=503, content={"detail": "Database unavailable"})


def current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    db: DB,
) -> User:
    user_id = DEMO_IDENTITIES.get(credentials.credentials) if credentials else None
    user = db.get(UserRow, user_id) if user_id is not None else None
    if user is None:
        raise HTTPException(
            401, "Invalid or missing demo token", headers={"WWW-Authenticate": "Bearer"}
        )
    return User.model_validate(user)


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
