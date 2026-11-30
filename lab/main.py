"""Local-only API with synthetic identities; not production authentication."""
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict

app = FastAPI(title="Sentinel Lab — Local training only", version="0.1.0")
bearer = HTTPBearer(auto_error=False)


class User(BaseModel):
    model_config = ConfigDict(frozen=True)
    name: str
    tenant_id: str


class Project(BaseModel):
    model_config = ConfigDict(frozen=True)
    id: int
    name: str
    tenant_id: str


# Public, synthetic fixture credentials. Never use these for real authentication.
USERS = {
    "alice-demo": User(name="Alice", tenant_id="company-a"),
    "bob-demo": User(name="Bob", tenant_id="company-b"),
}
PROJECTS = {
    101: Project(id=101, name="Website Redesign", tenant_id="company-a"),
    201: Project(id=201, name="Customer Portal", tenant_id="company-b"),
}


def current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> User:
    user = USERS.get(credentials.credentials) if credentials else None
    if user is None:
        raise HTTPException(
            401, "Invalid or missing demo token", headers={"WWW-Authenticate": "Bearer"}
        )
    return user


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/me")
def me(user: Annotated[User, Depends(current_user)]) -> User:
    return user


@app.get("/projects")
def list_projects(user: Annotated[User, Depends(current_user)]) -> list[Project]:
    return [project for project in PROJECTS.values() if project.tenant_id == user.tenant_id]


@app.get("/projects/{project_id}")
def get_project(project_id: int, user: Annotated[User, Depends(current_user)]) -> Project:
    project = PROJECTS.get(project_id)
    if project is None or project.tenant_id != user.tenant_id:
        raise HTTPException(404, "Project not found")
    return project
