import re
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    StringConstraints,
    field_validator,
    model_validator,
)

Role = Literal["admin", "analyst", "developer", "auditor"]
Scope = Literal["scan:submit", "scan:evaluate", "sbom:submit"]
Criticality = Literal["low", "medium", "high", "critical"]
Exposure = Literal["internal", "internet-facing", "other"]
Environment = Literal["development", "testing", "staging", "production"]
ProjectStatus = Literal["active", "archived"]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
Password = Annotated[str, StringConstraints(min_length=15, max_length=128)]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False, hide_input_in_errors=True)

    @model_validator(mode="before")
    @classmethod
    def safe_strings(cls, data: Any) -> Any:
        # Reject NUL and invalid Unicode before PostgreSQL or hashing.
        pending = [data]
        while pending:
            value = pending.pop()
            if isinstance(value, str):
                if "\x00" in value or re.search(r"[\ud800-\udfff]", value):
                    raise ValueError("Invalid text")
            elif isinstance(value, dict):
                pending.extend(value.keys())
                pending.extend(value.values())
            elif isinstance(value, list):
                pending.extend(value)
        return data


class EmailInput(Input):
    email: str = Field(min_length=3, max_length=254)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        value = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Invalid email address")
        return value


class Login(EmailInput):
    password: str = Field(min_length=1, max_length=128)


class UserCreate(EmailInput):
    display_name: Name
    password: Password
    role: Role


class UserPatch(Input):
    active: bool | None = None
    role: Role | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    email: str
    display_name: str
    role: Role
    active: bool
    created_at: datetime


def default_environments() -> list[Environment]:
    return ["development"]


class ProjectCreate(Input):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
    description: str | None = Field(default=None, max_length=4000)
    repository_url: HttpUrl | None = None
    default_branch: str = Field(default="main", min_length=1, max_length=255)
    criticality: Criticality = "medium"
    exposure: Exposure = "internal"
    environments: list[Environment] = Field(
        default_factory=default_environments, min_length=1, max_length=4
    )

    @field_validator("repository_url")
    @classmethod
    def safe_url(cls, value: HttpUrl | None) -> HttpUrl | None:
        if value and (
            value.scheme != "https"
            or value.username
            or value.password
            or value.query
            or value.fragment
        ):
            raise ValueError("Use an HTTPS repository URL without credentials, query, or fragment")
        return value

    @field_validator("environments")
    @classmethod
    def unique_environments(cls, value: list[Environment]) -> list[Environment]:
        if len(value) != len(set(value)):
            raise ValueError("Duplicate environments")
        return value


class ProjectPatch(Input):
    name: (
        Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
        | None
    ) = None
    description: str | None = Field(default=None, max_length=4000)
    repository_url: HttpUrl | None = None
    default_branch: str | None = Field(default=None, min_length=1, max_length=255)
    criticality: Criticality | None = None
    exposure: Exposure | None = None
    environments: list[Environment] | None = Field(default=None, min_length=1, max_length=4)
    status: ProjectStatus | None = None
    owner_id: UUID | None = None
    analyst_id: UUID | None = None

    @field_validator("repository_url")
    @classmethod
    def safe_url(cls, value: HttpUrl | None) -> HttpUrl | None:
        return ProjectCreate.safe_url(value)

    @field_validator("environments")
    @classmethod
    def unique_environments(cls, value: list[Environment] | None) -> list[Environment] | None:
        return ProjectCreate.unique_environments(value) if value is not None else None


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    name: str
    description: str | None
    repository_url: str | None
    default_branch: str
    criticality: Criticality
    exposure: Exposure
    environments: list[Environment]
    status: ProjectStatus
    owner_id: UUID | None
    analyst_id: UUID | None
    created_at: datetime
    updated_at: datetime


class MemberAdd(Input):
    user_id: UUID


class CredentialCreate(Input):
    name: Name
    scopes: list[Scope] = Field(min_length=1, max_length=3)
    expires_in_days: int = Field(default=30, ge=1, le=90)

    @field_validator("scopes")
    @classmethod
    def unique_scopes(cls, value: list[Scope]) -> list[Scope]:
        if len(value) != len(set(value)):
            raise ValueError("Duplicate scopes")
        return value


class CredentialOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    project_id: UUID
    name: str
    scopes: list[Scope]
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None


class IssuedCredential(CredentialOut):
    token: str


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    actor_id: UUID | None
    actor_kind: str
    action: str
    resource_type: str
    resource_id: UUID | None
    project_id: UUID | None
    outcome: str
    request_id: str
    created_at: datetime
