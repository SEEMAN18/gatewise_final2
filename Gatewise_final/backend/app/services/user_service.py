import base64
import hashlib
import hmac
import json
import time
from typing import Iterable, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.config import settings
from app.models.agent import Agent
from app.models.user import User

DEFAULT_TOKEN_TTL_SECONDS = 3600


def seed_default_workspace(db: Session) -> Tuple[User, Agent]:
    """Ensure a single default workspace operator and Ollama agent exist without overwriting data."""
    user = db.query(User).order_by(User.id.asc()).first()
    if user is None:
        user = User(
            username="operator",
            email="operator@gatewise.local",
            full_name="John Doe",
            role="ADMIN",
            is_active=True,
        )
        db.add(user)
        db.flush()

    agent = (
        db.query(Agent)
        .filter(Agent.user_id == user.id)
        .order_by(Agent.id.asc())
        .first()
    )
    if agent is None:
        agent = Agent(
            name="GATEWISE Ollama Assistant",
            description="Local llama3.1:8b assistant guarded by GATEWISE security pipeline",
            agent_type="OLLAMA_ASSISTANT",
            status="ACTIVE",
            user_id=user.id,
        )
        db.add(agent)
        db.flush()

    db.commit()
    db.refresh(user)
    db.refresh(agent)
    return user, agent


def _get_signing_key() -> bytes:
    secret = (settings.auth_secret_key or settings.honeytrap_hmac_key).strip()
    return secret.encode("utf-8")


def create_signed_user_token(user_id: int, ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS) -> str:
    """Create an HMAC-SHA256 signed bearer token bound to a user ID and expiry."""
    payload = json.dumps(
        {"uid": int(user_id), "exp": int(time.time()) + max(60, int(ttl_seconds))},
        separators=(",", ":"),
    ).encode("utf-8")
    encoded_payload = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(_get_signing_key(), encoded_payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded_payload}.{sig}"


def verify_signed_user_token(token: str) -> int:
    """Verify an HMAC-SHA256 signed bearer token and return the authenticated user ID."""
    parts = (token or "").strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication token.",
        )

    encoded_payload, provided_sig = parts
    expected_sig = hmac.new(
        _get_signing_key(), encoded_payload.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token signature.",
        )

    padded = encoded_payload + ("=" * ((4 - len(encoded_payload) % 4) % 4))
    try:
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        uid = int(data["uid"])
        exp = int(data["exp"])
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token payload.",
        ) from exc

    if exp < int(time.time()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
        )
    return uid


def resolve_authenticated_user(
    db: Session,
    x_user_id: Optional[str] = None,
    authorization: Optional[str] = None,
    allowed_roles: Optional[Iterable[str]] = None,
) -> User:
    """
    Resolve and authorize the caller.
    - Supports signed `Authorization: Bearer <token>` in all environments.
    - Raw `X-User-Id` and default-operator fallback are restricted to `app_env == 'development'`
      so production deployments cannot be impersonated via unverified headers.
    """
    user: Optional[User] = None

    if authorization:
        scheme, _, token = authorization.strip().partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authorization header must use Bearer scheme.",
            )
        uid = verify_signed_user_token(token)
        user = db.get(User, uid)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authenticated user not found or inactive.",
            )
    elif settings.app_env.strip().lower() != "development":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer authentication token is required outside development mode.",
        )
    elif x_user_id is not None:
        try:
            uid = int(x_user_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid X-User-Id header.",
            ) from exc
        user = db.get(User, uid)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authenticated user not found or inactive.",
            )
    else:
        user = db.query(User).filter(User.is_active.is_(True)).order_by(User.id.asc()).first()
        if user is None:
            user, _ = seed_default_workspace(db)

    if allowed_roles is not None:
        allowed_set = {r.upper() for r in allowed_roles}
        if (user.role or "").upper() not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User is not authorized to perform this action.",
            )

    return user
