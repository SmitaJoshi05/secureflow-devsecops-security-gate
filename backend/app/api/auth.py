from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request, Response
from sqlalchemy import select

from app.auth.access import (
    CSRF_COOKIE,
    DB,
    SESSION_COOKIE,
    Human,
    audit,
    cookie_name,
    origin_check,
    settings,
)
from app.auth.security import DUMMY_HASH, digest, hash_password, hasher, now, token, verify_password
from app.auth.throttle import consume
from app.models import User, UserSession
from app.schemas.identity import Login, UserOut

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post("/login", response_model=UserOut)
def login(payload: Login, request: Request, response: Response, db: DB) -> User:
    origin_check(request)
    cfg = settings(request)
    address = request.client.host if request.client else "unknown"
    address_ok = consume(
        db, f"address:{address}", cfg.login_window_seconds, cfg.login_address_limit
    )
    # Avoid unbounded unique-account counters after an address reaches its quota.
    account_ok = address_ok and consume(
        db, f"email:{payload.email}", cfg.login_window_seconds, cfg.login_account_limit
    )
    if not account_ok:
        audit(db, request, "auth.login_throttled", actor_kind="anonymous", outcome="denied")
        db.commit()
        raise HTTPException(
            429, "Too many login attempts", headers={"Retry-After": str(cfg.login_window_seconds)}
        )
    db.commit()  # Count attempts even if the verification fails.
    user = db.scalar(select(User).where(User.email == payload.email).with_for_update())
    valid = verify_password(user.password_hash if user else DUMMY_HASH, payload.password)
    if user is None or not valid or not user.active:
        audit(db, request, "auth.login_failed", actor_kind="anonymous", outcome="denied")
        db.commit()
        raise HTTPException(401, "Invalid credentials")
    if hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
    # Rotate an existing session on login rather than accepting user-supplied session IDs.
    previous = request.cookies.get(cookie_name(SESSION_COOKIE, request))
    if previous and len(previous) == 43:
        old = db.scalar(
            select(UserSession).where(
                UserSession.token_hash == digest(previous), UserSession.user_id == user.id
            )
        )
        if old:
            old.revoked_at = now()
    raw, csrf = token(), token()
    expiry = now() + timedelta(hours=cfg.session_hours)
    session = UserSession(
        user_id=user.id, token_hash=digest(raw), csrf_hash=digest(csrf), expires_at=expiry
    )
    db.add(session)
    db.flush()
    audit(db, request, "auth.login", actor_id=user.id, resource_id=session.id)
    db.commit()
    for name, value, http_only in [(SESSION_COOKIE, raw, True), (CSRF_COOKIE, csrf, False)]:
        response.set_cookie(
            cookie_name(name, request),
            value,
            max_age=cfg.session_hours * 3600,
            httponly=http_only,
            secure=cfg.secure_cookies,
            samesite="strict",
            path="/",
        )
    return user


@router.get("/me", response_model=UserOut)
def me(human: Human) -> User:
    return human.user


@router.post("/logout", status_code=204)
def logout(request: Request, human: Human, db: DB) -> Response:
    human.session.revoked_at = now()
    audit(db, request, "auth.logout", actor_id=human.user.id, resource_id=human.session.id)
    db.commit()
    response = Response(status_code=204)
    for name in (SESSION_COOKIE, CSRF_COOKIE):
        response.delete_cookie(
            cookie_name(name, request),
            path="/",
            secure=settings(request).secure_cookies,
            httponly=name == SESSION_COOKIE,
            samesite="strict",
        )
    return response
