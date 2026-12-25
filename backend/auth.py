import secrets
from datetime import datetime, timedelta, timezone
from typing import List, Optional

import jwt
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi import Cookie
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from audit import write_audit_log
from config import settings
from database import get_db
from models import InviteCode, User
from schemas import (
    InviteCodeCreateRequest,
    InviteCodeResponse,
    TokenResponse,
    UserLoginRequest,
    UserResponse,
    UserSignupRequest,
)

# SlowAPI Limiter instance
limiter = Limiter(key_func=get_remote_address)

# Argon2id Hasher
ph = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=1,
    hash_len=32,
    type=Type.ID,
)

# Bearer Token Scheme
security = HTTPBearer(auto_error=False)

router = APIRouter(prefix="/auth", tags=["auth"])


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return ph.verify(hashed_password, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def create_access_token(user_id: int, email: str, is_admin: bool) -> str:
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": str(user_id),
        "email": email,
        "is_admin": is_admin,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: AsyncSession = Depends(get_db),
    access_token_cookie: Optional[str] = Cookie(default=None, alias=settings.COOKIE_NAME),
) -> User:
    token = None
    if credentials and credentials.credentials:
        token = credentials.credentials
    elif access_token_cookie:
        token = access_token_cookie

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET,
            algorithms=[settings.JWT_ALGORITHM],
        )
        user_id = int(payload.get("sub", 0))
    except (jwt.PyJWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated",
        )
    return user


async def require_admin(current_user: User = Depends(get_current_user)) -> User:
    # Admin access is granted only by a verified JWT whose user has the admin role.
    # Pre-shared header secrets are not accepted (no security bypass).
    if not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return current_user


async def require_admin_user(
    current_user: User = Depends(get_current_user),
) -> User:
    if not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges are required for this operation",
        )
    return current_user


@router.post("/signup", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit(settings.SIGNUP_RATE_LIMIT)
async def signup(request: Request, body: UserSignupRequest, db: AsyncSession = Depends(get_db)):
    # 1. Validate invite code
    clean_code = body.invite_code.strip()
    result = await db.execute(
        select(InviteCode).where(InviteCode.code == clean_code)
    )
    invite = result.scalar_one_or_none()

    if not invite:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid invite code",
        )
    if invite.is_used:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invite code has already been consumed",
        )
    if invite.expires_at and invite.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invite code has expired",
        )

    # 2. Check if email already registered
    existing_user_result = await db.execute(
        select(User).where(User.email == body.email.lower().strip())
    )
    if existing_user_result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email is already registered",
        )

    # 3. Create user with Argon2id password hash.
    # Admin status comes ONLY from the invite code, never from user input.
    new_user = User(
        email=body.email.lower().strip(),
        hashed_password=hash_password(body.password),
        is_active=True,
        is_admin=invite.is_admin,
    )
    db.add(new_user)
    await db.flush()

    # 4. Atomically mark invite code as consumed (concurrency-safe).
    # The conditional WHERE clause ensures only one request can consume
    # the invite, even under concurrent requests. It also re-checks
    # expiration and is_used atomically to close any race window.
    now_utc = datetime.now(timezone.utc)
    now_utc_naive = now_utc.replace(tzinfo=None)
    consume_result = await db.execute(
        update(InviteCode)
        .where(
            InviteCode.code == clean_code,
            InviteCode.is_used == False,
            or_(
                InviteCode.expires_at.is_(None),
                InviteCode.expires_at >= now_utc_naive,
            ),
        )
        .values(
            is_used=True,
            used_by_id=new_user.id,
            used_at=now_utc,
        )
    )

    if consume_result.rowcount == 0:
        # The invite was already consumed or expired between the
        # application-level check and the atomic UPDATE.
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invite code has already been consumed or has expired",
        )

    await db.commit()
    await db.refresh(new_user)
    await write_audit_log(
        db,
        action="auth.signup",
        request=request,
        user_id=new_user.id,
        resource_type="user",
        resource_id=str(new_user.id),
        detail=f"email={new_user.email}",
    )
    return new_user


@router.post("/login", response_model=TokenResponse)
@limiter.limit(settings.LOGIN_RATE_LIMIT)
async def login(
    request: Request,
    body: UserLoginRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    # Look up user by email
    result = await db.execute(
        select(User).where(User.email == body.email.lower().strip())
    )
    user = result.scalar_one_or_none()

    if not user or not verify_password(body.password, user.hashed_password):
        await write_audit_log(
            db,
            action="auth.login",
            request=request,
            outcome="failure",
            detail="invalid_credentials",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.is_active:
        await write_audit_log(
            db,
            action="auth.login",
            request=request,
            user_id=user.id,
            outcome="failure",
            detail="inactive_account",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    token = create_access_token(user.id, user.email, user.is_admin)
    response.set_cookie(
        key=settings.COOKIE_NAME,
        value=token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
        domain=settings.COOKIE_DOMAIN,
    )
    await write_audit_log(
        db,
        action="auth.login",
        request=request,
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        outcome="success",
    )
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/logout")
async def logout(request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    user_id = None
    token = request.cookies.get(settings.COOKIE_NAME)
    if not token:
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
    if token:
        try:
            payload = jwt.decode(
                token,
                settings.JWT_SECRET,
                algorithms=[settings.JWT_ALGORITHM],
            )
            user_id = int(payload.get("sub", 0)) or None
        except (jwt.PyJWTError, ValueError, TypeError):
            user_id = None

    response.delete_cookie(
        key=settings.COOKIE_NAME,
        path="/",
        domain=settings.COOKIE_DOMAIN,
    )
    await write_audit_log(
        db,
        action="auth.logout",
        request=request,
        user_id=user_id,
        resource_type="user",
        resource_id=str(user_id) if user_id else None,
        outcome="success",
    )
    return {"detail": "Logged out"}


@router.post("/invite-codes", response_model=InviteCodeResponse, status_code=status.HTTP_201_CREATED)
async def create_invite_code(
    body: InviteCodeCreateRequest,
    admin_user: Optional[User] = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    code_str = f"NETSCOPE-{secrets.token_hex(settings.INVITE_CODE_LENGTH // 2).upper()}"
    expires_at = None
    if body.expires_in_days:
        expires_at = datetime.now(timezone.utc) + timedelta(days=body.expires_in_days)

    invite = InviteCode(
        code=code_str,
        is_admin=body.is_admin,
        is_used=False,
        created_by_id=admin_user.id if admin_user else None,
        expires_at=expires_at,
    )
    db.add(invite)
    await db.commit()
    await db.refresh(invite)
    return invite


@router.get("/invite-codes", response_model=List[InviteCodeResponse])
async def list_invite_codes(
    admin_user: Optional[User] = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(InviteCode).order_by(InviteCode.created_at.desc())
    )
    return result.scalars().all()
