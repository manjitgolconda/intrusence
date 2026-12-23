"""
Authentication router — login and user info.
"""

import time
from collections import defaultdict
from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session

from backend.db.session import get_db
from backend.db.models import User
from backend.schemas.auth import ChangePasswordRequest, LoginRequest, TokenResponse, UserResponse
from backend.utils.security import (
    verify_password, hash_password, create_access_token, get_current_user, record_audit_log,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

# ---- Simple rate limiting for login (in-memory) ----
_login_attempts: dict[str, list[float]] = defaultdict(list)
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 60


def _check_rate_limit(client_ip: str) -> None:
    """Block login if more than MAX_ATTEMPTS in the last LOCKOUT_SECONDS."""
    now = time.time()
    # Prune old entries
    _login_attempts[client_ip] = [
        t for t in _login_attempts[client_ip] if now - t < LOCKOUT_SECONDS
    ]
    if len(_login_attempts[client_ip]) >= MAX_ATTEMPTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": {
                    "code": "RATE_LIMITED",
                    "message": f"Too many login attempts. Try again in {LOCKOUT_SECONDS} seconds.",
                }
            },
        )


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """Authenticate and return a JWT access token."""
    client_ip = request.client.host if request.client else "unknown"
    _check_rate_limit(client_ip)

    user = db.query(User).filter(User.username == body.username).first()
    if not user or not verify_password(body.password, user.password_hash):
        # Record failed attempt
        _login_attempts[client_ip].append(time.time())
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "code": "AUTH_FAILED",
                    "message": "Invalid username or password",
                }
            },
        )

    # Successful — clear rate-limit counter
    _login_attempts.pop(client_ip, None)

    token = create_access_token(data={"sub": user.username, "role": user.role})
    return TokenResponse(
        access_token=token,
        user=UserResponse.model_validate(user),
    )


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    """Return the currently authenticated user's info."""
    return UserResponse.model_validate(current_user)


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Securely update the authenticated user's password and clear must_change_password."""
    if not verify_password(body.current_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    if body.new_password == body.current_password:
        raise HTTPException(status_code=400, detail="New password must differ from current password.")
    current_user.password_hash = hash_password(body.new_password)
    current_user.must_change_password = False
    db.commit()
    record_audit_log(
        db, actor=current_user.username, role=current_user.role,
        action="PASSWORD_CHANGE", resource=f"user:{current_user.username}",
    )
    return {"success": True, "message": "Password updated successfully."}
