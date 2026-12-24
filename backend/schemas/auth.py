"""
Pydantic schemas for authentication requests and responses.
"""

from pydantic import BaseModel, ConfigDict, Field
from datetime import datetime
from typing import Optional


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=100)
    password: str = Field(..., min_length=8, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: "UserResponse"


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=8, max_length=128)
    new_password: str = Field(..., min_length=10, max_length=128)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
    must_change_password: bool = False
    created_at: datetime


class ErrorResponse(BaseModel):
    """Standard error format."""
    error: dict = Field(
        ...,
        examples=[{"code": "AUTH_FAILED", "message": "Invalid credentials"}],
    )
