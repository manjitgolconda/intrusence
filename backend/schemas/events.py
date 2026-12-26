"""
Pydantic schemas for Events and Alerts requests.
"""

from typing import Literal, Optional
from pydantic import BaseModel, Field


AlertStatus = Literal["NEW", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]


class AlertStatusUpdate(BaseModel):
    status: AlertStatus
    note: Optional[str] = Field(default=None, max_length=2000)


class AlertNoteCreate(BaseModel):
    note: str = Field(..., min_length=1, max_length=2000)
