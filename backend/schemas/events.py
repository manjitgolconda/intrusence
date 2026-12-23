"""
Pydantic schemas for Events and Alerts requests.
"""

from typing import Literal
from pydantic import BaseModel


AlertStatus = Literal["NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]


class AlertStatusUpdate(BaseModel):
    status: AlertStatus
