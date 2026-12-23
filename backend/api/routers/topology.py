"""
Passive Network Topology Router (Phase 14.3).
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from backend.db.session import get_db
from backend.services.topology_service import build_topology, get_asset_communication_history
from backend.utils.security import get_current_user

router = APIRouter(prefix="/api/topology", tags=["Network Topology"])


@router.get("")
def get_topology(
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
    hours: int = Query(default=24, ge=1, le=720),
    protocol: Optional[str] = Query(default="ALL"),
    min_risk: int = Query(default=0, ge=0, le=100),
    data_source: Optional[str] = Query(default="all"),
    asset_ip: Optional[str] = Query(default=None),
):
    return build_topology(
        db=db,
        hours=hours,
        protocol=protocol,
        min_risk=min_risk,
        data_source=data_source,
        asset_ip=asset_ip,
    )


@router.get("/asset/{ip}")
def get_asset_history(
    ip: str,
    db: Session = Depends(get_db),
    _=Depends(get_current_user),
):
    return get_asset_communication_history(db=db, ip=ip)
