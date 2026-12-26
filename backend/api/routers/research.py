"""
Datasets & Research Evaluation API Router (Phases 10, 11 & 15).
Serves read-only inventory, feature compatibility matrix, research summaries,
and path-traversal-safe research PNG charts.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse

from backend.utils.security import get_current_user

router = APIRouter(prefix="/api", tags=["Datasets & Research"])

ROOT_DIR = Path(__file__).resolve().parent.parent.parent.parent
DATASET_DIR = ROOT_DIR / "reports" / "dataset"
FEATURES_DIR = ROOT_DIR / "reports" / "features"
RESEARCH_DIR = ROOT_DIR / "reports" / "research"
GRAPHS_DIR = RESEARCH_DIR / "graphs"


@router.get("/datasets/inventory")
def get_dataset_inventory(_=Depends(get_current_user)):
    inv_p = DATASET_DIR / "dataset_inventory.json"
    man_p = DATASET_DIR / "dataset_manifest.json"
    cls_p = DATASET_DIR / "class_distribution.csv"
    if not inv_p.exists():
        return {"available": False, "message": "Run backend.ml.dataset_processor first."}

    inv = json.loads(inv_p.read_text(encoding="utf-8"))
    man = json.loads(man_p.read_text(encoding="utf-8")) if man_p.exists() else {}
    classes = []
    if cls_p.exists():
        with open(cls_p, "r", encoding="utf-8") as f:
            classes = list(csv.DictReader(f))
    return {"available": True, "inventory": inv, "manifest": man, "class_distribution": classes}


@router.get("/datasets/compatibility")
def get_feature_compatibility(_=Depends(get_current_user)):
    csv_p = FEATURES_DIR / "feature_compatibility.csv"
    schema_p = ROOT_DIR / "models" / "feature_schema.json"
    if not csv_p.exists():
        return {"available": False, "features": [], "schema": None}
    with open(csv_p, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    schema = json.loads(schema_p.read_text(encoding="utf-8")) if schema_p.exists() else None
    return {"available": True, "schema": schema, "count": len(rows), "features": rows}


@router.get("/research/summary")
def get_research_summary(_=Depends(get_current_user)):
    exp_p = RESEARCH_DIR / "metrics" / "all_experiments.json"
    if not exp_p.exists():
        return {"available": False, "message": "Run backend.ml.research_experiments first."}
    data = json.loads(exp_p.read_text(encoding="utf-8"))
    graphs = sorted(p.stem for p in GRAPHS_DIR.glob("*.png")) if GRAPHS_DIR.exists() else []
    return {"available": True, "graphs": graphs, **data}


_GRAPH_MEDIA_TYPES = {
    "png": "image/png",
    "svg": "image/svg+xml",
    "pdf": "application/pdf",
}


@router.get("/research/graph/{name}")
def get_research_graph(
    name: str,
    format: str = Query(default="png", pattern="^(png|svg|pdf)$"),
    _=Depends(get_current_user),
):
    """Serve a generated research chart safely in PNG, SVG, or PDF format."""
    # Strict path traversal protection
    safe_name = Path(name).name
    if safe_name != name or ".." in name or "/" in name or "\\" in name:
        raise HTTPException(status_code=400, detail="Invalid graph name.")
    fp = (GRAPHS_DIR / f"{safe_name}.{format}").resolve()
    if not str(fp).startswith(str(GRAPHS_DIR.resolve())) or not fp.exists():
        raise HTTPException(status_code=404, detail="Graph not found.")
    return FileResponse(
        str(fp),
        media_type=_GRAPH_MEDIA_TYPES[format],
        filename=f"{safe_name}.{format}",
    )
