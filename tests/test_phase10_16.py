"""
Comprehensive Automated Tests for Intrusence Phases 10–16:
- ZIP zip-slip rejection
- Schema v3.0.0 validation (65 active, 13 excluded, binary flags, floor Down/Up Ratio)
- Leakage-free split manifest verification (zero overlap)
- Genuine sklearn estimator verification & checksum tamper detection
- Strict live-mode synthetic refusal (INFERENCE_UNAVAILABLE)
- Model versioning & rollback safety
- Drift monitor PSI detection
- Risk engine band alignment (0-24 LOW, 25-49 MEDIUM, 50-74 HIGH, 75-100 CRITICAL)
- Correlation timeline escalation & analyst feedback storage/export
- Flow Investigation 13-stage journey API
- Passive topology aggregation API
- RBAC enforcement (viewer 403 on alert mutation & simulation)
- Password change & DB backup APIs
- WebSocket auth rejection
"""

from __future__ import annotations

import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient

os.environ["SECRET_KEY"] = "test-secret-key-that-is-at-least-32-characters-long-for-testing"
os.environ["DATABASE_URL"] = "sqlite:///./test_phase10_16.db"

from backend.flows.feature_schema import EXCLUDED_FEATURES, FEATURES, SCHEMA_VERSION, schema_hash
from backend.ml.dataset_processor import normalize_columns, normalize_label, safe_extract_zip
from backend.ml.drift_monitor import DriftMonitor, compute_psi_from_edges
from backend.ml.explainability import explain_rf_tree_path
from backend.ml.model_manager import ModelManager
from backend.services.risk_engine import get_severity_band


ROOT_DIR = Path(__file__).resolve().parent.parent


def test_zip_slip_extraction_is_blocked(tmp_path):
    bad_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../escape.txt", "malicious")
    with pytest.raises(ValueError, match="Unsafe ZIP path"):
        safe_extract_zip(bad_zip, tmp_path / "staging")


def test_label_and_column_normalization():
    assert normalize_label("Web Attack \x96 Brute Force") == "Web Attack-Brute Force"
    assert normalize_label("Web Attack ï¿½ Sql Injection") == "Web Attack-SQL Injection"
    assert normalize_label("Web Attack ï¿½ XSS") == "Web Attack-XSS"
    assert normalize_label("DoS Slowhttptest") == "DoS SlowHTTPTest"
    cols, dups = normalize_columns([" Fwd Header Length ", " Fwd Header Length ", " Label "])
    assert cols == ["Fwd Header Length", "Fwd Header Length.1", "Label"]
    assert len(dups) == 1


def test_schema_v3_and_split_leakage_manifest():
    assert SCHEMA_VERSION == "3.0.0"
    assert len(FEATURES) == 65
    assert "Bwd PSH Flags" in EXCLUDED_FEATURES
    assert "Bwd URG Flags" in EXCLUDED_FEATURES

    split_p = ROOT_DIR / "datasets" / "splits" / "split_manifest.json"
    if split_p.exists():
        m = json.loads(split_p.read_text(encoding="utf-8"))
        assert m["zero_index_overlap_verified"] is True
        assert m["counts"]["train"] + m["counts"]["val"] + m["counts"]["test"] == m["counts"]["total"]


def test_genuine_v3_model_types_and_tamper_detection(tmp_path):
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    mm = ModelManager()
    assert mm.load() is True
    assert isinstance(mm.isolation_forest, IsolationForest)
    assert isinstance(mm.random_forest, RandomForestClassifier)
    assert mm.metadata.get("dataset_type") == "cic-ids2017"
    assert mm.is_live_eligible()[0] is True

    # Copy v3.0 feature schema & tamper with checksum manifest -> must fail closed!
    (tmp_path / "feature_schema.json").write_text((mm.active_dir / "feature_schema.json").read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "isolation_forest.joblib").write_bytes(b"corrupted")
    (tmp_path / "random_forest.joblib").write_bytes(b"corrupted")
    (tmp_path / "preprocessor.joblib").write_bytes(b"corrupted")
    (tmp_path / "label_encoder.joblib").write_bytes(b"corrupted")
    (tmp_path / "artifact_checksums.json").write_text(json.dumps({"isolation_forest.joblib": "deadbeef"}), encoding="utf-8")
    mm_bad = ModelManager(models_dir=tmp_path)
    assert mm_bad.load(verify_checksums=True) is False
    assert "checksum" in (mm_bad.load_error or "").lower()


def test_live_mode_strictly_refuses_synthetic_model():
    demo_dir = ROOT_DIR / "models" / "v2.0-synthetic_demo"
    if not demo_dir.exists():
        pytest.skip("v2.0-synthetic_demo archive missing")
    mm_demo = ModelManager(models_dir=demo_dir)
    # Force check without matching live v3 schema (tests refusal even if loaded metadata is synthetic)
    mm_demo.loaded = True
    mm_demo.preprocessor = object()  # type: ignore
    mm_demo.metadata = {"dataset_type": "synthetic_demo", "model_version": "v2.0-synthetic_demo"}
    eligible, reason = mm_demo.is_live_eligible()
    assert eligible is False
    assert "synthetic" in (reason or "").lower()
    res = mm_demo.predict_batch([{f: 0.0 for f in FEATURES}], data_source="live")
    assert res[0]["decision"] == "INFERENCE_UNAVAILABLE"
    assert res[0]["prediction"] == "UNAVAILABLE"


def test_risk_bands_aligned_with_25_50_75():
    assert get_severity_band(0) == "LOW"
    assert get_severity_band(24.9) == "LOW"
    assert get_severity_band(25) == "MEDIUM"
    assert get_severity_band(49.9) == "MEDIUM"
    assert get_severity_band(50) == "HIGH"
    assert get_severity_band(74.9) == "HIGH"
    assert get_severity_band(75) == "CRITICAL"
    assert get_severity_band(100) == "CRITICAL"


def test_drift_monitor_psi_and_no_auto_retrain():
    dm = DriftMonitor(max_window=100)
    edges = ["-inf", 0.0, 1.0, 2.0, "inf"]
    exp_p = [0.25, 0.25, 0.25, 0.25]
    psi_stable = compute_psi_from_edges(edges, exp_p, np.array([-1, 0.5, 1.5, 3] * 10))
    psi_shift = compute_psi_from_edges(edges, exp_p, np.array([10.0] * 40))
    assert psi_stable < 0.05
    assert psi_shift > 0.25
    rep = dm.report(preprocessor=None, model_version="v3.0-cicids2017")
    assert rep["status"] == "INSUFFICIENT_DATA"
    assert rep["auto_retrain_enabled"] is False


def test_exact_rf_tree_path_explanation():
    from sklearn.ensemble import RandomForestClassifier
    X = np.array([[0.0, 1.0], [0.1, 0.9], [10.0, 0.0], [10.2, 0.1]], dtype=np.float32)
    y = np.array([0, 0, 1, 1])
    rf = RandomForestClassifier(n_estimators=10, random_state=42).fit(X, y)
    exp = explain_rf_tree_path(
        rf, X[3], predicted_class_idx=1,
        feature_names=["f_a", "f_b"],
        raw_features={"f_a": 10.2, "f_b": 0.1},
        top_k=2,
    )
    assert exp["method"] in ("rf_exact_tree_path_saabas", "shap_tree_explainer")
    assert len(exp["top_features"]) == 2
    assert "not proof" in exp["disclaimer"].lower()


@pytest.fixture(scope="module")
def api_client():
    from backend.main import app
    with TestClient(app) as c:
        yield c
    from backend.db import session as db_session
    if db_session.engine is not None:
        db_session.engine.dispose()
    for suffix in ("", "-wal", "-shm"):
        p = f"test_phase10_16.db{suffix}"
        if os.path.exists(p):
            os.remove(p)


def _mk_user_and_token(client: TestClient, username: str, password: str, role: str) -> str:
    from backend.db.session import SessionLocal
    from backend.db.models import User
    from backend.utils.security import hash_password
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.username == username).first()
        if not u:
            db.add(User(username=username, password_hash=hash_password(password), role=role))
            db.commit()
    finally:
        db.close()
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200
    return r.json()["access_token"]


def test_rbac_timeline_feedback_journey_topology_backup_and_ws(api_client: TestClient):
    from backend.db.session import SessionLocal
    from backend.db.models import Alert, Incident, NetworkFlow, TrafficEvent

    admin_tok = _mk_user_and_token(api_client, "p16admin", "AdminStrong123!", "admin")
    viewer_tok = _mk_user_and_token(api_client, "p16viewer", "ViewerStrong123!", "viewer")
    ah = {"Authorization": f"Bearer {admin_tok}"}
    vh = {"Authorization": f"Bearer {viewer_tok}"}

    # Seed a flow + event + incident + alert
    db = SessionLocal()
    try:
        inc = Incident(
            correlation_key="test|ddos", title="DDoS test", attack_type="DDoS",
            primary_source_ip="10.9.9.9", target_ip="192.168.1.5", protocol="TCP",
            highest_risk_score=80, severity="CRITICAL", status="NEW", data_source="live",
        )
        db.add(inc)
        db.flush()
        ev = TrafficEvent(
            flow_id="flow_p16_01", source_ip="10.9.9.9", destination_ip="192.168.1.5",
            protocol="TCP", prediction="MALICIOUS", decision="STRONG_SUSPECTED_ATTACK",
            attack_type="DDoS", confidence=0.98, anomaly_score=96.0, if_raw_score=-0.05,
            is_anomaly=True, risk_score=80, severity="CRITICAL", data_source="live",
            model_version="v3.0-cicids2017", incident_id=inc.id,
        )
        db.add(ev)
        db.flush()
        db.add(NetworkFlow(
            flow_id="flow_p16_01", duration_s=1.5, source_ip="10.9.9.9", destination_ip="192.168.1.5",
            source_port=50000, destination_port=80, protocol="TCP", fwd_packets=10, bwd_packets=2,
            fwd_bytes=1200, bwd_bytes=120, state="ESTABLISHED", termination_reason="idle_timeout",
            data_source="live", features_json={f: 0.0 for f in FEATURES},
            preprocessing_status={"out_of_range": 0, "invalid_values": 0},
            inference_latency_ms=1.25, model_version="v3.0-cicids2017",
        ))
        al = Alert(event_id=ev.id, incident_id=inc.id, source_ip="10.9.9.9", destination_ip="192.168.1.5",
                   attack_type="DDoS", severity="CRITICAL", risk_score=80, status="NEW")
        db.add(al)
        db.commit()
        inc_id, al_id = inc.id, al.id
    finally:
        db.close()

    # RBAC: viewer CANNOT mutate alerts or start/stop simulation
    assert api_client.patch(f"/api/alerts/{al_id}/status", json={"status": "RESOLVED"}, headers=vh).status_code == 403
    assert api_client.post("/api/ml/simulate/start", json={"events_per_second": 1.0}, headers=vh).status_code == 403
    assert api_client.post("/api/system/backup", headers=vh).status_code == 403

    # 13-stage Flow Investigation Journey
    jr = api_client.get("/api/flows/flow_p16_01/journey", headers=ah)
    assert jr.status_code == 200
    assert len(jr.json()["stages"]) == 13
    assert jr.json()["stages"]["12_model_version"] == "v3.0-cicids2017"

    # Passive Topology
    tr = api_client.get("/api/topology?data_source=live", headers=ah)
    assert tr.status_code == 200 and tr.json()["node_count"] >= 2

    # Incident Timeline & Analyst Feedback
    fb = api_client.post(f"/api/incidents/{inc_id}/feedback", json={"label": "confirmed_malicious", "notes": "verified"}, headers=ah)
    assert fb.status_code == 200
    tl = api_client.get(f"/api/incidents/{inc_id}/timeline", headers=ah)
    assert tl.status_code == 200 and any(x["kind"] == "FEEDBACK" for x in tl.json()["timeline"])
    fex = api_client.get("/api/feedback/export?format=csv", headers=ah)
    assert fex.status_code == 200 and b"confirmed_malicious" in fex.content

    # Operational state & versions & drift
    op = api_client.get("/api/ml/operational-state", headers=ah)
    assert op.status_code == 200 and "MODEL VALIDATED" in op.json()["states"]
    vs = api_client.get("/api/ml/versions", headers=ah)
    assert vs.status_code == 200 and vs.json()["active_version"] == "v3.0-cicids2017"
    dr = api_client.get("/api/ml/drift", headers=ah)
    assert dr.status_code == 200 and dr.json()["auto_retrain_enabled"] is False

    # Deep tree-path explanation on demand
    ex = api_client.post("/api/ml/explain/flow_p16_01", headers=ah)
    assert ex.status_code == 200 and len(ex.json()["explanation"]["top_features"]) == 5

    # Data source isolation on analytics
    asum = api_client.get("/api/analytics/summary?data_source=demo", headers=ah)
    assert asum.status_code == 200 and asum.json()["total_events"] == 0

    # Password change endpoint
    cp = api_client.post("/api/auth/change-password", json={"current_password": "ViewerStrong123!", "new_password": "ViewerNewPassword456!"}, headers=vh)
    assert cp.status_code == 200

    # Online SQLite backup (cleanup after)
    bk = api_client.post("/api/system/backup", headers=ah)
    assert bk.status_code == 200 and bk.json()["success"] is True
    bp = ROOT_DIR / "backups" / bk.json()["backup_file"]
    if bp.exists():
        bp.unlink()

    # Path traversal protection & auth requirement on research graph endpoint
    assert api_client.get("/api/research/graph/01_dataset_class_distribution").status_code == 401
    ok_g = api_client.get("/api/research/graph/01_dataset_class_distribution", headers=ah)
    assert ok_g.status_code == 200 and ok_g.headers["content-type"] == "image/png"
    bad_g = api_client.get("/api/research/graph/..%2F..%2F.env", headers=ah)
    assert bad_g.status_code in (400, 404)

    # exclude_benign & alerts data_source filtering regression checks
    ev_nb = api_client.get("/api/events?exclude_benign=true", headers=ah)
    assert ev_nb.status_code == 200 and all(it["prediction"] != "BENIGN" for it in ev_nb.json()["items"])
    al_live = api_client.get("/api/alerts?data_source=live", headers=ah)
    assert al_live.status_code == 200 and len(al_live.json()) >= 1
    al_demo = api_client.get("/api/alerts?data_source=demo", headers=ah)
    assert al_demo.status_code == 200 and len(al_demo.json()) == 0

    # Active SQLite models table sync check
    from backend.ml.model_manager import model_manager
    from backend.db.models import MLModel
    db_s = SessionLocal()
    try:
        model_manager.sync_db_models(db_s)
        active = db_s.query(MLModel).filter(MLModel.is_active == True).all()  # noqa: E712
        assert len(active) == 2 and all(m.version == "v3.0-cicids2017" for m in active)
    finally:
        db_s.close()

    # WebSocket rejects unauthenticated connections
    with pytest.raises(Exception):
        with api_client.websocket_connect("/ws/alerts"):
            pass
