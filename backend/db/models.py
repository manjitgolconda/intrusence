"""
SQLAlchemy ORM models for Intrusence.

Preserves all original tables (users, traffic_events, alerts, alert_audit_log,
models, datasets, monitoring_sessions, reports) and extends the schema with:
  - assets (asset inventory + criticality categories)
  - incidents & incident_history (correlated security incidents + SOC workflow)
  - network_flows (completed & partial bidirectional flow metadata)
  - network_interfaces (saved interface metadata & selected interface)
  - traffic_statistics (time-series aggregated throughput/protocol metrics)
  - system_settings (persisted runtime risk/filter/retention config)
  - audit_logs (platform-wide security & admin audit trail)
  - system_health (periodic CPU/RAM/capture/inference telemetry)
"""

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from backend.db.session import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC now."""
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    # Supported roles: "admin", "analyst", "viewer"
    role = Column(String(20), nullable=False, default="analyst")
    is_active = Column(Boolean, default=True, nullable=False)
    must_change_password = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(45), unique=True, nullable=False, index=True)
    hostname = Column(String(255), nullable=True)
    category = Column(String(50), nullable=False, default="general_workstation")
    # Categories: general_workstation | personal_device | network_infrastructure
    #             | application_server | database_server | critical_infrastructure
    criticality = Column(Float, nullable=False, default=2.0)  # 1.0 - 5.0
    owner = Column(String(100), nullable=True)
    notes = Column(Text, nullable=True)
    first_seen = Column(DateTime, default=utcnow, nullable=False)
    last_seen = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class NetworkInterfaceRecord(Base):
    __tablename__ = "network_interfaces"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, nullable=False, index=True)
    description = Column(String(500), nullable=True)
    adapter_type = Column(String(30), nullable=False, default="ethernet")
    ipv4 = Column(String(64), nullable=True)
    is_selected = Column(Boolean, default=False, nullable=False)
    monitoring_scope = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class MonitoringSession(Base):
    __tablename__ = "monitoring_sessions"

    id = Column(Integer, primary_key=True, index=True)
    mode = Column(String(20), nullable=False)  # live / pcap / simulation
    interface_name = Column(String(255), nullable=True)
    started_by = Column(String(100), nullable=True)
    started_at = Column(DateTime, default=utcnow, nullable=False)
    stopped_at = Column(DateTime, nullable=True)
    packets_observed = Column(Integer, default=0)
    flows_analyzed = Column(Integer, default=0)
    attacks_detected = Column(Integer, default=0)
    dropped_packets = Column(Integer, default=0)


class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id = Column(Integer, primary_key=True, index=True)
    flow_id = Column(String(64), nullable=False, index=True)
    session_id = Column(Integer, nullable=True, index=True)
    started_at = Column(DateTime, default=utcnow, nullable=False, index=True)
    ended_at = Column(DateTime, default=utcnow, nullable=False)
    duration_s = Column(Float, default=0.0)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False, index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=False)
    fwd_packets = Column(Integer, default=0)
    bwd_packets = Column(Integer, default=0)
    fwd_bytes = Column(Integer, default=0)
    bwd_bytes = Column(Integer, default=0)
    state = Column(String(20), nullable=True)
    termination_reason = Column(String(40), nullable=True)
    is_partial = Column(Boolean, default=False, nullable=False)
    data_source = Column(String(20), nullable=False, default="live")  # live / pcap / demo / dataset
    iface = Column(String(255), nullable=True)
    features_json = Column(JSON, nullable=True)
    preprocessing_status = Column(JSON, nullable=True)
    inference_latency_ms = Column(Float, nullable=True)
    model_version = Column(String(50), nullable=True)


class TrafficEvent(Base):
    __tablename__ = "traffic_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    flow_id = Column(String(64), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True, index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)
    packet_count = Column(Integer, nullable=True)
    byte_count = Column(Integer, nullable=True)
    prediction = Column(String(20), nullable=False)         # BENIGN / MALICIOUS / ANOMALY / UNAVAILABLE
    decision = Column(String(40), nullable=True)            # NORMAL_TRAFFIC / STRONG_SUSPECTED_ATTACK / ...
    attack_type = Column(String(60), nullable=True)
    confidence = Column(Float, nullable=True)
    anomaly_score = Column(Float, nullable=True)
    if_raw_score = Column(Float, nullable=True)
    rf_probabilities = Column(JSON, nullable=True)
    inference_latency_ms = Column(Float, nullable=True)
    is_anomaly = Column(Boolean, default=False)
    risk_score = Column(Integer, default=0)
    risk_components = Column(JSON, nullable=True)
    explanation = Column(JSON, nullable=True)
    severity = Column(String(20), nullable=True)            # LOW / MEDIUM / HIGH / CRITICAL
    data_source = Column(String(20), nullable=False)        # live / pcap / demo / dataset
    model_version = Column(String(50), nullable=True)
    session_id = Column(Integer, nullable=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)

    alerts = relationship("Alert", back_populates="event")
    incident = relationship("Incident", back_populates="events")

    __table_args__ = (
        Index("ix_traffic_severity", "severity"),
        Index("ix_traffic_source", "data_source"),
    )


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    correlation_key = Column(String(255), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    attack_type = Column(String(60), nullable=True, index=True)
    primary_source_ip = Column(String(45), nullable=True, index=True)
    target_ip = Column(String(45), nullable=True, index=True)
    protocol = Column(String(16), nullable=True)
    first_seen = Column(DateTime, default=utcnow, nullable=False, index=True)
    last_seen = Column(DateTime, default=utcnow, nullable=False, index=True)
    event_count = Column(Integer, default=1, nullable=False)
    total_packets = Column(Integer, default=0, nullable=False)
    total_bytes = Column(Integer, default=0, nullable=False)
    unique_sources = Column(JSON, nullable=True)            # list of source IPs
    affected_assets = Column(JSON, nullable=True)           # list of destination IPs
    highest_risk_score = Column(Integer, default=0, nullable=False)
    severity = Column(String(20), nullable=False, default="MEDIUM", index=True)
    # Statuses: NEW | ACKNOWLEDGED | UNDER_INVESTIGATION | RESOLVED | FALSE_POSITIVE
    status = Column(String(30), nullable=False, default="NEW", index=True)
    assigned_to = Column(String(100), nullable=True)
    data_source = Column(String(20), nullable=False, default="live", index=True)
    explanation = Column(JSON, nullable=True)
    recommendations = Column(JSON, nullable=True)
    notes = Column(Text, nullable=True)
    updated_by = Column(String(100), nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    events = relationship("TrafficEvent", back_populates="incident")
    history = relationship("IncidentHistory", back_populates="incident", cascade="all, delete-orphan")


class IncidentHistory(Base):
    __tablename__ = "incident_history"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, index=True)
    actor = Column(String(100), nullable=False)
    action = Column(String(50), nullable=False)  # STATUS_CHANGE | ASSIGN | NOTE | CREATED
    old_value = Column(String(255), nullable=True)
    new_value = Column(String(255), nullable=True)
    note = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)

    incident = relationship("Incident", back_populates="history")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("traffic_events.id"), nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    source_ip = Column(String(45), nullable=True)
    destination_ip = Column(String(45), nullable=True)
    protocol = Column(String(16), nullable=True)
    attack_type = Column(String(60), nullable=True)
    severity = Column(String(20), nullable=True, index=True)
    confidence = Column(Float, nullable=True)
    anomaly_score = Column(Float, nullable=True)
    risk_score = Column(Integer, default=0)
    risk_components = Column(JSON, nullable=True)
    explanation = Column(JSON, nullable=True)
    description = Column(Text, nullable=True)
    status = Column(String(20), default="NEW", nullable=False, index=True)
    occurrence_count = Column(Integer, default=1)
    updated_by = Column(String(100), nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    event = relationship("TrafficEvent", back_populates="alerts")
    audit_logs = relationship("AlertAuditLog", back_populates="alert")


class AlertAuditLog(Base):
    __tablename__ = "alert_audit_log"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    old_status = Column(String(20), nullable=False)
    new_status = Column(String(20), nullable=False)
    timestamp = Column(DateTime, default=utcnow, nullable=False)

    alert = relationship("Alert", back_populates="audit_logs")


class TrafficStatistic(Base):
    __tablename__ = "traffic_statistics"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    data_source = Column(String(20), nullable=False, default="live", index=True)
    packets_per_sec = Column(Float, default=0.0)
    bytes_per_sec = Column(Float, default=0.0)
    inbound_bytes = Column(Integer, default=0)
    outbound_bytes = Column(Integer, default=0)
    active_flows = Column(Integer, default=0)
    completed_flows = Column(Integer, default=0)
    normal_flows = Column(Integer, default=0)
    suspicious_flows = Column(Integer, default=0)
    protocol_counts = Column(JSON, nullable=True)


class MLModel(Base):
    __tablename__ = "models"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    version = Column(String(50), nullable=False)
    algorithm = Column(String(50), nullable=False)
    accuracy = Column(Float, nullable=True)
    precision = Column(Float, nullable=True)
    recall = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    macro_f1 = Column(Float, nullable=True)
    trained_at = Column(DateTime, nullable=True)
    dataset_id = Column(Integer, nullable=True)
    is_active = Column(Boolean, default=False)


class Dataset(Base):
    __tablename__ = "datasets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), nullable=False)
    filename = Column(String(255), nullable=False)
    records = Column(Integer, nullable=True)
    features = Column(Integer, nullable=True)
    classes = Column(Integer, nullable=True)
    class_distribution = Column(JSON, nullable=True)
    missing_values = Column(Integer, nullable=True)
    uploaded_at = Column(DateTime, default=utcnow, nullable=False)
    status = Column(String(30), default="UPLOADED", nullable=False)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key = Column(String(100), primary_key=True)
    value = Column(JSON, nullable=False)
    updated_by = Column(String(100), nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    actor = Column(String(100), nullable=False, index=True)
    role = Column(String(20), nullable=True)
    action = Column(String(100), nullable=False, index=True)
    resource = Column(String(150), nullable=True)
    details = Column(JSON, nullable=True)
    ip_address = Column(String(45), nullable=True)


class SystemHealthSnapshot(Base):
    __tablename__ = "system_health"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    cpu_percent = Column(Float, default=0.0)
    ram_percent = Column(Float, default=0.0)
    ram_used_mb = Column(Float, default=0.0)
    db_size_mb = Column(Float, default=0.0)
    capture_state = Column(String(20), nullable=True)
    active_flows = Column(Integer, default=0)
    dropped_packets = Column(Integer, default=0)
    queue_depth = Column(Integer, default=0)
    inference_latency_ms = Column(Float, default=0.0)


class AnalystFeedback(Base):
    __tablename__ = "analyst_feedback"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=False, index=True)
    event_id = Column(Integer, ForeignKey("traffic_events.id"), nullable=True)
    flow_id = Column(String(64), nullable=True, index=True)
    analyst = Column(String(100), nullable=False, index=True)
    # confirmed_malicious | false_positive | benign_unusual_activity | requires_investigation | insufficient_evidence
    label = Column(String(40), nullable=False, index=True)
    notes = Column(Text, nullable=True)
    features_snapshot = Column(JSON, nullable=True)
    model_prediction = Column(String(60), nullable=True)
    model_version = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False, index=True)


class ModelDriftSnapshot(Base):
    __tablename__ = "model_drift_snapshots"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    model_version = Column(String(50), nullable=True)
    window_flows = Column(Integer, default=0)
    max_psi = Column(Float, default=0.0)
    mean_psi = Column(Float, default=0.0)
    drifted_features = Column(JSON, nullable=True)
    anomaly_rate = Column(Float, default=0.0)
    unclassified_rate = Column(Float, default=0.0)
    missing_rate = Column(Float, default=0.0)
    oor_rate = Column(Float, default=0.0)
    fp_rate = Column(Float, default=0.0)
    status = Column(String(30), default="NORMAL")
    details = Column(JSON, nullable=True)


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    generated_at = Column(DateTime, default=utcnow, nullable=False)
    period_start = Column(DateTime, nullable=True)
    period_end = Column(DateTime, nullable=True)
    format = Column(String(10), nullable=False)  # pdf / csv / json
    report_type = Column(String(50), nullable=True)
    file_path = Column(String(500), nullable=True)
    generated_by = Column(String(100), nullable=True)
