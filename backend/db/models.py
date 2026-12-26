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

    __table_args__ = (
        Index("ix_flows_src_end", "data_source", "ended_at"),
    )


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
    benign_probability = Column(Float, nullable=True)
    highest_attack_class = Column(String(60), nullable=True)
    highest_attack_probability = Column(Float, nullable=True)
    anomaly_score = Column(Float, nullable=True)
    if_raw_score = Column(Float, nullable=True)
    if_score_samples = Column(Float, nullable=True)
    rf_probabilities = Column(JSON, nullable=True)
    decision_reason = Column(String(120), nullable=True)
    contextual_assessment = Column(JSON, nullable=True)
    behaviour_category = Column(String(60), nullable=True, index=True)
    enrichment_status = Column(String(20), nullable=True, default="NOT_REQUESTED", index=True)
    enriched_decision = Column(String(50), nullable=True, index=True)
    evidence_strength = Column(String(20), nullable=True, index=True)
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
        Index("ix_traffic_src_pred_ts", "source_ip", "prediction", "timestamp"),
        Index("ix_traffic_src_ts", "data_source", "timestamp"),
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
    first_seen = Column(DateTime, nullable=True, index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True, index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)
    attack_type = Column(String(60), nullable=True, index=True)
    severity = Column(String(20), nullable=True, index=True)
    previous_severity = Column(String(20), nullable=True)
    confidence = Column(Float, nullable=True)
    anomaly_score = Column(Float, nullable=True)
    risk_score = Column(Integer, default=0)
    risk_components = Column(JSON, nullable=True)
    explanation = Column(JSON, nullable=True)
    description = Column(Text, nullable=True)
    status = Column(String(20), default="NEW", nullable=False, index=True)
    occurrence_count = Column(Integer, default=1)
    data_source = Column(String(20), nullable=True, index=True)
    original_decision = Column(String(40), nullable=True)
    effective_decision = Column(String(50), nullable=True)
    enrichment_status = Column(String(20), nullable=True)
    acknowledged_at = Column(DateTime, nullable=True)
    acknowledged_by = Column(String(100), nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    resolved_by = Column(String(100), nullable=True)
    notes = Column(Text, nullable=True)
    updated_by = Column(String(100), nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    event = relationship("TrafficEvent", back_populates="alerts")
    audit_logs = relationship("AlertAuditLog", back_populates="alert")
    notifications = relationship("AlertNotification", back_populates="alert")

    __table_args__ = (
        Index("ix_alerts_status_sev_ts", "status", "severity", "timestamp"),
    )


class AlertAuditLog(Base):
    __tablename__ = "alert_audit_log"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    actor = Column(String(100), nullable=True)
    old_status = Column(String(20), nullable=False)
    new_status = Column(String(20), nullable=False)
    note = Column(Text, nullable=True)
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
    # plus benign | suspicious | confirmed_attack | unknown
    label = Column(String(40), nullable=False, index=True)
    verified_attack_category = Column(String(60), nullable=True)
    notes = Column(Text, nullable=True)
    features_snapshot = Column(JSON, nullable=True)
    model_prediction = Column(String(60), nullable=True)
    model_version = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False, index=True)


class EventReview(Base):
    """Standalone analyst review & feedback tied to any TrafficEvent (with or without an Incident)."""
    __tablename__ = "event_reviews"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("traffic_events.id"), nullable=False, index=True)
    flow_id = Column(String(64), nullable=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    analyst = Column(String(100), nullable=False, index=True)
    # benign | false_positive | suspicious | confirmed_attack | unknown
    label = Column(String(40), nullable=False, index=True)
    verified_attack_category = Column(String(60), nullable=True)
    notes = Column(Text, nullable=True)
    original_prediction = Column(String(30), nullable=True)
    original_decision = Column(String(40), nullable=True)
    original_attack_type = Column(String(60), nullable=True)
    original_confidence = Column(Float, nullable=True)
    features_snapshot = Column(JSON, nullable=True)
    model_version = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False, index=True)


class HostBaseline(Base):
    """Per-host normal behavioural baseline built strictly from corroborated benign traffic."""
    __tablename__ = "host_baselines"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(45), unique=True, nullable=False, index=True)
    observation_count = Column(Integer, default=0, nullable=False)
    status = Column(String(20), default="LEARNING", nullable=False, index=True)  # LEARNING | ESTABLISHED | EXPIRED
    typical_protocols = Column(JSON, nullable=True)
    typical_ports = Column(JSON, nullable=True)
    frequent_endpoints = Column(JSON, nullable=True)
    active_hours = Column(JSON, nullable=True)
    avg_bytes_per_flow = Column(Float, default=0.0, nullable=False)
    std_bytes_per_flow = Column(Float, default=0.0, nullable=False)
    m2_bytes_per_flow = Column(Float, default=0.0, nullable=False)
    avg_packets_per_flow = Column(Float, default=0.0, nullable=False)
    avg_conn_per_5m = Column(Float, default=0.0, nullable=False)
    outbound_ratio = Column(Float, default=0.5, nullable=False)
    outbound_count = Column(Integer, default=0, nullable=False)
    window_days = Column(Integer, default=14, nullable=False)
    drift_score = Column(Float, default=0.0, nullable=False)
    first_observed = Column(DateTime, default=utcnow, nullable=False)
    last_updated = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=True)


class ThreatIntelligenceProvider(Base):
    """Persisted provider enable/disable state and health telemetry (NO secrets stored here)."""
    __tablename__ = "threat_intelligence_providers"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, nullable=False, index=True)
    display_name = Column(String(100), nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    configured = Column(Boolean, default=False, nullable=False)
    status = Column(String(30), default="UNCONFIGURED", nullable=False)  # READY | UNCONFIGURED | DISABLED | UNAVAILABLE | RATE_LIMITED | CIRCUIT_OPEN
    last_sync = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    quota_remaining = Column(Integer, nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class ThreatIndicator(Base):
    """Local IOC database entry supporting offline matching, expiration, and feed lineage."""
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(20), nullable=False, index=True)  # ip | ip_port | domain | url | sha256 | md5
    indicator_value = Column(String(512), nullable=False, index=True)
    port = Column(Integer, nullable=True)
    threat_category = Column(String(100), nullable=False, default="unknown")
    malware_family = Column(String(100), nullable=True)
    provider = Column(String(50), nullable=False, default="local_ioc", index=True)
    provider_confidence = Column(Float, nullable=True)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    retrieved_at = Column(DateTime, default=utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=True, index=True)
    status = Column(String(20), default="ACTIVE", nullable=False, index=True)  # ACTIVE | EXPIRED | REVOKED
    source_ref = Column(String(255), nullable=True)
    metadata_json = Column(JSON, nullable=True)
    feed_version = Column(String(64), nullable=True)
    feed_lineage = Column(String(64), nullable=True)

    __table_args__ = (
        Index("ix_ti_type_val_port", "indicator_type", "indicator_value", "port"),
        Index("ix_ti_status_exp", "status", "expires_at"),
    )


class IntelligenceLookupCache(Base):
    """Positive and negative result cache for external threat intelligence lookups."""
    __tablename__ = "intelligence_lookup_cache"

    id = Column(Integer, primary_key=True, index=True)
    provider = Column(String(50), nullable=False, index=True)
    indicator_type = Column(String(20), nullable=False)
    indicator_value = Column(String(512), nullable=False)
    hit = Column(Boolean, default=False, nullable=False)
    response_json = Column(JSON, nullable=True)
    fetched_at = Column(DateTime, default=utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)

    __table_args__ = (
        Index("ix_ti_cache_key", "provider", "indicator_type", "indicator_value"),
    )


class EnrichmentJob(Base):
    """Audit/tracking record for bounded asynchronous enrichment jobs."""
    __tablename__ = "enrichment_jobs"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("traffic_events.id"), nullable=False, index=True)
    flow_id = Column(String(64), nullable=True, index=True)
    indicator_type = Column(String(20), nullable=False)
    indicator_value = Column(String(512), nullable=False)
    priority = Column(Integer, default=5, nullable=False)
    status = Column(String(20), default="QUEUED", nullable=False, index=True)  # QUEUED | CHECKING | COMPLETED | PARTIAL | UNAVAILABLE | EXPIRED
    attempts = Column(Integer, default=0, nullable=False)
    last_error = Column(Text, nullable=True)
    latency_ms = Column(Float, nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)
    completed_at = Column(DateTime, nullable=True)


class EventEvidence(Base):
    """Individual traceable evidence item correlated to an event/flow from any source."""
    __tablename__ = "event_evidence"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("traffic_events.id"), nullable=False, index=True)
    flow_id = Column(String(64), nullable=True, index=True)
    source = Column(String(50), nullable=False, index=True)  # abuseipdb | threatfox | virustotal | greynoise | urlhaus | local_ioc | suricata | zeek | contextual | baseline
    evidence_type = Column(String(40), nullable=False)       # reputation | ioc_match | signature | behaviour | infrastructure | baseline
    indicator_value = Column(String(512), nullable=True)
    proposed_category = Column(String(80), nullable=True)
    provider_confidence = Column(Float, nullable=True)
    evidence_timestamp = Column(DateTime, nullable=True)
    retrieved_at = Column(DateTime, default=utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=True)
    observations_json = Column(JSON, nullable=True)
    limitations = Column(Text, nullable=True)
    source_ref = Column(String(255), nullable=True)
    feed_lineage = Column(String(64), nullable=True)


class EnrichedClassification(Base):
    """Multi-source enriched assessment stored separately from original ML predictions."""
    __tablename__ = "enriched_classifications"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("traffic_events.id"), unique=True, nullable=False, index=True)
    flow_id = Column(String(64), nullable=True, index=True)
    original_ml_decision = Column(String(50), nullable=True)
    original_risk_score = Column(Integer, default=0, nullable=False)
    enriched_decision = Column(String(50), nullable=False, index=True)
    behaviour_category = Column(String(80), nullable=True)
    evidence_strength = Column(String(20), nullable=False, default="INSUFFICIENT")  # STRONG | MODERATE | WEAK | CONFLICTING | INSUFFICIENT
    enrichment_status = Column(String(20), nullable=False, default="NOT_REQUESTED")
    explanation = Column(Text, nullable=True)
    conflicting_evidence = Column(Boolean, default=False, nullable=False)
    enhanced_risk_score = Column(Integer, nullable=True)
    risk_formula_version = Column(String(32), default="v2.1-ti-aware", nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class SignatureAlert(Base):
    """Optional passive sensor records correlated strictly from Suricata EVE JSON or Zeek logs."""
    __tablename__ = "signature_alerts"

    id = Column(Integer, primary_key=True, index=True)
    sensor = Column(String(20), nullable=False, index=True)  # suricata | zeek
    event_id = Column(Integer, ForeignKey("traffic_events.id"), nullable=True, index=True)
    flow_id = Column(String(64), nullable=True, index=True)
    session_id = Column(Integer, nullable=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    src_ip = Column(String(45), nullable=True, index=True)
    dst_ip = Column(String(45), nullable=True, index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)
    community_id = Column(String(128), nullable=True, index=True)
    signature_id = Column(String(64), nullable=True)
    signature_desc = Column(String(512), nullable=True)
    rule_revision = Column(Integer, nullable=True)
    category = Column(String(120), nullable=True)
    severity = Column(String(20), nullable=True)
    metadata_json = Column(JSON, nullable=True)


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


# ─────────────────────────────────────────────────────────────────────────────
# Adaptive Asset Behaviour Intelligence Engine Tables (Non-Destructive)
# ─────────────────────────────────────────────────────────────────────────────

class AssetProfile(Base):
    """Passive host profile tracking IP/MAC identity uncertainty, role, and peers."""
    __tablename__ = "asset_profiles"

    id = Column(Integer, primary_key=True, index=True)
    asset_key = Column(String(120), unique=True, nullable=False, index=True)
    ip_address = Column(String(45), nullable=False, index=True)
    mac_address = Column(String(32), nullable=True, index=True)
    previous_ips_json = Column(JSON, nullable=True)
    previous_macs_json = Column(JSON, nullable=True)
    hostname = Column(String(255), nullable=True)
    network_role = Column(String(24), nullable=False, default="INTERNAL", index=True)  # INTERNAL | EXTERNAL | LOCAL_LINK | MULTICAST
    identity_confidence = Column(String(32), nullable=False, default="MEDIUM_STATIC_IP")
    # HIGH_MAC_IP | MEDIUM_STATIC_IP | UNCERTAIN_DHCP | UNCERTAIN_NAT | UNCERTAIN_IPV6_PRIVACY | EXTERNAL_IP
    identity_notes = Column(Text, nullable=True)
    asset_category = Column(String(50), nullable=False, default="unclassified_host")
    criticality = Column(Float, nullable=False, default=3.0)
    observed_peers_json = Column(JSON, nullable=True)  # {peer_ip: count}
    provenance = Column(String(20), nullable=False, default="live", index=True)
    first_observed = Column(DateTime, default=utcnow, nullable=False)
    last_observed = Column(DateTime, default=utcnow, nullable=False, index=True)
    total_flows = Column(Integer, default=0, nullable=False)
    total_bytes_in = Column(Integer, default=0, nullable=False)
    total_bytes_out = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class AssetBaseline(Base):
    """Per-asset adaptive statistical baseline (short & long windows, robust stats)."""
    __tablename__ = "asset_baselines"

    id = Column(Integer, primary_key=True, index=True)
    asset_ip = Column(String(45), nullable=False, index=True)
    asset_key = Column(String(120), nullable=True, index=True)
    provenance = Column(String(20), nullable=False, default="live", index=True)  # live | pcap
    version = Column(Integer, default=1, nullable=False)
    # INSUFFICIENT_HISTORY | LEARNING | ESTABLISHED | DRIFT_DETECTED | STALE | DISABLED
    status = Column(String(30), default="INSUFFICIENT_HISTORY", nullable=False, index=True)
    short_window_hours = Column(Integer, default=24, nullable=False)
    long_window_days = Column(Integer, default=14, nullable=False)
    min_observations = Column(Integer, default=20, nullable=False)
    observation_count = Column(Integer, default=0, nullable=False)
    unique_peers_count = Column(Integer, default=0, nullable=False)
    short_window_stats_json = Column(JSON, nullable=True)
    long_window_stats_json = Column(JSON, nullable=True)
    common_protocols_json = Column(JSON, nullable=True)
    common_dst_ports_json = Column(JSON, nullable=True)
    frequent_destinations_json = Column(JSON, nullable=True)
    active_hours_json = Column(JSON, nullable=True)
    drift_score = Column(Float, default=0.0, nullable=False)
    drift_summary_json = Column(JSON, nullable=True)
    quarantined_count = Column(Integer, default=0, nullable=False)
    reviewed_by = Column(String(100), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    first_observed = Column(DateTime, default=utcnow, nullable=False)
    last_updated = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index("ix_asset_baselines_ip_prov", "asset_ip", "provenance", unique=True),
    )


class BaselineVersionHistory(Base):
    """Immutable versioned snapshots of AssetBaseline supporting audit and rollback."""
    __tablename__ = "baseline_version_history"

    id = Column(Integer, primary_key=True, index=True)
    baseline_id = Column(Integer, ForeignKey("asset_baselines.id"), nullable=False, index=True)
    asset_ip = Column(String(45), nullable=False, index=True)
    version = Column(Integer, nullable=False)
    status = Column(String(30), nullable=False)
    snapshot_json = Column(JSON, nullable=False)
    change_reason = Column(String(120), nullable=False)
    actor = Column(String(100), nullable=False, default="system")
    created_at = Column(DateTime, default=utcnow, nullable=False, index=True)


class BehaviourDeviation(Base):
    """Structured per-flow behavioural deviation record (never confirms an attack alone)."""
    __tablename__ = "behaviour_deviations"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("traffic_events.id"), nullable=True, index=True)
    flow_id = Column(String(64), nullable=True, index=True)
    session_id = Column(Integer, nullable=True, index=True)
    asset_ip = Column(String(45), nullable=False, index=True)
    baseline_version = Column(Integer, nullable=True)
    baseline_maturity = Column(String(30), nullable=False, default="INSUFFICIENT_HISTORY")
    deviation_type = Column(String(60), nullable=False, index=True)
    observed_value = Column(String(120), nullable=False)
    expected_range = Column(String(120), nullable=False)
    deviation_magnitude = Column(Float, nullable=False, default=0.0)
    sample_count = Column(Integer, nullable=False, default=0)
    evidence_confidence = Column(String(20), nullable=False, default="INSUFFICIENT")  # HIGH | MODERATE | LOW | INSUFFICIENT
    explanation = Column(Text, nullable=False)
    conflicting_evidence = Column(Boolean, default=False, nullable=False)
    data_source = Column(String(20), nullable=False, default="live", index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)


class BaselineQuarantine(Base):
    """Quarantined observations rejected by anti-poisoning guards."""
    __tablename__ = "baseline_quarantine"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("traffic_events.id"), nullable=True, index=True)
    flow_id = Column(String(64), nullable=True, index=True)
    asset_ip = Column(String(45), nullable=False, index=True)
    data_source = Column(String(20), nullable=False, default="live", index=True)
    reason = Column(String(120), nullable=False, index=True)
    decision = Column(String(50), nullable=True)
    risk_score = Column(Integer, nullable=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)


class AlertNotification(Base):
    """Persistent alert notification event emitted after DB commit (never duplicates raw packets)."""
    __tablename__ = "alert_notifications"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=False, index=True)
    event_id = Column(Integer, nullable=True, index=True)
    incident_id = Column(Integer, nullable=True, index=True)
    event_type = Column(String(30), nullable=False, index=True)  # ALERT_CREATED | ALERT_ESCALATED | ALERT_UPDATED | ALERT_STATUS_CHANGED
    severity = Column(String(20), nullable=False, index=True)
    previous_severity = Column(String(20), nullable=True)
    risk_score = Column(Integer, default=0, nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)
    data_source = Column(String(20), nullable=False, default="live", index=True)
    occurrence_count = Column(Integer, default=1, nullable=False)
    dedup_key = Column(String(160), nullable=True, index=True)
    is_live_popup_eligible = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime, default=utcnow, nullable=False, index=True)

    alert = relationship("Alert", back_populates="notifications")

    __table_args__ = (
        Index("ix_alert_notif_created", "created_at"),
        Index("ix_alert_notif_alert_type", "alert_id", "event_type"),
    )


class UserNotificationState(Base):
    """Per-user read/dismiss state kept strictly separate from Alert investigation status."""
    __tablename__ = "user_notification_states"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    notification_id = Column(Integer, ForeignKey("alert_notifications.id"), nullable=False, index=True)
    is_read = Column(Boolean, default=False, nullable=False, index=True)
    read_at = Column(DateTime, nullable=True)
    is_dismissed = Column(Boolean, default=False, nullable=False)
    dismissed_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index("ux_user_notification_state", "user_id", "notification_id", unique=True),
    )


class UserNotificationPreference(Base):
    """Persisted per-user real-time notification preferences."""
    __tablename__ = "user_notification_preferences"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False, index=True)
    min_popup_severity = Column(String(20), default="MEDIUM", nullable=False)
    sound_enabled = Column(Boolean, default=False, nullable=False)
    sound_volume = Column(Float, default=0.5, nullable=False)
    medium_duration_sec = Column(Integer, default=8, nullable=False)
    high_duration_sec = Column(Integer, default=15, nullable=False)
    critical_persistent = Column(Boolean, default=True, nullable=False)
    max_visible_popups = Column(Integer, default=3, nullable=False)
    display_mode = Column(String(20), default="detailed", nullable=False)  # compact | detailed
    browser_notifications_enabled = Column(Boolean, default=False, nullable=False)
    quiet_mode = Column(Boolean, default=False, nullable=False)
    critical_override_quiet = Column(Boolean, default=True, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)
