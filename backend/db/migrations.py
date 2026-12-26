"""
Safe, non-destructive SQLite/PostgreSQL schema migrations.

Adds new columns to existing tables when upgrading an existing ainids.db so user
accounts, historical events, and alerts are preserved without dropping tables.
"""

from __future__ import annotations

import logging

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

logger = logging.getLogger("ainids.db.migrations")

# (table_name, column_name, sql_type_default)
COLUMN_MIGRATIONS: list[tuple[str, str, str]] = [
    ("users", "is_active", "BOOLEAN NOT NULL DEFAULT 1"),
    ("users", "must_change_password", "BOOLEAN NOT NULL DEFAULT 0"),
    ("monitoring_sessions", "interface_name", "VARCHAR(255)"),
    ("monitoring_sessions", "started_by", "VARCHAR(100)"),
    ("monitoring_sessions", "dropped_packets", "INTEGER DEFAULT 0"),
    ("network_flows", "features_json", "JSON"),
    ("network_flows", "preprocessing_status", "JSON"),
    ("network_flows", "inference_latency_ms", "FLOAT"),
    ("network_flows", "model_version", "VARCHAR(50)"),
    ("traffic_events", "flow_id", "VARCHAR(64)"),
    ("traffic_events", "decision", "VARCHAR(40)"),
    ("traffic_events", "anomaly_score", "FLOAT"),
    ("traffic_events", "benign_probability", "FLOAT"),
    ("traffic_events", "highest_attack_class", "VARCHAR(60)"),
    ("traffic_events", "highest_attack_probability", "FLOAT"),
    ("traffic_events", "if_raw_score", "FLOAT"),
    ("traffic_events", "if_score_samples", "FLOAT"),
    ("traffic_events", "rf_probabilities", "JSON"),
    ("traffic_events", "decision_reason", "VARCHAR(120)"),
    ("traffic_events", "contextual_assessment", "JSON"),
    ("traffic_events", "behaviour_category", "VARCHAR(60)"),
    ("traffic_events", "enrichment_status", "VARCHAR(20) DEFAULT 'NOT_REQUESTED'"),
    ("traffic_events", "enriched_decision", "VARCHAR(50)"),
    ("traffic_events", "evidence_strength", "VARCHAR(20)"),
    ("traffic_events", "inference_latency_ms", "FLOAT"),
    ("traffic_events", "is_anomaly", "BOOLEAN DEFAULT 0"),
    ("traffic_events", "explanation", "JSON"),
    ("traffic_events", "incident_id", "INTEGER"),
    ("analyst_feedback", "verified_attack_category", "VARCHAR(60)"),
    ("alerts", "incident_id", "INTEGER"),
    ("alerts", "first_seen", "DATETIME"),
    ("alerts", "source_port", "INTEGER"),
    ("alerts", "destination_port", "INTEGER"),
    ("alerts", "data_source", "VARCHAR(20)"),
    ("alerts", "original_decision", "VARCHAR(40)"),
    ("alerts", "effective_decision", "VARCHAR(50)"),
    ("alerts", "enrichment_status", "VARCHAR(20)"),
    ("alerts", "previous_severity", "VARCHAR(20)"),
    ("alerts", "acknowledged_at", "DATETIME"),
    ("alerts", "acknowledged_by", "VARCHAR(100)"),
    ("alerts", "resolved_at", "DATETIME"),
    ("alerts", "resolved_by", "VARCHAR(100)"),
    ("alerts", "notes", "TEXT"),
    ("alerts", "anomaly_score", "FLOAT"),
    ("alerts", "risk_components", "JSON"),
    ("alerts", "explanation", "JSON"),
    ("alert_audit_log", "actor", "VARCHAR(100)"),
    ("alert_audit_log", "note", "TEXT"),
    ("reports", "report_type", "VARCHAR(50)"),
]


INDEX_MIGRATIONS: list[tuple[str, str, str]] = [
    ("traffic_events", "ix_traffic_src_pred_ts", "source_ip, prediction, timestamp"),
    ("traffic_events", "ix_traffic_src_ts", "data_source, timestamp"),
    ("network_flows", "ix_flows_src_end", "data_source, ended_at"),
    ("alerts", "ix_alerts_status_sev_ts", "status, severity, timestamp"),
    ("alerts", "ix_alerts_data_source", "data_source"),
    ("alert_notifications", "ix_alert_notif_created", "created_at"),
    ("alert_notifications", "ix_alert_notif_alert_type", "alert_id, event_type"),
]


def run_migrations(engine: Engine) -> int:
    """Apply additive column and index migrations safely. Returns number of changes applied."""
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    applied = 0

    with engine.begin() as conn:
        for table, col, col_def in COLUMN_MIGRATIONS:
            if table not in existing_tables:
                continue
            cols = {c["name"] for c in inspector.get_columns(table)}
            if col not in cols:
                logger.info("Migration: adding %s.%s (%s)", table, col, col_def)
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}"))
                applied += 1

        for table, idx_name, cols_expr in INDEX_MIGRATIONS:
            if table not in existing_tables:
                continue
            existing_idxs = {i["name"] for i in inspector.get_indexes(table)}
            if idx_name not in existing_idxs:
                logger.info("Migration: creating index %s on %s(%s)", idx_name, table, cols_expr)
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS {idx_name} ON {table} ({cols_expr})"))
                applied += 1

    if applied:
        logger.info("Database migrations complete: %d change(s) applied.", applied)
    return applied
