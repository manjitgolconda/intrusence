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
    ("traffic_events", "if_raw_score", "FLOAT"),
    ("traffic_events", "rf_probabilities", "JSON"),
    ("traffic_events", "inference_latency_ms", "FLOAT"),
    ("traffic_events", "is_anomaly", "BOOLEAN DEFAULT 0"),
    ("traffic_events", "explanation", "JSON"),
    ("traffic_events", "incident_id", "INTEGER"),
    ("alerts", "incident_id", "INTEGER"),
    ("alerts", "anomaly_score", "FLOAT"),
    ("alerts", "risk_components", "JSON"),
    ("alerts", "explanation", "JSON"),
    ("reports", "report_type", "VARCHAR(50)"),
]


def run_migrations(engine: Engine) -> int:
    """Apply additive column migrations safely. Returns number of columns added."""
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

    if applied:
        logger.info("Database migrations complete: %d column(s) added.", applied)
    return applied
