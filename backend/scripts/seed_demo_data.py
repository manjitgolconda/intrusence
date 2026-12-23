import os
import sys
import random
from datetime import datetime, timedelta, timezone

sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), ".env"))

from backend.db import session as db_session
from backend.db.models import TrafficEvent, Alert, User
from backend.config.settings import get_settings
from backend.services.risk_engine import calculate_risk_score, get_severity_band
from backend.utils.security import hash_password


def seed_data():
    settings = get_settings()
    db_session.init_db(settings.DATABASE_URL)
    db = db_session.SessionLocal()

    # Seed initial users from env vars (or flag must_change_password=True for lab defaults)
    if db.query(User).count() == 0:
        env_admin = os.environ.get("INTRUSENCE_ADMIN_PASSWORD")
        env_analyst = os.environ.get("INTRUSENCE_ANALYST_PASSWORD")
        admin_pw = env_admin or "AdminPassword123!"
        analyst_pw = env_analyst or "AnalystPassword123!"
        db.add_all([
            User(
                username="admin",
                password_hash=hash_password(admin_pw),
                role="admin",
                must_change_password=(env_admin is None),
            ),
            User(
                username="analyst",
                password_hash=hash_password(analyst_pw),
                role="analyst",
                must_change_password=(env_analyst is None),
            ),
        ])
        db.commit()
        if not env_admin or not env_analyst:
            print("WARNING: Initial accounts seeded with default lab passwords (must_change_password=True). Change immediately via /api/auth/change-password or set INTRUSENCE_ADMIN_PASSWORD / INTRUSENCE_ANALYST_PASSWORD.")
        else:
            print("Seeded initial users from environment variables.")

    # Check if already seeded
    if db.query(TrafficEvent).count() > 0:
        print("Database already contains traffic data. Skipping traffic seed.")
        db.close()
        return

    print("Seeding database with lab/synthetic data (CIC-IDS2017 classes)...")
    random.seed(42)

    now = datetime.now(timezone.utc)
    attack_classes = [
        ("DDoS", 9, 80, "TCP", "High-volume distributed denial-of-service flood detected"),
        ("DoS Hulk", 8, 80, "HTTP", "HTTP flood attack targeting web service"),
        ("DoS GoldenEye", 7, 443, "HTTP", "Application-layer DoS traffic anomaly"),
        ("PortScan", 4, 22, "TCP", "Sequential port scanning activity from source host"),
        ("Bot", 7, 8080, "TCP", "Command-and-control beaconing pattern detected"),
        ("FTP-Patator", 5, 21, "FTP", "Repeated FTP brute-force authentication attempts"),
        ("SSH-Patator", 5, 22, "SSH", "Repeated SSH brute-force authentication attempts"),
        ("Infiltration", 10, 443, "TCP", "Suspicious lateral infiltration payload detected"),
        ("Web Attack-Brute Force", 6, 443, "HTTP", "Web login brute-force attempt detected"),
        ("Web Attack-XSS", 5, 80, "HTTP", "Cross-site scripting payload pattern detected"),
        ("Web Attack-SQL Injection", 8, 443, "HTTP", "SQL injection payload pattern in HTTP request"),
    ]

    events = []

    # Generate 180 historical benign events spread across last 24 hours
    for i in range(180):
        minutes_ago = random.randint(1, 23 * 60 + 50)
        timestamp = now - timedelta(minutes=minutes_ago)
        event = TrafficEvent(
            timestamp=timestamp,
            source_ip=f"192.168.1.{random.randint(10, 60)}",
            destination_ip="10.0.0.5",
            source_port=random.randint(1024, 65000),
            destination_port=random.choice([80, 443, 53, 22]),
            protocol=random.choice(["TCP", "UDP", "HTTP"]),
            packet_count=random.randint(5, 45),
            byte_count=random.randint(500, 4500),
            prediction="BENIGN",
            attack_type=None,
            confidence=round(random.uniform(0.85, 0.99), 4),
            risk_score=0,
            severity="LOW",
            data_source=random.choice(["demo", "dataset"]),
            model_version="v1.0",
        )
        events.append(event)

    # Generate 45 historical malicious events spread across last 24 hours (denser in last 8h)
    descriptions_by_event = []
    for i in range(45):
        minutes_ago = random.randint(1, 8 * 60) if i < 30 else random.randint(8 * 60, 23 * 60 + 50)
        timestamp = now - timedelta(minutes=minutes_ago)
        atk_type, atk_sev, dst_port, proto, desc = random.choice(attack_classes)

        conf = round(random.uniform(0.75, 0.99), 4)
        anom = round(random.uniform(0.55, 0.98), 4)
        freq = random.randint(10, 95)
        crit = random.uniform(3.0, 5.0)

        risk_res = calculate_risk_score(
            attack_severity=atk_sev,
            model_confidence=conf,
            anomaly_score=anom,
            attack_frequency=freq,
            asset_criticality=crit,
        )
        score = int(round(risk_res["risk_score"]))
        severity = get_severity_band(score)

        event = TrafficEvent(
            timestamp=timestamp,
            source_ip=f"192.168.1.{random.randint(100, 220)}",
            destination_ip=random.choice(["10.0.0.5", "10.0.0.10", "10.0.0.20"]),
            source_port=random.randint(1024, 65000),
            destination_port=dst_port,
            protocol=proto,
            packet_count=random.randint(250, 5000),
            byte_count=random.randint(15000, 250000),
            prediction="MALICIOUS",
            attack_type=atk_type,
            confidence=conf,
            risk_score=score,
            risk_components=risk_res["components_normalized"],
            severity=severity,
            data_source=random.choice(["demo", "dataset"]),
            model_version="v1.0",
        )
        events.append(event)
        descriptions_by_event.append((event, desc, anom))

    db.add_all(events)
    db.commit()

    # Create Alerts for malicious events meeting the threshold
    statuses = ["NEW", "NEW", "NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
    for event, desc, anom in descriptions_by_event:
        if event.risk_score >= settings.ALERT_THRESHOLD:
            st = random.choice(statuses)
            alert = Alert(
                event_id=event.id,
                timestamp=event.timestamp,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                protocol=event.protocol,
                attack_type=event.attack_type,
                severity=event.severity,
                confidence=event.confidence,
                risk_score=event.risk_score,
                description=f"{desc}. Confidence: {event.confidence * 100:.1f}%, Anomaly: {anom * 100:.1f}/100, Risk: {event.risk_score}/100.",
                status=st,
                occurrence_count=random.randint(1, 5),
                updated_by="analyst" if st in ("INVESTIGATING", "FALSE_POSITIVE") else ("admin" if st == "RESOLVED" else None),
            )
            db.add(alert)

    db.commit()
    db.close()
    print("Database seeded successfully.")


if __name__ == "__main__":
    seed_data()
