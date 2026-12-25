import sqlite3
import json
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cyberguard_history.db"

def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection

def init_db():
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                target TEXT NOT NULL,
                total_items INTEGER NOT NULL DEFAULT 0,
                flagged_items INTEGER NOT NULL DEFAULT 0,
                high_risk INTEGER NOT NULL DEFAULT 0,
                medium_risk INTEGER NOT NULL DEFAULT 0,
                low_risk INTEGER NOT NULL DEFAULT 0,
                overall_risk TEXT NOT NULL DEFAULT 'LOW',
                details TEXT NOT NULL DEFAULT '{}'
            )
        """)
        conn.commit()

def save_scan(scan_type, target, total_items, flagged_items, high_risk,
              medium_risk, low_risk, overall_risk, details=None):
    init_db()
    with _connect() as conn:
        conn.execute("""
            INSERT INTO scan_history
            (scan_type, scanned_at, target, total_items, flagged_items,
             high_risk, medium_risk, low_risk, overall_risk, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            str(scan_type), datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            str(target), int(total_items), int(flagged_items), int(high_risk),
            int(medium_risk), int(low_risk), str(overall_risk),
            json.dumps(details or {})
        ))
        conn.commit()

def get_history(limit=200):
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?",
            (int(limit),)
        ).fetchall()
    return [dict(row) for row in rows]

def clear_history():
    init_db()
    with _connect() as conn:
        conn.execute("DELETE FROM scan_history")
        conn.commit()

def calculate_security_score(login_results, file_results):
    penalties = 0
    if login_results is not None and not login_results.empty:
        penalties += int((login_results["Risk Level"] == "HIGH").sum()) * 18
        penalties += int((login_results["Risk Level"] == "MEDIUM").sum()) * 8
        if "ML Prediction" in login_results.columns:
            penalties += int((login_results["ML Prediction"] == "SUSPICIOUS").sum()) * 5
    if file_results is not None and not file_results.empty:
        penalties += int((file_results["Risk Level"] == "HIGH").sum()) * 12
        penalties += int((file_results["Risk Level"] == "MEDIUM").sum()) * 4
    return max(0, min(100, 100 - penalties))

def explain_ip(row):
    failed = int(row.get("Failed Attempts", 0))
    successful = int(row.get("Successful Attempts", 0))
    risk = str(row.get("Risk Level", "LOW"))
    score = int(row.get("Risk Score", min(failed * 20, 100)))
    prediction = str(row.get("ML Prediction", "Not available"))

    reasons = []
    if failed >= 5:
        reasons.append(f"{failed} failed login attempts were recorded, which crosses the high-activity threshold.")
    elif failed >= 2:
        reasons.append(f"{failed} failed login attempts were recorded and should be monitored.")
    elif failed == 1:
        reasons.append("One failed login attempt was recorded.")
    else:
        reasons.append("No failed login attempts were recorded in this result.")

    if successful:
        reasons.append(f"{successful} successful login attempt(s) were also associated with this IP.")
    if prediction == "SUSPICIOUS":
        reasons.append("The educational machine-learning model classified this activity as suspicious.")
    elif prediction == "NORMAL":
        reasons.append("The educational machine-learning model classified this activity as normal.")

    if risk == "HIGH":
        action = "Review the affected account, verify whether the activity is legitimate, and consider password reset or additional account protection."
    elif risk == "MEDIUM":
        action = "Monitor this IP and review the related account activity for repeated attempts."
    else:
        action = "Continue routine monitoring. No urgent action is indicated by these basic rules."

    return {
        "risk": risk,
        "score": score,
        "prediction": prediction,
        "reasons": reasons,
        "action": action
    }

def explain_file(row):
    risk = str(row.get("Risk Level", "LOW"))
    indicators = str(row.get("Indicators", "None"))
    extension = str(row.get("Extension", "Unknown"))
    reasons = []

    if indicators and indicators.lower() != "none":
        reasons.extend([part.strip() for part in indicators.split(",") if part.strip()])
    else:
        reasons.append("No filename or extension indicators were found by the current rules.")

    if risk == "HIGH":
        action = "Do not open the file until its origin is verified. Scan it with trusted endpoint security software and confirm with the file owner."
    elif risk == "MEDIUM":
        action = "Check whether this file type is expected in this folder and verify its source before opening."
    else:
        action = "No basic filename indicator was found. This does not guarantee that the file is safe."

    return {
        "risk": risk,
        "extension": extension,
        "reasons": reasons,
        "action": action
    }
