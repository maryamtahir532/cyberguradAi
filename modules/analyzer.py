
import pandas as pd

def analyze_logs(file):
    df = pd.read_csv(file)

    required_columns = ["timestamp", "username", "ip", "status"]

    for column in required_columns:
        if column not in df.columns:
            raise ValueError(f"Missing column: {column}")

    df["status"] = df["status"].astype(str).str.strip().str.lower()

    failed = df[df["status"] == "failed"]

    results = []

    for ip, group in failed.groupby("ip"):
        attempts = len(group)

        risk_score = min(attempts * 20, 100)

        if risk_score >= 60:
            risk = "HIGH"
        elif risk_score >= 30:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        results.append({
            "IP Address": ip,
            "Failed Attempts": attempts,
            "Risk Score": risk_score,
            "Risk Level": risk
        })

    return pd.DataFrame(results)
