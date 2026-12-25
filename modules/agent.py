
def investigate_security(results):

    investigation = []

    investigation.append({
        "step": "Log Analysis",
        "status": "Completed",
        "details": "Security logs successfully analyzed."
    })

    investigation.append({
        "step": "Suspicious Activity Detection",
        "status": "Completed",
        "details": "Failed login attempts checked."
    })

    ml_suspicious = 0

    if not results.empty and "ML Prediction" in results.columns:
        ml_suspicious = len(
            results[results["ML Prediction"] == "SUSPICIOUS"]
        )

        investigation.append({
            "step": "Machine Learning Analysis",
            "status": "Completed",
            "details": (
                f"ML model identified {ml_suspicious} "
                "suspicious IP address(es)."
            )
        })

    if results.empty:
        return {
            "risk": "LOW",
            "recommendation": "No failed login attempts found.",
            "steps": investigation
        }

    high_risks = results[
        results["Risk Level"] == "HIGH"
    ]

    medium_risks = results[
        results["Risk Level"] == "MEDIUM"
    ]

    if not high_risks.empty:
        risk = "HIGH"
        recommendation = (
            "High-risk login activity detected. "
            "Investigate suspicious IP addresses, "
            "review affected accounts and consider changing passwords."
        )

    elif not medium_risks.empty:
        risk = "MEDIUM"
        recommendation = (
            "Moderate login risk detected. "
            "Monitor suspicious login activity "
            "and review affected accounts."
        )

    else:
        risk = "LOW"
        recommendation = (
            "No significant login threat detected. "
            "Continue regular security monitoring."
        )

    if ml_suspicious > 0:
        recommendation += (
            f" Machine Learning also identified "
            f"{ml_suspicious} suspicious IP address(es)."
        )

    investigation.append({
        "step": "Risk Assessment",
        "status": "Completed",
        "details": f"{risk} risk identified."
    })

    investigation.append({
        "step": "Security Recommendation",
        "status": "Completed",
        "details": recommendation
    })

    return {
        "risk": risk,
        "recommendation": recommendation,
        "steps": investigation
    }
