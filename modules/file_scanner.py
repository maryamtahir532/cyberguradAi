
from pathlib import Path
from datetime import datetime
import os
import pandas as pd

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs",
    ".js", ".scr", ".msi", ".dll", ".hta", ".jar"
}

def scan_folder(folder_path, max_files=1000):
    folder = Path(folder_path).expanduser().resolve()

    if not folder.exists():
        raise ValueError("The selected folder does not exist.")

    if not folder.is_dir():
        raise ValueError("The selected path is not a folder.")

    results = []
    scanned = 0
    skipped = 0
    limit_reached = False

    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs[:] = [
            name for name in dirs
            if not (Path(root) / name).is_symlink()
        ]

        for name in files:
            file_path = Path(root) / name

            if file_path.is_symlink():
                skipped += 1
                continue

            if scanned >= max_files:
                limit_reached = True
                break

            try:
                file_stat = file_path.stat()
                extension = file_path.suffix.lower()
                indicators = []

                if extension in SUSPICIOUS_EXTENSIONS:
                    indicators.append(
                        "Executable or script file type"
                    )

                if name.startswith("."):
                    indicators.append("Hidden-style filename")

                parts = name.lower().split(".")
                if len(parts) >= 3:
                    if f".{parts[-1]}" in SUSPICIOUS_EXTENSIONS:
                        indicators.append("Double file extension")

                if len(indicators) >= 2:
                    risk = "HIGH"
                elif len(indicators) == 1:
                    risk = "MEDIUM"
                else:
                    risk = "LOW"

                results.append({
                    "File Name": name,
                    "File Path": str(file_path),
                    "Extension": extension or "No extension",
                    "Size (KB)": round(file_stat.st_size / 1024, 2),
                    "Indicators": ", ".join(indicators) if indicators else "None",
                    "Risk Level": risk
                })

                scanned += 1

            except (PermissionError, OSError):
                skipped += 1

        if limit_reached:
            break

    df = pd.DataFrame(results)

    summary = {
        "total_scanned": scanned,
        "flagged_files": (
            len(df[df["Risk Level"] != "LOW"]) if not df.empty else 0
        ),
        "high_risk": (
            len(df[df["Risk Level"] == "HIGH"]) if not df.empty else 0
        ),
        "medium_risk": (
            len(df[df["Risk Level"] == "MEDIUM"]) if not df.empty else 0
        ),
        "low_risk": (
            len(df[df["Risk Level"] == "LOW"]) if not df.empty else 0
        ),
        "skipped": skipped,
        "limit_reached": limit_reached,
        "folder": str(folder),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    return df, summary
