import streamlit as st
import pandas as pd
from modules.analyzer import analyze_logs
from modules.agent import investigate_security
from modules.ml_model import predict_activity, predict_network_traffic
from modules.file_scanner import scan_folder
from modules.security_intel import (
    init_db, save_scan, get_history, clear_history,
    calculate_security_score, explain_ip, explain_file
)
from modules.pdf_report import build_security_pdf
from modules.assembly_runner import run_assembly

st.set_page_config(
    page_title="CyberGuard AI",
    page_icon="CG",
    layout="wide",
    initial_sidebar_state="expanded"
)

init_db()

defaults = {
    "scan_results": pd.DataFrame(),
    "files_analyzed": 0,
    "agent_report": None,
    "assembly_verification": None,
    "total_log_entries": 0,
    "successful_logins": 0,
    "command_response": None,
    "file_scan_results": pd.DataFrame(),
    "file_scan_summary": None,
    "last_log_target": "No file uploaded",
    "last_file_target": "No folder scanned",
    "network_scan_results": pd.DataFrame(),
    "network_scan_summary": None
}

for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: Inter, sans-serif;
}

.stApp {
    background: #101318;
    color: #E6EAF0;
}

header[data-testid="stHeader"] {
    background: #101318;
}

[data-testid="stSidebar"] {
    background: #151A21;
    border-right: 1px solid #2A333F;
}

.brand {
    font-size: 23px;
    font-weight: 800;
    color: #F1F4F8;
    padding: 10px 5px 4px;
}

.brand span {
    color: #D94B55;
}

.brand-sub {
    color: #788493;
    font-size: 10px;
    letter-spacing: 2px;
    margin: 0 5px 32px;
}

.nav-label {
    color: #788493;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1.5px;
    padding: 5px;
}

.stRadio label {
    color: #AAB4C1 !important;
    font-size: 13px !important;
    padding: 8px;
    border-radius: 5px;
}

.stRadio label:hover {
    background: #202832;
}

.topbar {
    background: #151A21;
    border: 1px solid #2A333F;
    border-radius: 7px;
    padding: 13px 18px;
    margin-bottom: 26px;
    color: #AAB4C1;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 1px;
}

.page-title {
    font-size: 27px;
    font-weight: 700;
    color: #F1F4F8;
    margin-bottom: 5px;
}

.page-subtitle {
    font-size: 12px;
    color: #8994A3;
    margin-bottom: 25px;
}

.section-title {
    font-size: 15px;
    font-weight: 600;
    color: #E6EAF0;
    margin-bottom: 14px;
}

.metric-card {
    background: #1B222C;
    border: 1px solid #2A333F;
    border-radius: 7px;
    padding: 17px;
    min-height: 105px;
}

.metric-label {
    color: #929EAD;
    font-size: 10px;
    font-weight: 600;
    letter-spacing: .5px;
}

.metric-value {
    color: #F1F4F8;
    font-size: 27px;
    font-weight: 700;
    margin-top: 10px;
}

.metric-note {
    color: #788493;
    font-size: 10px;
    margin-top: 3px;
}

.info-text {
    color: #929EAD;
    font-size: 12px;
    line-height: 1.7;
}

.stButton > button {
    background: #D94B55;
    color: white;
    border: 1px solid #D94B55;
    border-radius: 5px;
    font-weight: 600;
    font-size: 12px;
}

.stButton > button:hover {
    background: #B83A45;
    color: white;
    border-color: #B83A45;
}

.stDownloadButton > button {
    background: #26313E;
    color: #E6EAF0;
    border: 1px solid #3A4654;
    border-radius: 5px;
    font-size: 12px;
}

.stTextInput input,
.stNumberInput input {
    background: #151A21;
    color: #E6EAF0;
    border: 1px solid #35404D;
}

[data-testid="stFileUploader"] {
    background: #151A21;
    border: 1px dashed #465365;
    border-radius: 7px;
    padding: 10px;
}

hr {
    border-color: #2A333F;
}

footer {
    visibility: hidden;
}
</style>
""", unsafe_allow_html=True)


def page_header(title, subtitle):
    st.markdown(
        f'<div class="page-title">{title}</div>'
        f'<div class="page-subtitle">{subtitle}</div>',
        unsafe_allow_html=True
    )


def panel_title(title):
    st.markdown(
        f'<div class="section-title">{title}</div>',
        unsafe_allow_html=True
    )


def show_metric(label, value, note):
    st.markdown(
        f'<div class="metric-card">'
        f'<div class="metric-label">{label}</div>'
        f'<div class="metric-value">{value}</div>'
        f'<div class="metric-note">{note}</div>'
        f'</div>',
        unsafe_allow_html=True
    )


def risk_counts(df):
    if df is None or df.empty:
        return {"HIGH": 0, "MEDIUM": 0, "LOW": 0}

    return {
        level: int((df["Risk Level"] == level).sum())
        for level in ["HIGH", "MEDIUM", "LOW"]
    }


def run_folder_scan(path):
    df, summary = scan_folder(path, max_files=1000)

    st.session_state.file_scan_results = df
    st.session_state.file_scan_summary = summary
    st.session_state.last_file_target = summary["folder"]

    counts = risk_counts(df)

    overall = (
        "HIGH" if counts["HIGH"]
        else "MEDIUM" if counts["MEDIUM"]
        else "LOW"
    )

    save_scan(
        "Folder",
        summary["folder"],
        summary["total_scanned"],
        summary["flagged_files"],
        counts["HIGH"],
        counts["MEDIUM"],
        counts["LOW"],
        overall,
        {
            "skipped": summary["skipped"],
            "limit_reached": summary["limit_reached"]
        }
    )

    return df, summary


def current_score():
    return calculate_security_score(
        st.session_state.scan_results,
        st.session_state.file_scan_results
    )


def create_pdf():
    return build_security_pdf(
        login_results=st.session_state.scan_results,
        file_results=st.session_state.file_scan_results,
        agent_report=st.session_state.agent_report,
        assembly_verification=st.session_state.assembly_verification,
        history=get_history(30),
        security_score=current_score(),
        network_results=st.session_state.network_scan_results
    )


with st.sidebar:
    st.markdown(
        '<div class="brand">CYBER<span>GUARD</span></div>'
        '<div class="brand-sub">SECURITY INTELLIGENCE PLATFORM</div>'
        '<div class="nav-label">MAIN MENU</div>',
        unsafe_allow_html=True
    )

    page = st.radio(
        "Navigation",
        [
            "Dashboard",
            "Command Center",
            "Security Scanner",
            "Threat Intelligence",
            "Reports"
        ],
        label_visibility="collapsed"
    )

    st.markdown("---")

    st.markdown(
        '<div class="info-text">'
        '<b style="color:#E6EAF0">SYSTEM STATUS</b><br><br>'
        '<span style="color:#39B980">●</span> Application Online<br>'
        '<span style="color:#39B980">●</span> Log Analyzer Ready<br>'
        '<span style="color:#39B980">●</span> ML Model Ready<br>'
        '<span style="color:#39B980">●</span> Network AI Ready<br>'
        '<span style="color:#39B980">●</span> File Scanner Ready<br>'
        '<span style="color:#39B980">●</span> 8086 Module Ready<br>'
        '<span style="color:#39B980">●</span> History Database Ready'
        '</div>',
        unsafe_allow_html=True
    )


st.markdown(
    '<div class="topbar">CYBERGUARD &nbsp; / &nbsp; '
    'SECURITY OPERATIONS CENTER '
    '<span style="float:right;color:#39B980">● SYSTEM OPERATIONAL</span>'
    '</div>',
    unsafe_allow_html=True
)


if page == "Dashboard":

    page_header(
        "Security Dashboard",
        "Live overview of login activity, network traffic, file findings and saved scan history."
    )

    login = st.session_state.scan_results
    files = st.session_state.file_scan_results
    network = st.session_state.network_scan_results

    lc = risk_counts(login)
    fc = risk_counts(files)

    hist = get_history(200)

    network_summary = st.session_state.network_scan_summary

    cols = st.columns(5)

    metrics = [
        ("LOG SCANS", st.session_state.files_analyzed, "Log files analyzed this session"),
        ("SUSPICIOUS IPs", len(login), "IPs with failed attempts"),
        ("HIGH RISK IPs", lc["HIGH"], "Login findings"),
        ("FILES SCANNED", st.session_state.file_scan_summary.get("total_scanned", 0) if st.session_state.file_scan_summary else 0, "Latest folder scan"),
        ("SAVED SCANS", len(hist), "Persistent scan history")
    ]

    for col, item in zip(cols, metrics):
        with col:
            show_metric(*item)

    st.write("")

    score = current_score()

    panel_title("Overall Security Score")

    a, b = st.columns([1, 3])

    with a:
        show_metric("SECURITY SCORE", f"{score}/100", "Rule-based project indicator")

    with b:
        st.progress(score / 100)

        st.caption(
            "This score is an educational summary of the latest login and file findings, not a certified security rating."
        )

        if st.session_state.agent_report:
            st.write("**Login risk:**", st.session_state.agent_report["risk"])
            st.write(st.session_state.agent_report["recommendation"])
        else:
            st.info("Upload and analyze a security log to generate the agent assessment.")

    st.write("")

    left, right = st.columns(2)

    with left:
        panel_title("Login Risk Distribution")

        if not login.empty:
            st.bar_chart(pd.Series(lc), color="#D94B55")
        else:
            st.info("No login scan data available.")

    with right:
        panel_title("File Risk Distribution")

        if not files.empty:
            st.bar_chart(pd.Series(fc), color="#4D8DFF")
        else:
            st.info("No folder scan data available.")

    st.divider()

    panel_title("Network Traffic AI Overview")

    if network_summary:
        cols = st.columns(4)

        for col, item in zip(cols, [
            ("NETWORK RECORDS", network_summary["total"], "Flows analyzed"),
            ("BENIGN", network_summary["benign"], "Normal predictions"),
            ("ATTACKS DETECTED", network_summary["flagged"], "Non-benign predictions"),
            ("HIGH RISK", network_summary["high"], "Attack predictions")
        ]):
            with col:
                show_metric(*item)

        if not network.empty:
            panel_title("Network Attack Distribution")
            st.bar_chart(network["Predicted Attack"].value_counts())

            panel_title("Latest Network Predictions")
            st.dataframe(
                network.head(20),
                width="stretch",
                hide_index=True
            )
    else:
        st.info("No network traffic analysis available. Run the Network Traffic AI Scanner.")

    st.write("")

    panel_title("Recent Persistent Scan History")

    if hist:
        hist_df = pd.DataFrame(hist)

        st.dataframe(
            hist_df[
                [
                    "scanned_at",
                    "scan_type",
                    "target",
                    "total_items",
                    "flagged_items",
                    "overall_risk"
                ]
            ].head(10),
            width="stretch",
            hide_index=True
        )
    else:
        st.info("No saved scans yet. Run a log, network or folder scan.")

    panel_title("Latest Login Findings")

    if not login.empty:
        st.dataframe(login, width="stretch", hide_index=True)
    else:
        st.info("No login findings.")

    panel_title("Latest File Findings")

    if not files.empty:
        flagged = files[files["Risk Level"] != "LOW"]

        st.dataframe(
            flagged if not flagged.empty else files.head(20),
            width="stretch",
            hide_index=True
        )
    else:
        st.info("No file scan findings.")

    panel_title("8086 Assembly Verification")

    verification = st.session_state.assembly_verification

    if verification:
        if verification["status"] == "PASSED":
            st.success(
                "PASSED — Python and 8086 emulator outputs match."
            )
        else:
            st.error(
                "FAILED — Python and 8086 emulator outputs do not match."
            )

        v1, v2, v3 = st.columns(3)

        with v1:
            show_metric(
                "PYTHON SCORE",
                verification["expected_score"],
                verification["expected_risk"]
            )

        with v2:
            show_metric(
                "8086 SCORE",
                verification["assembly_score"],
                verification["assembly_risk"]
            )

        with v3:
            show_metric(
                "FAILED ATTEMPTS",
                verification["attempts"],
                verification.get("engine", "8086 Emulator")
            )

        st.caption(
            f"Verified IP: {verification['ip']}"
        )
    else:
        st.info(
            "Run automatic 8086 verification from the Security Scanner page."
        )


elif page == "Command Center":

    page_header(
        "Command Center",
        "Run supported commands using CyberGuard's built-in tools."
    )

    st.markdown(
        '<div class="info-text">Examples: help, status, show history, '
        'show login findings, show file findings, scan folder.</div>',
        unsafe_allow_html=True
    )

    with st.form("command_form"):

        command = st.text_input(
            "Enter command",
            placeholder="Example: show history"
        )

        folder_path = st.text_input(
            "Folder path (only for folder scan)",
            placeholder=r"C:\Users\YourName\Downloads"
        )

        submitted = st.form_submit_button(
            "Execute Command",
            width="stretch"
        )

    if submitted:

        cmd = command.lower().strip()

        if not cmd:
            st.warning("Enter a command first.")

        elif "help" in cmd:
            st.session_state.command_response = (
                "Commands: help | status | show history | "
                "show login findings | show file findings | scan folder "
                "(enter a folder path)."
            )

        elif "history" in cmd:
            h = get_history(20)

            st.session_state.command_response = (
                pd.DataFrame(h).to_string(index=False)
                if h else "No saved scan history."
            )

        elif "scan" in cmd and "folder" in cmd:

            if not folder_path.strip():
                st.session_state.command_response = (
                    "Folder path is required. Enter a full folder path and run again."
                )

            else:
                try:
                    df, summary = run_folder_scan(folder_path.strip())

                    st.session_state.command_response = (
                        f"Folder scan complete. Files: {summary['total_scanned']}, "
                        f"flagged: {summary['flagged_files']}, "
                        f"high: {summary['high_risk']}, "
                        f"skipped: {summary['skipped']}."
                    )

                except Exception as error:
                    st.session_state.command_response = f"Folder scan error: {error}"

        elif "status" in cmd or "security" in cmd:

            st.session_state.command_response = (
                f"Security score: {current_score()}/100. "
                f"Login risk: "
                f"{st.session_state.agent_report['risk'] if st.session_state.agent_report else 'Not assessed yet'}."
            )

        elif "login" in cmd:

            st.session_state.command_response = (
                st.session_state.scan_results.to_string(index=False)
                if not st.session_state.scan_results.empty
                else "No login findings yet."
            )

        elif "file" in cmd:

            st.session_state.command_response = (
                st.session_state.file_scan_results.to_string(index=False)
                if not st.session_state.file_scan_results.empty
                else "No file findings yet."
            )

        else:
            st.session_state.command_response = (
                "Command not recognized. Type help to see supported commands."
            )

    if st.session_state.command_response:
        st.divider()
        panel_title("Command Response")
        st.code(st.session_state.command_response)

    st.caption(
        "The command interpreter uses predefined rules, not a generative AI model. "
        "Folder scanning is read-only and limited to the path entered."
    )


elif page == "Security Scanner":

    page_header(
        "Security Scanner",
        "Analyze login logs, network traffic, selected folders and verify the 8086 calculation."
    )

    panel_title("Security Log Analysis")

    st.caption("Required CSV columns: timestamp, username, ip, status.")

    uploaded = st.file_uploader(
        "Upload security log CSV",
        type=["csv"],
        key="login_upload"
    )

    if uploaded and st.button(
        "Analyze Security Logs",
        width="stretch"
    ):

        try:
            uploaded.seek(0)

            raw = pd.read_csv(uploaded)

            raw.columns = raw.columns.astype(str).str.strip()

            required = ["timestamp", "username", "ip", "status"]

            missing = [col for col in required if col not in raw.columns]

            if missing:
                raise ValueError("Missing columns: " + ", ".join(missing))

            if raw.empty:
                raise ValueError("The uploaded CSV is empty.")

            raw["status"] = raw["status"].astype(str).str.strip().str.lower()

            total = len(raw)

            successful = int((raw["status"] == "success").sum())

            uploaded.seek(0)

            results = analyze_logs(uploaded)

            success_by_ip = (
                raw[raw["status"] == "success"]
                .groupby("ip")
                .size()
            )

            if not results.empty:

                results["Successful Attempts"] = (
                    results["IP Address"]
                    .map(success_by_ip)
                    .fillna(0)
                    .astype(int)
                )

                results["ML Prediction"] = results.apply(
                    lambda row: predict_activity(
                        int(row["Failed Attempts"]),
                        int(row["Successful Attempts"])
                    ),
                    axis=1
                )

            report = investigate_security(results)

            st.session_state.scan_results = results
            st.session_state.agent_report = report
            st.session_state.files_analyzed += 1
            st.session_state.total_log_entries = total
            st.session_state.successful_logins = successful
            st.session_state.last_log_target = uploaded.name
            st.session_state.assembly_verification = None

            counts = risk_counts(results)

            save_scan(
                "Login",
                uploaded.name,
                total,
                len(results),
                counts["HIGH"],
                counts["MEDIUM"],
                counts["LOW"],
                report["risk"],
                {"successful_logins": successful}
            )

            st.success("Log analysis completed and saved to persistent scan history.")

        except Exception as error:
            st.error(f"Analysis error: {error}")

    results = st.session_state.scan_results

    if st.session_state.agent_report:

        st.divider()

        panel_title("Analysis Summary")

        c = risk_counts(results)

        metrics = st.columns(5)

        for col, item in zip(metrics, [
            ("LOG ENTRIES", st.session_state.total_log_entries, "Rows analyzed"),
            ("SUCCESSFUL", st.session_state.successful_logins, "Successful logins"),
            ("HIGH RISK", c["HIGH"], "High risk IPs"),
            ("MEDIUM RISK", c["MEDIUM"], "Medium risk IPs"),
            ("LOW RISK", c["LOW"], "Low risk IPs")
        ]):
            with col:
                show_metric(*item)

        panel_title("Suspicious IP Details")

        if not results.empty:

            st.dataframe(
                results,
                width="stretch",
                hide_index=True
            )

            for _, row in results.iterrows():

                details = explain_ip(row)

                with st.expander(
                    f"{row['IP Address']} — {details['risk']} risk"
                ):

                    st.write(f"**Risk score:** {details['score']}/100")
                    st.write(f"**ML prediction:** {details['prediction']}")
                    st.write("**Why it was flagged:**")

                    for reason in details["reasons"]:
                        st.write(f"- {reason}")

                    st.info(details["action"])

        else:
            st.success("No failed login attempts were found.")

        panel_title("Login Activity Classification")

        if not results.empty:

            st.dataframe(
                results[
                    [
                        "IP Address",
                        "Failed Attempts",
                        "Successful Attempts",
                        "ML Prediction"
                    ]
                ],
                width="stretch",
                hide_index=True
            )

        else:
            st.info("No IP rows to classify.")

        panel_title("AI Agent Investigation")

        st.write(st.session_state.agent_report["recommendation"])

        for step in st.session_state.agent_report["steps"]:

            with st.expander(step["step"]):
                st.write(step["details"])

        st.divider()

        panel_title("8086 Assembly Verification")

        st.caption(
            "Select an IP and run the 16-bit 8086 emulator. "
            "The emulator calculates the risk score automatically and compares it with Python."
        )

        if not results.empty:

            selected_ip = st.selectbox(
                "Choose IP for assembly verification",
                results["IP Address"].astype(str).tolist(),
                key="assembly_selected_ip"
            )

            row = results[
                results["IP Address"].astype(str) == selected_ip
            ].iloc[0]

            attempts = int(row["Failed Attempts"])
            expected_score = int(row["Risk Score"])
            expected_risk = str(row["Risk Level"])

            st.write(f"**Selected IP:** {selected_ip}")
            st.write(f"**Failed attempts:** {attempts}")
            st.write(f"**Python expected score:** {expected_score}/100")
            st.write(f"**Python expected risk:** {expected_risk}")

            if st.button(
                "Run Automatic 8086 Verification",
                width="stretch",
                key="run_automatic_assembly"
            ):

                try:
                    assembly_result = run_assembly(attempts)

                    assembly_score = int(assembly_result["score"])
                    assembly_risk = str(assembly_result["risk_level"])

                    passed = (
                        assembly_score == expected_score
                        and assembly_risk == expected_risk
                    )

                    st.session_state.assembly_verification = {
                        "status": "PASSED" if passed else "FAILED",
                        "ip": selected_ip,
                        "attempts": attempts,
                        "expected_score": expected_score,
                        "assembly_score": assembly_score,
                        "expected_risk": expected_risk,
                        "assembly_risk": assembly_risk,
                        "engine": assembly_result.get(
                            "engine",
                            "8086 Emulator"
                        )
                    }

                    st.rerun()

                except Exception as error:
                    st.error(
                        f"8086 Assembly execution error: {error}"
                    )

            verification = st.session_state.assembly_verification

            if verification and verification["ip"] == selected_ip:

                st.divider()

                if verification["status"] == "PASSED":
                    st.success(
                        "PASSED — Python and 8086 emulator outputs match."
                    )
                else:
                    st.error(
                        "FAILED — Python and 8086 emulator outputs do not match."
                    )

                col1, col2, col3 = st.columns(3)

                with col1:
                    show_metric(
                        "PYTHON SCORE",
                        verification["expected_score"],
                        verification["expected_risk"]
                    )

                with col2:
                    show_metric(
                        "8086 SCORE",
                        verification["assembly_score"],
                        verification["assembly_risk"]
                    )

                with col3:
                    show_metric(
                        "FAILED ATTEMPTS",
                        verification["attempts"],
                        "Input to Assembly"
                    )

                st.caption(
                    f"Execution engine: {verification['engine']}"
                )

        else:
            st.info(
                "No suspicious IP rows are available for Assembly verification."
            )

    st.divider()

    panel_title("Network Traffic AI Scanner")

    st.caption(
        "Uses the trained CIC-IDS2017 Random Forest model to classify network traffic."
    )

    st.caption(
        "Supported classes: BENIGN, DDoS, FTP-Patator and SSH-Patator. "
        "Maximum 10,000 rows per scan."
    )

    network_file = st.file_uploader(
        "Upload CIC-IDS2017 Network CSV",
        type=["csv"],
        key="network_upload"
    )

    if network_file and st.button(
        "Analyze Network Traffic",
        width="stretch",
        key="analyze_network"
    ):

        try:

            network_file.seek(0)

            network_data = pd.read_csv(
                network_file,
                encoding="latin1",
                low_memory=False
            )

            network_data.columns = (
                network_data.columns.astype(str).str.strip()
            )

            if network_data.empty:
                raise ValueError("Uploaded CSV is empty.")

            original_rows = len(network_data)

            if original_rows > 10000:

                network_data = network_data.sample(
                    n=10000,
                    random_state=42
                )

            network_results = predict_network_traffic(network_data)

            st.session_state.network_scan_results = network_results

            attack_counts = network_results[
                "Predicted Attack"
            ].value_counts()

            benign_count = int(
                attack_counts.get("BENIGN", 0)
            )

            flagged_count = len(network_results) - benign_count

            high_count = sum(
                int(attack_counts.get(label, 0))
                for label in [
                    "DDoS",
                    "FTP-Patator",
                    "SSH-Patator"
                ]
            )

            overall = "HIGH" if high_count else "LOW"

            st.session_state.network_scan_summary = {
                "total": len(network_results),
                "flagged": flagged_count,
                "benign": benign_count,
                "high": high_count,
                "original_rows": original_rows
            }

            save_scan(
                "Network Traffic",
                network_file.name,
                len(network_results),
                flagged_count,
                high_count,
                0,
                benign_count,
                overall,
                {
                    "model": "CIC-IDS2017 Random Forest",
                    "sampled": original_rows > 10000
                }
            )

            st.success(
                "Network traffic analysis completed successfully."
            )

        except Exception as error:
            st.error(f"Network analysis error: {error}")

    network_results = st.session_state.network_scan_results
    network_summary = st.session_state.network_scan_summary

    if network_summary:

        st.write("")

        cols = st.columns(4)

        for col, item in zip(cols, [
            ("RECORDS ANALYZED", network_summary["total"], "Network flows"),
            ("BENIGN", network_summary["benign"], "Normal predictions"),
            ("ATTACKS DETECTED", network_summary["flagged"], "Non-benign predictions"),
            ("HIGH RISK", network_summary["high"], "Attack predictions")
        ]):
            with col:
                show_metric(*item)

        if network_summary["original_rows"] > 10000:

            st.warning(
                "Only 10,000 randomly selected records were analyzed "
                "from the uploaded file."
            )

        panel_title("Network Attack Distribution")

        attack_distribution = network_results[
            "Predicted Attack"
        ].value_counts()

        st.bar_chart(attack_distribution)

        panel_title("Network Traffic Predictions")

        st.dataframe(
            network_results,
            width="stretch",
            hide_index=True
        )

        st.download_button(
            "Download Network Analysis CSV",
            network_results.to_csv(index=False).encode("utf-8"),
            "cyberguard_network_predictions.csv",
            "text/csv"
        )

    st.divider()

    panel_title("Folder File Scanner")

    st.caption(
        "This scanner checks filenames, extensions and metadata only. "
        "It does not open, execute, delete or modify files. "
        "A flagged file is not proof of malware."
    )

    with st.form("folder_scan_form"):

        folder = st.text_input(
            "Folder path",
            placeholder=r"C:\Users\YourName\Downloads"
        )

        scan = st.form_submit_button(
            "Scan Selected Folder",
            width="stretch"
        )

    if scan:

        if not folder.strip():
            st.warning("Enter a folder path.")

        else:

            try:

                df, summary = run_folder_scan(folder.strip())

                st.success(
                    f"Folder scan completed. {summary['total_scanned']} files inspected."
                )

            except Exception as error:
                st.error(f"File scan error: {error}")

    file_df = st.session_state.file_scan_results
    summary = st.session_state.file_scan_summary

    if summary:

        c = risk_counts(file_df)

        cols = st.columns(4)

        for col, item in zip(cols, [
            ("SCANNED", summary["total_scanned"], "Files inspected"),
            ("FLAGGED", summary["flagged_files"], "Needs review"),
            ("HIGH RISK", c["HIGH"], "Multiple indicators"),
            ("SKIPPED", summary["skipped"], "Could not inspect")
        ]):
            with col:
                show_metric(*item)

        if summary.get("limit_reached"):
            st.warning("The 1,000-file safety limit was reached.")

        if not file_df.empty:

            st.dataframe(
                file_df,
                width="stretch",
                hide_index=True
            )

            flagged = file_df[
                file_df["Risk Level"] != "LOW"
            ]

            panel_title("File Threat Explanations")

            if flagged.empty:
                st.success("No files were flagged by the current rules.")

            for _, row in flagged.iterrows():

                details = explain_file(row)

                with st.expander(
                    f"{row['File Name']} — {details['risk']} risk"
                ):

                    st.write(f"**Extension:** {details['extension']}")
                    st.write("**Indicators:**")

                    for reason in details["reasons"]:
                        st.write(f"- {reason}")

                    st.info(details["action"])

            st.download_button(
                "Download Complete File CSV",
                file_df.to_csv(index=False).encode("utf-8"),
                "cyberguard_file_scan.csv",
                "text/csv"
            )


elif page == "Threat Intelligence":

    page_header(
        "Threat Intelligence",
        "Review saved scans, compare activity and inspect threat patterns."
    )

    history = get_history(500)

    if history:

        hist_df = pd.DataFrame(history)

        total_scans = len(hist_df)
        flagged_total = int(hist_df["flagged_items"].sum())
        high_total = int(hist_df["high_risk"].sum())

        cols = st.columns(3)

        with cols[0]:
            show_metric(
                "SAVED SCANS",
                total_scans,
                "Stored in local SQLite database"
            )

        with cols[1]:
            show_metric(
                "FLAGGED ITEMS",
                flagged_total,
                "Across saved scans"
            )

        with cols[2]:
            show_metric(
                "HIGH RISK ITEMS",
                high_total,
                "Across saved scans"
            )

        st.write("")

        panel_title("Scan Activity by Type")

        type_counts = hist_df["scan_type"].value_counts()

        st.bar_chart(type_counts)

        panel_title("Saved Scan History")

        st.dataframe(
            hist_df[
                [
                    "id",
                    "scanned_at",
                    "scan_type",
                    "target",
                    "total_items",
                    "flagged_items",
                    "high_risk",
                    "medium_risk",
                    "low_risk",
                    "overall_risk"
                ]
            ],
            width="stretch",
            hide_index=True
        )

        st.download_button(
            "Download Scan History CSV",
            hist_df.to_csv(index=False).encode("utf-8"),
            "cyberguard_scan_history.csv",
            "text/csv"
        )

        with st.expander("Clear saved scan history"):

            st.warning(
                "This permanently clears the local CyberGuard scan-history database."
            )

            confirm = st.checkbox(
                "I understand that saved scan history will be deleted."
            )

            if st.button(
                "Clear Scan History",
                disabled=not confirm
            ):

                clear_history()

                st.success("Scan history cleared.")

                st.rerun()

    else:
        st.info(
            "No persistent scan history exists yet. Run a login, network or folder scan first."
        )


elif page == "Reports":

    page_header(
        "Security Reports",
        "Download complete security reports and individual data exports."
    )

    login = st.session_state.scan_results
    files = st.session_state.file_scan_results
    network = st.session_state.network_scan_results

    history = get_history(200)
    score = current_score()

    cols = st.columns(4)

    for col, item in zip(cols, [
        ("SECURITY SCORE", f"{score}/100", "Latest combined indicator"),
        ("LOGIN FINDINGS", len(login), "Suspicious IP rows"),
        ("FILE FINDINGS", len(files), "Scanned file rows"),
        ("SAVED SCANS", len(history), "Persistent records")
    ]):
        with col:
            show_metric(*item)

    st.write("")

    panel_title("Complete PDF Security Report")

    st.caption(
        "Includes login findings, network AI predictions, file scan findings, "
        "agent recommendation, 8086 verification and recent saved scan history."
    )

    st.download_button(
        "Generate & Download PDF Report",
        create_pdf(),
        "CyberGuard_Security_Report.pdf",
        "application/pdf",
        width="stretch"
    )

    st.divider()

    panel_title("Login Security Report")

    if not login.empty:

        st.dataframe(
            login,
            width="stretch",
            hide_index=True
        )

        st.download_button(
            "Download Login Findings CSV",
            login.to_csv(index=False).encode("utf-8"),
            "cyberguard_login_findings.csv",
            "text/csv"
        )

    else:
        st.info("No login findings available.")

    panel_title("Network Traffic AI Report")

    if not network.empty:

        st.dataframe(
            network,
            width="stretch",
            hide_index=True
        )

        st.download_button(
            "Download Network Predictions CSV",
            network.to_csv(index=False).encode("utf-8"),
            "cyberguard_network_predictions.csv",
            "text/csv"
        )

    else:
        st.info("No network traffic findings available.")

    panel_title("File Security Report")

    if not files.empty:

        st.dataframe(
            files,
            width="stretch",
            hide_index=True
        )

        st.download_button(
            "Download File Findings CSV",
            files.to_csv(index=False).encode("utf-8"),
            "cyberguard_file_findings.csv",
            "text/csv"
        )

    else:
        st.info("No file findings available.")

    panel_title("8086 Verification Report")

    if st.session_state.assembly_verification:

        verification_df = pd.DataFrame(
            [st.session_state.assembly_verification]
        )

        st.dataframe(
            verification_df,
            width="stretch",
            hide_index=True
        )

        st.download_button(
            "Download 8086 Verification CSV",
            verification_df.to_csv(index=False).encode("utf-8"),
            "cyberguard_8086_verification.csv",
            "text/csv"
        )

    else:
        st.info(
            "No 8086 verification has been recorded in this session."
        )

    if history:

        panel_title("Saved History Export")

        st.download_button(
            "Download All Saved History CSV",
            pd.DataFrame(history).to_csv(index=False).encode("utf-8"),
            "cyberguard_history.csv",
            "text/csv"
        )


st.markdown(
    '<div style="text-align:center;color:#66717F;font-size:10px;'
    'padding:28px 0;border-top:1px solid #252D37;margin-top:30px">'
    'CYBERGUARD AI | SECURITY OPERATIONS CENTER</div>',
    unsafe_allow_html=True
)

st.markdown("""
<style>
.stTextInput input,
.stNumberInput input,
.stTextArea textarea,
div[data-baseweb="input"] input {
    background-color: #151A21 !important;
    color: #E6EAF0 !important;
    -webkit-text-fill-color: #E6EAF0 !important;
    border: 1px solid #35404D !important;
}

.stTextInput input::placeholder,
.stNumberInput input::placeholder,
.stTextArea textarea::placeholder {
    color: #8E99A8 !important;
    -webkit-text-fill-color: #8E99A8 !important;
}

div[data-baseweb="select"] > div {
    background-color: #151A21 !important;
    border: 1px solid #35404D !important;
}

div[data-baseweb="select"] * {
    color: #E6EAF0 !important;
}

[role="option"] {
    background-color: #1B222C !important;
    color: #E6EAF0 !important;
}

[data-testid="stFileUploader"] {
    background-color: #151A21 !important;
    border: 1px dashed #465365 !important;
}

[data-testid="stFileUploader"] section {
    background-color: #151A21 !important;
    border: 1px solid #35404D !important;
}

[data-testid="stFileUploader"] section,
[data-testid="stFileUploader"] section * {
    color: #E6EAF0 !important;
}

[data-testid="stFileUploader"] button {
    background-color: #D94B55 !important;
    color: #FFFFFF !important;
}

.stButton button {
    color: #FFFFFF !important;
}

.stDownloadButton button {
    color: #E6EAF0 !important;
}

[data-testid="stDataFrame"] {
    color: #E6EAF0 !important;
}
</style>
""", unsafe_allow_html=True)