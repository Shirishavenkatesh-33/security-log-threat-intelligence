
import os
import hashlib
import ipaddress
from html import escape
import pandas as pd
import numpy as np
import streamlit as st
import plotly.express as px

from dotenv import load_dotenv
from pathlib import Path
from datetime import datetime, timezone

from log_parsers import parse_uploaded_file, normalize_logs
from alert_engine import generate_alerts, severity_summary
from ioc_engine import extract_iocs, ioc_summary
from intelligence_engine import run_intelligence


st.set_page_config(
    page_title="Security log + Threat Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=True)

COLORS = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#EAB308",
    "Low": "#22C55E"
}


# Dashboard styling
st.markdown("""
<style>
.stApp {background: #0F172A; color: #F1F5F9;}
[data-testid="stHeader"] {background: #0F172A;}
[data-testid="stSidebar"] {background: #17152E; border-right: 1px solid #493675;}
.block-container {max-width: 1400px; padding-top: 2rem;}
.stApp h1, .stApp h2, .stApp h3 {color: #C4B5FD;}
.stApp p, .stApp label, [data-testid="stCaptionContainer"] {color: #E2E8F0;}
[data-testid="stFileUploaderDropzone"] {background: #1E293B; border: 1px dashed #8B5CF6;}
.stButton > button, .stDownloadButton > button {background: #7C3AED; color: white; border: 1px solid #A78BFA; border-radius: 8px;}
.stButton > button:disabled {opacity: .5;}
[data-testid="stDataFrame"] {border: 1px solid #493675; border-radius: 8px;}
.metric-card {background: #1E293B; border: 1px solid #493675; border-radius: 10px; padding: 16px; min-height: 100px;}
.metric-label {color: #CBD5E1; font-size: 14px;}
.metric-value {font-size: 30px; font-weight: 650;}
.metric-note {color: #CBD5E1; font-size: 12px;}
</style>
""", unsafe_allow_html=True)


# SESSION MANAGEMENT

defaults = {
    "logs": pd.DataFrame(),
    "alerts": pd.DataFrame(),
    "indicators": pd.DataFrame(),
    "intelligence": pd.DataFrame(),
    "analysis_time": "",
    "threshold": 5,
    "uploader_key": 0,
    "data_source": "No dataset loaded",
    "upload_signature": None,
    "upload_errors": [],
    "dataset_revision": 0
}

for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value


def apply_reputation(alerts, intelligence):
    result = alerts.copy()
    if result.empty:
        return result
    if "Base_Severity" not in result:
        result["Base_Severity"] = result["Severity"]
    result["Severity"] = result["Base_Severity"]
    scores = {}
    def canonical(value):
        try:
            address = ipaddress.ip_address(str(value).strip())
            return str(getattr(address, "ipv4_mapped", None) or address)
        except ValueError:
            return None
    if not intelligence.empty:
        for _, row in intelligence.iterrows():
            if row.get("Provider") != "AbuseIPDB" or row.get("Type") != "IP":
                continue
            score = pd.to_numeric(row.get("Result"), errors="coerce")
            ip = canonical(row.get("Indicator"))
            if ip and pd.notna(score) and 0 <= score <= 100:
                scores[ip] = max(scores.get(ip, 0), score)
    result["AbuseIPDB_Score"] = result["Source_IP"].map(lambda ip: scores.get(canonical(ip)))
    ranks = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    for idx, row in result.iterrows():
        score = row["AbuseIPDB_Score"]
        if pd.notna(score):
            minimum = "High" if score >= 75 else "Medium" if score >= 25 else "Low"
            if ranks[minimum] > ranks.get(row["Severity"], 0):
                result.at[idx, "Severity"] = minimum
    result["Priority"] = result["Severity"].map(ranks)
    return result.sort_values("Priority", ascending=False, kind="stable").reset_index(drop=True)


def analyse_dataset(frame, source):

    frame = normalize_logs(frame)

    alerts = generate_alerts(
        frame,
        st.session_state.threshold
    )

    indicators = extract_iocs(frame)

    st.session_state.logs = frame
    st.session_state.alerts = alerts
    st.session_state.indicators = indicators
    st.session_state.intelligence = pd.DataFrame()

    st.session_state.data_source = source

    st.session_state.analysis_time = datetime.now(
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S UTC")





logs = st.session_state.logs
alerts = st.session_state.alerts
indicators = st.session_state.indicators
intelligence = st.session_state.intelligence


# REUSABLE COMPONENTS

def metric(label, value, color=None, note=""):
    st.markdown(
        f'<div class="metric-card"><div class="metric-label">{escape(str(label))}</div>'
        f'<div class="metric-value" style="color:{color or "#C4B5FD"}">{escape(str(value))}</div>'
        f'<div class="metric-note">{escape(str(note))}</div></div>',
        unsafe_allow_html=True
    )


def table(frame):
    if frame.empty:
        st.info("No records available.")
    else:
        st.dataframe(
            frame,
            use_container_width=True,
            hide_index=True
        )


def searchable(frame, key):

    query = st.text_input(
        "Search records",
        key=key,
        placeholder="Search event, IP, username or description"
    )

    if query and not frame.empty:

        mask = frame.astype(str).apply(
            lambda col: col.str.contains(
                query,
                case=False,
                regex=False,
                na=False
            )
        ).any(axis=1)

        return frame[mask]

    return frame


def download(frame, filename, label):

    if not frame.empty:

        safe = frame.copy()

        for column in safe.columns:
            safe[column] = safe[column].map(
                lambda value: "'" + value
                if isinstance(value, str)
                and value.lstrip().startswith(
                    ("=", "+", "-", "@")
                )
                else value
            )

        st.download_button(
            label,
            safe.to_csv(index=False).encode("utf-8-sig"),
            file_name=filename,
            mime="text/csv",
            key=filename
        )


def severity_table(frame):

    if frame.empty:
        st.info("No matching alerts.")
        return

    if "Severity" in frame.columns:

        styled = frame.style.map(
            lambda value:
                f"color: {COLORS.get(value, 'inherit')};"
                "font-weight: bold;",
            subset=["Severity"]
        )

        st.dataframe(
            styled,
            use_container_width=True,
            hide_index=True
        )

    else:
        table(frame)


def chart_style(fig):
    fig.update_layout(template="plotly_dark", paper_bgcolor="#0F172A", plot_bgcolor="#0F172A", font_color="#E2E8F0", margin=dict(l=20, r=20, t=35, b=20), height=340)
    return fig


def severity_counts():

    if alerts.empty:
        return dict.fromkeys(COLORS, 0)

    return severity_summary(alerts)


# SIDEBAR NAVIGATION

with st.sidebar:

    st.subheader("Security Log Analysis")
    st.caption("Threat Intelligence")

    st.divider()

    page = st.radio(
        "Navigation",
        [
            "Overview Dashboard",
            "Log Analysis",
            "Alert Generation",
            "Threat Detection",
            "IOC Extraction",
            "Threat Intelligence",
            "Reports",
            "Settings",
            "About Project"
        ]
    )

    st.divider()

    st.caption("Analysis status")

    if logs.empty:
        st.caption("○ Awaiting log data")
    else:
        st.caption("● Dataset loaded")

    st.caption(st.session_state.data_source)

    st.caption("Windows Security • Python")


# MAIN HEADER

st.title("Security Log + Threat Intelligence")


# OVERVIEW DASHBOARD

if page == "Overview Dashboard":

    st.subheader("Security Overview")

    counts = severity_counts()

    unique_iocs = (
        len(indicators.drop_duplicates(
            subset=["Type", "Indicator"]
        ))
        if not indicators.empty else 0
    )

    suspicious_ips = (
        alerts.loc[
            alerts["Source_IP"].astype(str).str.strip()
            .ne(""),
            "Source_IP"
        ].nunique()
        if not alerts.empty else 0
    )

    cols = st.columns(4)

    with cols[0]:
        metric("Total Logs", f"{len(logs):,}")

    with cols[1]:
        metric("Total Alerts", f"{len(alerts):,}")

    with cols[2]:
        metric("Unique Indicators", unique_iocs)

    with cols[3]:
        metric(
            "IPs Associated with Alerts",
            suspicious_ips
        )

    st.write("")

    cols = st.columns(4)

    for col, (level, color) in zip(
        cols, COLORS.items()
    ):
        with col:
            metric(level, counts[level], color)

    st.write("")

    left, right = st.columns(2)

    with left:

        st.subheader("Severity Distribution")

        if sum(counts.values()):

            data = pd.DataFrame({
                "Severity": list(counts.keys()),
                "Count": list(counts.values())
            })

            fig = px.pie(
                data,
                names="Severity",
                values="Count",
                hole=0.72,
                color="Severity",
                color_discrete_map=COLORS
            )

            st.plotly_chart(
                chart_style(fig),
                use_container_width=True
            )

        else:
            st.info("No severity results to display.")

    with right:

        st.subheader("Event Activity Timeline")

        if not logs.empty:

            timestamps = pd.to_datetime(
                logs["Timestamp"],
                errors="coerce",
                utc=True
            ).dropna()

            if not timestamps.empty:

                activity = (
                    timestamps.dt.floor("h")
                    .value_counts()
                    .sort_index()
                    .rename_axis("Time")
                    .reset_index(name="Events")
                )

                fig = px.area(
                    activity,
                    x="Time",
                    y="Events",
                    color_discrete_sequence=["#8B5CF6"]
                )

                st.plotly_chart(
                    chart_style(fig),
                    use_container_width=True
                )

            else:
                st.info("No valid timestamps available.")

        else:
            st.info("Upload logs to view activity.")

    st.subheader("Log Source Summary")

    if not logs.empty:

        source_column = (
            "Source_File"
            if "Source_File" in logs.columns
            else "Provider"
        )

        sources = (
            logs[source_column]
            .replace("", "Unknown")
            .value_counts()
            .rename_axis("Source")
            .reset_index(name="Events")
        )

        table(sources)

    st.subheader("Priority Alerts")

    severity_table(alerts.head(10))

    st.caption(
        "Last analysis: "
        + (st.session_state.analysis_time or "Not started")
    )


# LOG ANALYSIS

elif page == "Log Analysis":

    st.subheader("Log Collection & Analysis")

    st.caption(
        "Upload security logs from supported file formats."
    )

    uploaded = st.file_uploader(
        "Upload log files",
        type=[
            "evtx", "csv", "json",
            "jsonl", "xml", "log", "txt"
        ],
        accept_multiple_files=True,
        key=f"upload_{st.session_state.uploader_key}"
    )

    st.caption("Analysis starts automatically when you select new log files.")
    if st.button("Clear Dataset", use_container_width=True):
        for key in ("logs", "alerts", "indicators", "intelligence"):
            st.session_state[key] = pd.DataFrame()
        st.session_state.data_source = "No dataset loaded"
        st.session_state.analysis_time = ""
        st.session_state.upload_signature = None
        st.session_state.upload_errors = []
        st.session_state.dataset_revision += 1
        st.session_state.uploader_key += 1
        st.rerun()

    if uploaded:
        signature = tuple((file.name, hashlib.sha256(file.getbuffer()).hexdigest()) for file in uploaded)
        if signature != st.session_state.upload_signature:
            for key in ("logs", "alerts", "indicators", "intelligence"):
                st.session_state[key] = pd.DataFrame()
            st.session_state.data_source = "No dataset loaded"
            st.session_state.analysis_time = ""
            st.session_state.dataset_revision += 1
            st.session_state.upload_signature = signature
            frames, errors = [], []
            progress = st.progress(0)
            with st.spinner("Analysing security events..."):
                for index, file in enumerate(uploaded):
                    try:
                        file.seek(0)
                        frame = parse_uploaded_file(file)
                        if not frame.empty:
                            frames.append(frame)
                        else:
                            errors.append(f"{file.name}: No events found.")
                    except Exception as exc:
                        errors.append(f"{file.name}: {exc}")
                    progress.progress((index + 1) / len(uploaded))
                if frames:
                    try:
                        combined = pd.concat(frames, ignore_index=True).fillna("")
                        analyse_dataset(combined, f"{len(frames)} uploaded file(s)")
                    except Exception as exc:
                        errors.append(f"Analysis failed: {exc}")
            st.session_state.upload_errors = errors
        logs = st.session_state.logs
        if not logs.empty:
            st.success(f"Analysis completed: {len(logs):,} records.")
        for error in st.session_state.upload_errors:
            st.error(error)

    st.subheader("Parsed Log Records")

    metric("Processed Events", len(logs))

    view = searchable(logs, "log_search")

    table(view)

    download(
        view,
        "extracted_logs.csv",
        "Export Parsed Logs"
    )


# ALERT GENERATION

elif page == "Alert Generation":

    st.subheader("Security Alert Generation")

    st.caption(
        "Generate investigation alerts from the active dataset."
    )

    threshold = st.slider(
        "Repeated failed login threshold",
        min_value=2,
        max_value=30,
        value=st.session_state.threshold
    )

    if st.button(
        "Generate Alerts",
        disabled=logs.empty
    ):

        st.session_state.threshold = threshold

        st.session_state.alerts = generate_alerts(
            logs,
            threshold
        )

        st.session_state.alerts = apply_reputation(st.session_state.alerts, st.session_state.intelligence)
        alerts = st.session_state.alerts

        st.success(
            f"{len(alerts)} alerts generated."
        )

    if not alerts.empty:

        selected = st.multiselect(
            "Severity",
            list(COLORS.keys()),
            default=list(COLORS.keys())
        )

        view = alerts[
            alerts["Severity"].isin(selected)
        ]

        view = searchable(view, "alert_search")

        severity_table(view)

        download(
            view,
            "generated_alerts.csv",
            "Export Alerts"
        )

    else:
        st.info("No generated alerts available.")


# THREAT DETECTION

elif page == "Threat Detection":

    st.subheader("Threat Detection & Investigation")

    counts = severity_counts()

    cols = st.columns(4)

    for col, (level, color) in zip(
        cols, COLORS.items()
    ):
        with col:
            metric(level, counts[level], color)

    st.write("")

    if not alerts.empty:

        distribution = (
            alerts["Threat"]
            .value_counts()
            .rename_axis("Threat")
            .reset_index(name="Count")
        )

        fig = px.bar(
            distribution,
            x="Count",
            y="Threat",
            orientation="h",
            color_discrete_sequence=["#8B5CF6"]
        )

        st.plotly_chart(
            chart_style(fig),
            use_container_width=True
        )

        view = searchable(alerts, "threat_search")

        severity_table(view)

    else:
        st.info("No rule matches available.")

    st.subheader("Detection Rules")

    table(pd.DataFrame([
        ["Failed authentication", "Low"],
        ["Repeated failed logins within 5 minutes", "Medium / High"],
        ["Successful login after repeated failures", "High"],
        ["Account lockout", "Medium"],
        ["New account creation", "Medium"],
        ["Privilege escalation pattern", "High"],
        ["Print Spooler registry change", "High"],
        ["Unsigned suspicious DLL", "Critical"],
        ["Payload module registration", "High"],
        ["Malware-related keyword", "High"]
    ], columns=["Detection Rule", "Severity"]))

    st.caption(
        "Rule matches require investigation and "
        "do not independently confirm an attack."
    )


# IOC EXTRACTION

elif page == "IOC Extraction":

    st.subheader("Indicators of Compromise")

    summary = (
        ioc_summary(indicators)
        if not indicators.empty
        else dict.fromkeys(
            ["IP", "Domain", "URL",
             "MD5", "SHA1", "SHA256"], 0
        )
    )

    cols = st.columns(3)

    for index, (name, count) in enumerate(
        summary.items()
    ):
        with cols[index % 3]:
            metric(name, count)
            st.write("")

    if not indicators.empty:

        types = st.multiselect(
            "Indicator type",
            list(summary.keys()),
            default=list(summary.keys())
        )

        view = indicators[
            indicators["Type"].isin(types)
        ]

        view = searchable(view, "ioc_search")

        table(view)

        if not view.empty:

            selected = st.selectbox(
                "Select indicator to copy",
                view["Indicator"].unique()
            )

            st.text(selected)

        download(
            view,
            "indicators.csv",
            "Export Indicators"
        )

    else:
        st.info("No indicators extracted.")


# THREAT INTELLIGENCE

elif page == "Threat Intelligence":

    st.subheader("External Threat Intelligence")

    left, right = st.columns(2)

    with left:

        metric(
            "AlienVault OTX",
            "Configured" if os.getenv("OTX_API_KEY")
            else "Not set"
        )

        use_otx = st.checkbox(
            "Enable AlienVault OTX",
            value=True
        )

    with right:

        metric(
            "AbuseIPDB",
            "Configured" if os.getenv("ABUSEIPDB_API_KEY")
            else "Not set"
        )

        use_abuse = st.checkbox(
            "Enable AbuseIPDB",
            value=True
        )

    limit = st.slider(
        "Maximum unique indicators",
        1, 30, 10
    )

    consent = st.checkbox(
        "I authorize sending selected indicators "
        "to the enabled external providers.",
        key=f"consent_{st.session_state.dataset_revision}"
    )

    if st.button(
        "Run Intelligence Lookup",
        disabled=(
            indicators.empty
            or not consent
            or not (use_otx or use_abuse)
        )
    ):

        progress = st.progress(0)

        with st.spinner("Checking external intelligence..."):

            st.session_state.intelligence = run_intelligence(
                indicators,
                use_otx=use_otx,
                use_abuseipdb=use_abuse,
                limit=limit,
                progress_callback=progress.progress
            )

        intelligence = st.session_state.intelligence
        st.session_state.alerts = apply_reputation(st.session_state.alerts, intelligence)
        st.success("Alert severity updated using available IP reputation scores.")

    st.subheader("Intelligence Results")

    table(intelligence)

    download(
        intelligence,
        "intelligence_results.csv",
        "Export Intelligence Results"
    )

    st.caption(
        "Reputation scores and intelligence matches "
        "are supporting evidence, not final verdicts."
    )


# REPORTS

elif page == "Reports":

    st.subheader("Security Analysis Reports")
    if logs.empty:
        st.info("Upload a log file to generate a report.")
        st.stop()

    counts = severity_counts()

    report = pd.DataFrame([
        ["Generated At", datetime.now(
            timezone.utc
        ).isoformat()],
        ["Data Source", st.session_state.data_source],
        ["Total Logs", len(logs)],
        ["Total Alerts", len(alerts)],
        ["Critical", counts["Critical"]],
        ["High", counts["High"]],
        ["Medium", counts["Medium"]],
        ["Low", counts["Low"]],
        ["IOC Records", len(indicators)],
        ["Intelligence Results", len(intelligence)]
    ], columns=["Metric", "Value"])

    table(report)

    download(
        report,
        "analysis_summary.csv",
        "Download Analysis Summary"
    )

    download(
        logs,
        "report_logs.csv",
        "Download Parsed Logs"
    )

    download(
        alerts,
        "report_alerts.csv",
        "Download Threat Alerts"
    )

    download(
        indicators,
        "report_indicators.csv",
        "Download IOC Report"
    )

    download(
        intelligence,
        "report_intelligence.csv",
        "Download Intelligence Report"
    )

    st.subheader("Investigation Notes")
    notes = st.text_area("Enter investigation findings and recommended follow-up", key=f"notes_{st.session_state.dataset_revision}")
    notes_frame = pd.DataFrame([{"Investigation_Notes": notes}]) if notes.strip() else pd.DataFrame()
    download(notes_frame, "investigation_notes.csv", "Download Investigation Notes")

    final = pd.concat(
        [
            report.assign(Section="Summary"),
            alerts.assign(Section="Threat Alerts"),
            indicators.assign(Section="Indicators"),
            intelligence.assign(Section="Intelligence"),
            notes_frame.assign(Section="Investigation Notes")
        ],
        ignore_index=True
    ).fillna("")

    download(
        final,
        "final_threat_report.csv",
        "Download Final Threat Report"
    )


# SETTINGS

elif page == "Settings":

    st.subheader("Platform Settings")

    threshold = st.number_input(
        "Default failed login threshold",
        min_value=2,
        max_value=100,
        value=st.session_state.threshold
    )

    if st.button("Save Settings"):

        st.session_state.threshold = int(threshold)

        if not logs.empty:
            st.session_state.alerts = generate_alerts(
                logs,
                int(threshold)
            )

            st.session_state.alerts = apply_reputation(st.session_state.alerts, st.session_state.intelligence)

        st.success("Session settings updated.")

    st.subheader("API Configuration")

    st.write(
        "AlienVault OTX:",
        "Configured" if os.getenv("OTX_API_KEY")
        else "Not configured"
    )

    st.write(
        "AbuseIPDB:",
        "Configured" if os.getenv("ABUSEIPDB_API_KEY")
        else "Not configured"
    )

    st.caption(
        "API credentials are managed through "
        "environment variables."
    )


# ABOUT PROJECT

elif page == "About Project":

    st.subheader("Project Overview")

    st.write(
        "Security Log and Threat Intelligence "
        "is a cybersecurity investigation platform designed "
        "to analyse security event logs, identify suspicious "
        "activities, extract indicators and integrate "
        "external threat intelligence."
    )

    st.subheader("System Architecture")

    st.markdown("""
    **Log Collection → Log Parsing → Data Normalization →
    Threat Detection → Alert Generation → IOC Extraction →
    Threat Intelligence → Report Generation**
    """)

    st.subheader("Technologies Used")

    st.write(
        "Python • Pandas • NumPy • Streamlit • Plotly • "
        "Windows EVTX • AlienVault OTX • AbuseIPDB"
    )

    st.subheader("Analysis Scope")

    st.write(
        "The platform primarily supports Windows event logs "
        "and extensible structured log formats. Analysis is "
        "performed only on newly uploaded datasets. "
        "Continuous background monitoring is not enabled."
    )

st.divider()

st.caption("Security Log + Threat Intelligence | Final Year Project")
