
import os
import hashlib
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


# LIQUID GLASS DESIGN

st.markdown("""
<style>

.stApp {
    background:
        radial-gradient(
            ellipse at 85% 10%,
            #29164b 0%,
            transparent 38%
        ),
        radial-gradient(
            ellipse at 10% 90%,
            #1b1236 0%,
            transparent 40%
        ),
        #080810;
    color: #F8FAFC;
}

[data-testid="stHeader"] {
    background: transparent;
}

[data-testid="stSidebar"] {
    background: rgba(17, 17, 29, 0.85);
    backdrop-filter: blur(24px);
    border-right: 1px solid rgba(167,139,250,0.18);
}

[data-testid="stSidebar"] label {
    color: #EDE9FE;
}

.block-container {
    max-width: 1600px;
    padding-top: 2rem;
    padding-bottom: 3rem;
    animation: appear 0.45s ease;
}

@keyframes appear {
    from {
        opacity: 0;
        transform: translateY(8px);
    }
    to {
        opacity: 1;
        transform: translateY(0);
    }
}

h1, h2, h3 {
    color: #F8FAFC;
    letter-spacing: -0.035em;
}

p, label {
    color: #D4D4D8;
}

.glass-header {
    background: linear-gradient(
        120deg,
        rgba(139,92,246,0.18),
        rgba(255,255,255,0.035)
    );
    border: 1px solid rgba(167,139,250,0.25);
    border-radius: 24px;
    padding: 28px;
    margin-bottom: 25px;
    backdrop-filter: blur(24px);
    box-shadow: 0 15px 45px rgba(0,0,0,0.25);
}

.glass-header h1 {
    font-size: 32px;
    margin: 0;
}

.glass-header p {
    color: #A1A1AA;
    margin-top: 10px;
}

.glass-card {
    background: linear-gradient(
        145deg,
        rgba(255,255,255,0.075),
        rgba(139,92,246,0.035)
    );
    border: 1px solid rgba(167,139,250,0.2);
    border-radius: 20px;
    padding: 22px;
    min-height: 130px;
    backdrop-filter: blur(20px);
    box-shadow: 0 8px 30px rgba(0,0,0,0.2);
    transition: all 0.3s ease;
}

.glass-card:hover {
    transform: translateY(-4px);
    border-color: #8B5CF6;
    box-shadow: 0 10px 35px rgba(139,92,246,0.15);
}

.metric-label {
    font-size: 13px;
    color: #A1A1AA;
    letter-spacing: 0.5px;
}

.metric-value {
    font-size: 35px;
    font-weight: 700;
    margin-top: 10px;
}

.metric-note {
    font-size: 12px;
    color: #A1A1AA;
    margin-top: 5px;
}

.stButton > button,
.stDownloadButton > button {
    background: linear-gradient(
        135deg, #7C3AED, #8B5CF6
    );
    color: white;
    border: 1px solid rgba(196,181,253,0.3);
    border-radius: 12px;
    padding: 10px 20px;
    transition: all 0.25s ease;
}

.stButton > button:hover,
.stDownloadButton > button:hover {
    background: #9333EA;
    color: white;
    transform: translateY(-2px);
    box-shadow: 0 5px 22px rgba(139,92,246,0.3);
}

[data-testid="stFileUploaderDropzone"] {
    background: rgba(139,92,246,0.06);
    border: 1px dashed #8B5CF6;
    border-radius: 18px;
    padding: 25px;
}

[data-testid="stDataFrame"] {
    border: 1px solid rgba(167,139,250,0.18);
    border-radius: 14px;
    overflow: hidden;
}

[data-testid="stVerticalBlockBorderWrapper"] {
    border-radius: 20px;
}

hr {
    border-color: rgba(167,139,250,0.15);
}

footer {
    visibility: hidden;
}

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

def metric(label, value, color="#C4B5FD", note=""):

    st.markdown(
        f"""
        <div class="glass-card">
            <div class="metric-label">{label}</div>
            <div class="metric-value"
                 style="color:{color}">{value}</div>
            <div class="metric-note">{note}</div>
        </div>
        """,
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
                f"color: {COLORS.get(value, '#FFFFFF')};"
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

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color="#EDE9FE",
        margin=dict(l=20, r=20, t=35, b=20),
        height=340
    )

    return fig


def severity_counts():

    if alerts.empty:
        return dict.fromkeys(COLORS, 0)

    return severity_summary(alerts)


# SIDEBAR NAVIGATION

with st.sidebar:

    st.markdown("## 🛡️ CYBER WATCH")
    st.caption("Threat Intelligence Platform")

    st.divider()

    page = st.radio(
        "WORKSPACE",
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

    st.caption("ANALYSIS STATUS")

    if logs.empty:
        st.caption("○ Awaiting log data")
    else:
        st.caption("● Dataset loaded")

    st.caption(st.session_state.data_source)

    st.caption("Windows Security • Python")


# MAIN HEADER

st.markdown("""
<div class="glass-header">
    <h1> Security Log + Threat Intelligence</h1>
    <p>Log Analysis & Security Investigation Platform</p>
</div>
""", unsafe_allow_html=True)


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
        ["Repeated failed logins", "High"],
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

    final = pd.concat(
        [
            report.assign(Section="Summary"),
            alerts.assign(Section="Threat Alerts"),
            indicators.assign(Section="Indicators"),
            intelligence.assign(Section="Intelligence")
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
        "Real-Time Cyber Threat Intelligence and Log Analysis "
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

st.caption(
    "CYBER WATCH | Cyber Threat Intelligence & Log Analysis"
)
