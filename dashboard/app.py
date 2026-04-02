"""CyberSentinel — Security Operations Dashboard"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import uuid
import time
from datetime import datetime, timezone

import streamlit as st

from models.schemas import Alert
from pipeline.graph import run_pipeline
from rag.ingest import run_ingestion

st.set_page_config(
    page_title="CyberSentinel",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ── CSS — high-contrast light theme ──────────────────────────────────────────
st.markdown("""
<style>
/* Force white background everywhere */
html, body,
[data-testid="stAppViewContainer"],
[data-testid="stMain"],
section.main > div { background: #f6f8fa !important; }

[data-testid="stHeader"]  { background: #ffffff !important; border-bottom: 1px solid #d0d7de; }
[data-testid="stSidebar"] { background: #ffffff !important; }

/* Hide Streamlit chrome */
#MainMenu, footer, [data-testid="stToolbar"] { visibility: hidden; }

/* All text defaults */
html, body, p, div, span, label, li { color: #1f2328 !important; }

/* Nav bar */
.cs-nav {
    background: #ffffff;
    border: 1px solid #d0d7de;
    border-radius: 10px;
    padding: 16px 22px;
    margin-bottom: 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
}
.cs-logo { font-size: 1.4rem; font-weight: 800; color: #1f2328 !important; letter-spacing: -0.5px; }
.cs-logo span { color: #0969da !important; }
.cs-sub { font-size: 0.78rem; color: #57606a !important; margin-top: 2px; }

/* Severity badges */
.badge {
    display: inline-block;
    padding: 3px 12px;
    border-radius: 20px;
    font-size: 0.75rem;
    font-weight: 700;
    letter-spacing: 0.2px;
}
.badge-critical { background: #ffebe9; color: #cf222e !important; border: 1px solid #ff818266; }
.badge-high     { background: #fff8c5; color: #9a6700 !important; border: 1px solid #d4a72c66; }
.badge-medium   { background: #dafbe1; color: #116329 !important; border: 1px solid #4ac26b66; }
.badge-low      { background: #f6f8fa; color: #57606a !important; border: 1px solid #d0d7de; }

/* Cards */
.cs-card {
    background: #ffffff;
    border: 1px solid #d0d7de;
    border-radius: 10px;
    padding: 18px 20px;
    margin-bottom: 12px;
}
.cs-card-title {
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    color: #57606a !important;
    margin-bottom: 8px;
}

/* Stat cards */
.stat-card {
    background: #ffffff;
    border: 1px solid #d0d7de;
    border-radius: 10px;
    padding: 16px;
    text-align: center;
}
.stat-val { font-size: 1.8rem; font-weight: 800; color: #1f2328 !important; }
.stat-lbl { font-size: 0.72rem; color: #57606a !important; margin-top: 2px; }

/* Reasoning steps */
.step-card {
    background: #f6f8fa;
    border: 1px solid #d0d7de;
    border-left: 4px solid #0969da;
    border-radius: 6px;
    padding: 12px 16px;
    margin-bottom: 10px;
}
.step-title { font-size: 0.8rem; font-weight: 700; color: #0969da !important; margin-bottom: 5px; }
.step-body  { font-size: 0.85rem; color: #1f2328 !important; line-height: 1.6; }

/* Playbook steps */
.pb-step {
    display: flex;
    gap: 12px;
    align-items: flex-start;
    padding: 10px 0;
    border-bottom: 1px solid #d0d7de;
    font-size: 0.85rem;
    color: #1f2328 !important;
    line-height: 1.5;
}
.pb-num {
    min-width: 24px; height: 24px;
    border-radius: 50%;
    background: #0969da;
    color: #ffffff !important;
    font-size: 0.72rem; font-weight: 700;
    display: flex; align-items: center; justify-content: center;
    flex-shrink: 0; margin-top: 1px;
}

/* Alert history rows */
.alert-row {
    background: #ffffff;
    border: 1px solid #d0d7de;
    border-radius: 8px;
    padding: 10px 14px;
    margin-bottom: 8px;
}
.alert-row-active { border-color: #0969da !important; background: #ddf4ff !important; }
.alert-id   { font-size: 0.8rem; font-weight: 700; color: #1f2328 !important; font-family: monospace; }
.alert-meta { font-size: 0.72rem; color: #57606a !important; margin-top: 3px; }

/* Chunk cards */
.chunk-card {
    background: #f6f8fa;
    border: 1px solid #d0d7de;
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 8px;
}
.chunk-id   { font-size: 0.8rem; font-weight: 700; color: #0969da !important; font-family: monospace; }
.chunk-src  { font-size: 0.72rem; color: #57606a !important; }
.chunk-body { font-size: 0.83rem; color: #1f2328 !important; margin-top: 6px; line-height: 1.5; }

/* Recommendation box */
.rec-box {
    background: #ddf4ff;
    border: 1px solid #54aeff66;
    border-radius: 8px;
    padding: 14px 18px;
    font-size: 0.88rem;
    color: #0550ae !important;
    line-height: 1.6;
}

/* Divider */
.cs-hr { border: none; border-top: 1px solid #d0d7de; margin: 18px 0; }

/* Override Streamlit widget backgrounds */
[data-testid="stTextArea"] textarea {
    background: #ffffff !important;
    color: #1f2328 !important;
    border: 1px solid #d0d7de !important;
    border-radius: 8px !important;
    font-size: 0.9rem !important;
}
[data-testid="stTextInput"] input {
    background: #ffffff !important;
    color: #1f2328 !important;
    border: 1px solid #d0d7de !important;
}
/* Tab labels */
[data-testid="stTabs"] button { color: #1f2328 !important; font-weight: 600; }
[data-testid="stTabs"] button[aria-selected="true"] { color: #0969da !important; border-bottom-color: #0969da !important; }
/* Metric labels */
[data-testid="stMetricLabel"] { color: #57606a !important; }
[data-testid="stMetricValue"] { color: #1f2328 !important; }
</style>
""", unsafe_allow_html=True)

# ── Session state ─────────────────────────────────────────────────────────────
for _k, _v in [
    ("alerts", []),
    ("selected_idx", None),
    ("ingested", False),
    ("alert_input", ""),
    ("pending_clear", False),
]:
    if _k not in st.session_state:
        st.session_state[_k] = _v

# ── Constants ─────────────────────────────────────────────────────────────────
SAMPLES = [
    ("SQL Injection",       "WAF detected 500+ SQL injection attempts against /login from IP 192.168.1.45. Payloads include UNION SELECT and DROP TABLE. Database errors visible in responses."),
    ("Ransomware C2",       "EDR detected cmd.exe spawning powershell.exe with base64 payload, rapid file encryption (.locked), and DNS queries to randomized subdomains every 30s."),
    ("Privilege Escalation","User 'jsmith' ran sudo su - at 02:34 AM from WS-042. No prior sudo history. Followed by /etc/passwd modification and new user 'svc_backup' creation."),
    ("Phishing Campaign",   "47 employees received email from spoofed CEO with link to credential harvesting page mimicking corporate SSO portal."),
    ("Lateral Movement",    "WS-101 authenticated to 12 servers using NTLM hashes within 3 minutes at 3 AM. Source account is domain admin."),
]

SEV_BADGE = {
    "Critical": '<span class="badge badge-critical">&#9679; Critical</span>',
    "High":     '<span class="badge badge-high">&#9679; High</span>',
    "Medium":   '<span class="badge badge-medium">&#9679; Medium</span>',
    "Low":      '<span class="badge badge-low">&#9679; Low</span>',
}
SEV_COLOR = {"Critical": "#cf222e", "High": "#9a6700", "Medium": "#116329", "Low": "#57606a"}

# ── KB init ───────────────────────────────────────────────────────────────────
if not st.session_state.ingested:
    with st.spinner("Loading threat intelligence knowledge base..."):
        try:
            run_ingestion()
        except Exception:
            pass
        st.session_state.ingested = True

# ── Nav ───────────────────────────────────────────────────────────────────────
st.markdown(f"""
<div class="cs-nav">
  <div>
    <div class="cs-logo">Cyber<span>Sentinel</span></div>
    <div class="cs-sub">AI Security Operations &nbsp;·&nbsp; {datetime.now(timezone.utc).strftime('%d %b %Y, %H:%M UTC')}</div>
  </div>
  <div class="cs-sub">model: <strong>{os.getenv('OLLAMA_MODEL', 'llama3')}</strong></div>
</div>
""", unsafe_allow_html=True)

# ── Clear after submit ────────────────────────────────────────────────────────
if st.session_state.pending_clear:
    st.session_state.alert_input = ""
    st.session_state.pending_clear = False

# ── Input form ────────────────────────────────────────────────────────────────
with st.container():
    c1, c2 = st.columns([5, 1])
    with c1:
        alert_text = st.text_area(
            "alert_input_area",
            value=st.session_state.alert_input,
            placeholder="Paste a raw alert, log line, or threat description here...",
            height=100,
            label_visibility="collapsed",
        )
    with c2:
        st.markdown("<div style='height:6px'></div>", unsafe_allow_html=True)
        source = st.text_input("source_input", value="manual",
                               label_visibility="collapsed", placeholder="Source")
        analyze_btn = st.button("Analyze →", type="primary",
                                use_container_width=True,
                                disabled=not alert_text.strip())

    # Sample buttons
    s_cols = st.columns(len(SAMPLES))
    for i, (name, text) in enumerate(SAMPLES):
        with s_cols[i]:
            if st.button(name, key=f"sample_{i}", use_container_width=True):
                st.session_state.alert_input = text
                st.rerun()

# ── Run pipeline ──────────────────────────────────────────────────────────────
if analyze_btn and alert_text.strip():
    aid = f"ALERT-{uuid.uuid4().hex[:8].upper()}"
    alert_obj = Alert(alert_id=aid, raw_text=alert_text, source=source)
    with st.spinner(f"Running pipeline for {aid}..."):
        t0 = time.time()
        try:
            output = run_pipeline(alert_obj)
            elapsed = round(time.time() - t0, 1)
            st.session_state.alerts.insert(0, {"output": output, "elapsed": elapsed})
            st.session_state.selected_idx = 0
            st.session_state.pending_clear = True
            st.rerun()
        except Exception as e:
            st.error(f"Pipeline error: {e}")

st.markdown('<hr class="cs-hr">', unsafe_allow_html=True)

# ── Empty state ───────────────────────────────────────────────────────────────
if not st.session_state.alerts:
    st.markdown("""
    <div style="text-align:center; padding:60px 0;">
        <div style="font-size:3rem; margin-bottom:14px;">🛡️</div>
        <div style="font-size:1.1rem; font-weight:700; color:#1f2328; margin-bottom:6px;">No alerts analysed yet</div>
        <div style="font-size:0.88rem; color:#57606a;">
            Paste an alert in the box above, or click one of the sample buttons to try a demo.
        </div>
    </div>
    """, unsafe_allow_html=True)
    st.stop()

# ── Main layout ───────────────────────────────────────────────────────────────
hist_col, detail_col = st.columns([1, 3], gap="medium")

# ── History panel ─────────────────────────────────────────────────────────────
with hist_col:
    st.markdown('<div class="cs-card-title" style="color:#57606a;">Alert History</div>', unsafe_allow_html=True)
    for i, entry in enumerate(st.session_state.alerts):
        out = entry["output"]
        sev = out.triage.severity.value
        active = "alert-row-active" if st.session_state.selected_idx == i else ""
        st.markdown(f"""
        <div class="alert-row {active}">
            <div class="alert-id">{out.alert.alert_id}</div>
            <div class="alert-meta">
                {SEV_BADGE.get(sev, sev)} &nbsp;·&nbsp; {entry['elapsed']}s &nbsp;·&nbsp; {out.alert.source}
            </div>
        </div>
        """, unsafe_allow_html=True)
        if st.button("View →", key=f"view_{i}", use_container_width=True):
            st.session_state.selected_idx = i
            st.rerun()

# ── Detail panel ──────────────────────────────────────────────────────────────
with detail_col:
    sel     = st.session_state.alerts[st.session_state.selected_idx]["output"]
    triage  = sel.triage
    playbook = sel.playbook
    research = sel.research
    sev      = triage.severity.value
    sev_col  = SEV_COLOR.get(sev, "#57606a")

    # ── Alert header ──────────────────────────────────────────────────────────
    st.markdown(f"""
    <div class="cs-card">
        <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px;">
            <div>
                {SEV_BADGE.get(sev, sev)}
                <span style="font-size:0.8rem; color:#57606a; margin-left:10px; font-family:monospace;">
                    {sel.alert.alert_id} &nbsp;·&nbsp; {sel.alert.source}
                </span>
            </div>
        </div>
        <div style="font-size:0.88rem; color:#1f2328; margin-top:10px; line-height:1.6;">
            {sel.alert.raw_text[:280]}{'...' if len(sel.alert.raw_text) > 280 else ''}
        </div>
    </div>
    """, unsafe_allow_html=True)

    # ── Stat row ──────────────────────────────────────────────────────────────
    s1, s2, s3, s4 = st.columns(4)
    s1.markdown(f'<div class="stat-card"><div class="stat-val" style="color:{sev_col};">{sev}</div><div class="stat-lbl">Severity</div></div>', unsafe_allow_html=True)
    s2.markdown(f'<div class="stat-card"><div class="stat-val">{int(triage.confidence*100)}%</div><div class="stat-lbl">Confidence</div></div>', unsafe_allow_html=True)
    s3.markdown(f'<div class="stat-card"><div class="stat-val">{len(triage.attack_techniques)}</div><div class="stat-lbl">ATT&CK Techniques</div></div>', unsafe_allow_html=True)
    s4.markdown(f'<div class="stat-card"><div class="stat-val">{len(triage.affected_systems)}</div><div class="stat-lbl">Affected Systems</div></div>', unsafe_allow_html=True)

    st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)

    # ── Tabs ──────────────────────────────────────────────────────────────────
    tab_t, tab_p, tab_i = st.tabs(["🔍  Triage", "📖  Playbook", "🔗  Threat Intel"])

    # ── Triage tab ────────────────────────────────────────────────────────────
    with tab_t:
        left, right = st.columns(2, gap="medium")

        with left:
            st.markdown('<div class="cs-card">', unsafe_allow_html=True)
            st.markdown('<div class="cs-card-title">Business Impact</div>', unsafe_allow_html=True)
            st.markdown(f'<div style="font-size:0.88rem;color:#1f2328;line-height:1.6;">{triage.business_impact}</div>', unsafe_allow_html=True)
            st.markdown('</div>', unsafe_allow_html=True)

            st.markdown('<div class="cs-card">', unsafe_allow_html=True)
            st.markdown('<div class="cs-card-title">Exploitability</div>', unsafe_allow_html=True)
            st.markdown(f'<div style="font-size:0.88rem;color:#1f2328;line-height:1.6;">{triage.exploitability}</div>', unsafe_allow_html=True)
            st.markdown('</div>', unsafe_allow_html=True)

            st.markdown('<div class="cs-card">', unsafe_allow_html=True)
            st.markdown('<div class="cs-card-title">Affected Systems</div>', unsafe_allow_html=True)
            for sys_name in triage.affected_systems:
                st.markdown(f'<div style="font-size:0.85rem;color:#1f2328;padding:4px 0;border-bottom:1px solid #d0d7de;">· {sys_name}</div>', unsafe_allow_html=True)
            st.markdown('</div>', unsafe_allow_html=True)

            if triage.attack_techniques:
                st.markdown('<div class="cs-card">', unsafe_allow_html=True)
                st.markdown('<div class="cs-card-title">ATT&CK Techniques</div>', unsafe_allow_html=True)
                tags = " ".join(f'<code style="background:#ddf4ff;color:#0550ae;padding:2px 8px;border-radius:4px;font-size:0.8rem;margin:2px;">{t}</code>' for t in triage.attack_techniques)
                st.markdown(tags, unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)

            if triage.cve_references:
                st.markdown('<div class="cs-card">', unsafe_allow_html=True)
                st.markdown('<div class="cs-card-title">CVE References</div>', unsafe_allow_html=True)
                tags = " ".join(f'<code style="background:#fff8c5;color:#9a6700;padding:2px 8px;border-radius:4px;font-size:0.8rem;margin:2px;">{c}</code>' for c in triage.cve_references)
                st.markdown(tags, unsafe_allow_html=True)
                st.markdown('</div>', unsafe_allow_html=True)

        with right:
            st.markdown('<div class="cs-card-title">Reasoning Chain</div>', unsafe_allow_html=True)
            for step in triage.reasoning_chain:
                st.markdown(f"""
                <div class="step-card">
                    <div class="step-title">{step.step}</div>
                    <div class="step-body">{step.reasoning}</div>
                </div>
                """, unsafe_allow_html=True)

        st.markdown(f'<div class="rec-box"><strong>Recommendation:</strong> {triage.recommendation}</div>', unsafe_allow_html=True)

    # ── Playbook tab ──────────────────────────────────────────────────────────
    with tab_p:
        dl_col, _ = st.columns([1, 3])
        with dl_col:
            st.download_button(
                "⬇ Download Playbook (.md)",
                data=playbook.markdown,
                file_name=f"playbook_{sel.alert.alert_id}.md",
                mime="text/markdown",
                use_container_width=True,
            )

        st.markdown(f'<div style="font-size:1.05rem;font-weight:700;color:#1f2328;margin:12px 0 4px;">{playbook.title}</div>', unsafe_allow_html=True)
        st.markdown(f'<div style="font-size:0.88rem;color:#57606a;margin-bottom:16px;line-height:1.6;">{playbook.executive_summary}</div>', unsafe_allow_html=True)

        st.markdown('<div class="cs-card-title">Attack Chain</div>', unsafe_allow_html=True)
        st.markdown(f'<div style="font-size:0.88rem;color:#1f2328;line-height:1.7;margin-bottom:20px;background:#f6f8fa;border:1px solid #d0d7de;border-radius:8px;padding:14px 18px;">{playbook.attack_chain}</div>', unsafe_allow_html=True)

        def render_steps(title, steps, num_color):
            html = f'<div class="cs-card-title" style="color:{num_color};">{title}</div>'
            for i, s in enumerate(steps, 1):
                html += f'<div class="pb-step"><div class="pb-num" style="background:{num_color};">{i}</div><div>{s}</div></div>'
            return html

        pb_l, pb_r = st.columns(2, gap="medium")
        with pb_l:
            st.markdown(render_steps("Containment Steps", playbook.containment_steps, "#cf222e"), unsafe_allow_html=True)
            st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)
            st.markdown(render_steps("Eradication Steps", playbook.eradication_steps, "#9a6700"), unsafe_allow_html=True)
        with pb_r:
            st.markdown(render_steps("Recovery Steps", playbook.recovery_steps, "#116329"), unsafe_allow_html=True)
            st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)
            st.markdown(render_steps("Lessons Learned", playbook.lessons_learned, "#57606a"), unsafe_allow_html=True)

    # ── Intel tab ─────────────────────────────────────────────────────────────
    with tab_i:
        st.markdown('<div class="cs-card-title">Threat Intelligence Summary</div>', unsafe_allow_html=True)
        st.markdown(f'<div style="font-size:0.88rem;color:#1f2328;line-height:1.7;background:#f6f8fa;border:1px solid #d0d7de;border-radius:8px;padding:14px 18px;margin-bottom:16px;">{research.summary}</div>', unsafe_allow_html=True)

        if research.chunks:
            st.markdown('<div class="cs-card-title">Retrieved Sources (top 5)</div>', unsafe_allow_html=True)
            for chunk in research.chunks:
                st.markdown(f"""
                <div class="chunk-card">
                    <span class="chunk-id">[{chunk['citation_id']}]</span>
                    <span class="chunk-src"> &nbsp;{chunk['source']} &nbsp;·&nbsp; relevance {chunk['relevance_score']}</span>
                    <div class="chunk-body">{chunk['text'][:240]}{'...' if len(chunk['text']) > 240 else ''}</div>
                </div>
                """, unsafe_allow_html=True)

# ── Session stats bar ─────────────────────────────────────────────────────────
st.markdown('<hr class="cs-hr">', unsafe_allow_html=True)
severities = [e["output"].triage.severity.value for e in st.session_state.alerts]
b1, b2, b3, b4, b5 = st.columns(5)
b1.markdown(f'<div class="stat-card"><div class="stat-val">{len(st.session_state.alerts)}</div><div class="stat-lbl">Total Alerts</div></div>', unsafe_allow_html=True)
b2.markdown(f'<div class="stat-card"><div class="stat-val" style="color:#cf222e;">{severities.count("Critical")}</div><div class="stat-lbl">Critical</div></div>', unsafe_allow_html=True)
b3.markdown(f'<div class="stat-card"><div class="stat-val" style="color:#9a6700;">{severities.count("High")}</div><div class="stat-lbl">High</div></div>', unsafe_allow_html=True)
avg_conf = sum(e["output"].triage.confidence for e in st.session_state.alerts) / len(st.session_state.alerts)
b4.markdown(f'<div class="stat-card"><div class="stat-val">{int(avg_conf*100)}%</div><div class="stat-lbl">Avg Confidence</div></div>', unsafe_allow_html=True)
avg_t = sum(e["elapsed"] for e in st.session_state.alerts) / len(st.session_state.alerts)
b5.markdown(f'<div class="stat-card"><div class="stat-val">{avg_t:.1f}s</div><div class="stat-lbl">Avg Time</div></div>', unsafe_allow_html=True)
