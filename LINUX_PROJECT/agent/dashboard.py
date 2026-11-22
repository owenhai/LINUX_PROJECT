import os
import sys
import time
import json
import asyncio
from datetime import datetime
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components
from dotenv import load_dotenv

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.abspath(os.path.join(CURRENT_DIR, ".."))
MCP_DIR = os.path.abspath(os.path.join(PROJECT_DIR, "mcp_server"))

load_dotenv(os.path.join(PROJECT_DIR, ".env"))
load_dotenv()

for p in (CURRENT_DIR, MCP_DIR, PROJECT_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from guardrails import (
    check_user_input_guardrail,
    check_tool_call_guardrail,
    log_audit_event,
    read_audit_history,
    clear_audit_history,
)
from agent_cli import (
    get_llm_status,
    plan_tools_from_natural_language,
    extract_tool_text,
    stream_synthesize_response,
)
from mcp_server import mcp
from system_tools import (
    get_structured_metrics,
    get_structured_processes,
    get_structured_ports,
)
from sandbox.sandbox_runner import is_docker_sandbox_ready

# ==============================================================================
# CẤU HÌNH TRANG & GIAO DIỆN PHONG CÁCH GOOGLE GEMINI AI
# ==============================================================================
st.set_page_config(
    page_title="LinuxSecAgent • AI & MCP",
    page_icon="✨",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0e111a;
        color: #e2e8f0;
    }
    header[data-testid="stHeader"] {
        background: transparent !important;
        height: 2.6rem !important;
    }
    div[data-testid="stToolbar"] {
        right: 1rem;
        top: 0.45rem;
    }
    .block-container {
        padding-top: 2.2rem !important;
        padding-bottom: 6.5rem !important;
        max-width: 1120px;
    }
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #111625 0%, #0d111c 100%);
        border-right: 1px solid rgba(148, 163, 184, 0.11);
    }
    section[data-testid="stSidebar"] > div:first-child {
        padding-top: 1.2rem;
        padding-left: 1rem;
        padding-right: 1rem;
    }

    /* Brand & Section labels trong Sidebar */
    .sb-brand {
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 4px 4px 12px 4px;
    }
    .sb-logo {
        width: 34px;
        height: 34px;
        border-radius: 10px;
        background: linear-gradient(135deg, #4f9cf9 0%, #8b5cf6 100%);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 1.05rem;
        box-shadow: 0 4px 14px rgba(79, 156, 249, 0.35);
    }
    .sb-name {
        font-size: 1.05rem;
        font-weight: 700;
        color: #f8fafc;
        line-height: 1.2;
    }
    .sb-host {
        font-size: 0.72rem;
        color: #64748b;
    }
    .sb-section {
        font-size: 0.70rem;
        font-weight: 700;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: #64748b;
        margin: 18px 0 8px 4px;
    }
    .sb-card {
        background: rgba(23, 29, 45, 0.65);
        border: 1px solid rgba(148, 163, 184, 0.12);
        border-radius: 12px;
        padding: 10px 12px;
        margin-bottom: 8px;
    }
    .sb-pulse {
        display: flex;
        justify-content: space-between;
        font-size: 0.76rem;
        color: #94a3b8;
    }
    .sb-pulse b { color: #e2e8f0; }

    /* Biến Radio Điều hướng thành Menu Pill hiện đại (ẩn chấm tròn cũ) */
    section[data-testid="stSidebar"] div[role="radiogroup"] {
        gap: 6px;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] label {
        background: transparent;
        border: 1px solid transparent;
        border-radius: 11px;
        padding: 9px 12px !important;
        margin: 0 !important;
        transition: all 0.18s ease;
        cursor: pointer;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] label:hover {
        background: rgba(148, 163, 184, 0.08);
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) {
        background: linear-gradient(90deg, rgba(79, 156, 249, 0.18), rgba(139, 92, 246, 0.14));
        border: 1px solid rgba(96, 165, 250, 0.35);
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] label > div:first-child {
        display: none !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] label p {
        font-size: 0.88rem !important;
        font-weight: 600 !important;
        color: #cbd5e1 !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) p {
        color: #f8fafc !important;
    }

    /* Tinh chỉnh Button, Input, Selectbox trong Sidebar */
    section[data-testid="stSidebar"] .stButton > button {
        border-radius: 11px !important;
        background: rgba(30, 41, 59, 0.72) !important;
        border: 1px solid rgba(148, 163, 184, 0.18) !important;
        color: #e2e8f0 !important;
        font-size: 0.84rem !important;
        font-weight: 600 !important;
        padding: 0.48rem 0.85rem !important;
        transition: all 0.18s ease !important;
    }
    section[data-testid="stSidebar"] .stButton > button:hover {
        border-color: rgba(96, 165, 250, 0.55) !important;
        background: rgba(51, 65, 85, 0.85) !important;
        color: #ffffff !important;
    }
    section[data-testid="stSidebar"] .stButton > button[kind="primary"] {
        background: linear-gradient(135deg, #3b82f6 0%, #6366f1 100%) !important;
        border: none !important;
        color: #ffffff !important;
        box-shadow: 0 4px 14px rgba(59, 130, 246, 0.28) !important;
    }
    section[data-testid="stSidebar"] .stButton > button[kind="primary"]:hover {
        filter: brightness(1.08);
    }
    section[data-testid="stSidebar"] div[data-baseweb="select"] > div,
    section[data-testid="stSidebar"] input[type="text"],
    section[data-testid="stSidebar"] input[type="password"] {
        background-color: #171d2d !important;
        border: 1px solid rgba(148, 163, 184, 0.18) !important;
        border-radius: 10px !important;
        font-size: 0.84rem !important;
    }
    section[data-testid="stSidebar"] div[data-testid="stExpander"] {
        background: rgba(23, 29, 45, 0.45);
        border: 1px solid rgba(148, 163, 184, 0.12) !important;
        border-radius: 11px !important;
    }

    /* Sticky App Header chính (LinuxSecAgent + 4 status pills) */
    .top-header {
        position: sticky;
        top: 0;
        z-index: 90;
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 12px;
        padding: 12px 18px;
        margin: 0 0 18px 0;
        background: rgba(14, 17, 26, 0.90);
        backdrop-filter: blur(12px);
        border: 1px solid rgba(148, 163, 184, 0.14);
        border-radius: 14px;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.28);
    }
    .brand-title {
        font-size: 1.5rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: #f8fafc;
        margin: 0;
        line-height: 1.25;
    }
    .brand-accent {
        background: linear-gradient(90deg, #4f9cf9, #a78bfa);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .status-group {
        display: flex;
        align-items: center;
        gap: 8px;
        flex-wrap: wrap;
    }
    .pill {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 4px 11px;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 600;
        background: rgba(30, 41, 59, 0.72);
        border: 1px solid rgba(148, 163, 184, 0.18);
        color: #cbd5e1;
    }
    .dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        display: inline-block;
    }
    .dot-green { background: #22c55e; box-shadow: 0 0 8px #22c55e; }
    .dot-amber { background: #f59e0b; box-shadow: 0 0 8px #f59e0b; }
    .dot-red   { background: #ef4444; box-shadow: 0 0 8px #ef4444; }
    .dot-cyan  { background: #38bdf8; box-shadow: 0 0 8px #38bdf8; }

    /* Thẻ KPI trong trang Giám sát Hệ thống */
    .metric-card {
        background: #151a28;
        border: 1px solid rgba(148, 163, 184, 0.13);
        border-radius: 14px;
        padding: 14px 18px;
    }
    .metric-top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        font-size: 0.75rem;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        font-weight: 600;
    }
    .metric-val {
        font-size: 1.65rem;
        font-weight: 700;
        color: #f8fafc;
        margin: 6px 0 4px 0;
        line-height: 1.1;
    }
    .metric-sub {
        font-size: 0.78rem;
        color: #64748b;
        margin-bottom: 10px;
    }
    .bar-bg {
        width: 100%;
        height: 4px;
        background: rgba(148, 163, 184, 0.15);
        border-radius: 999px;
        overflow: hidden;
    }
    .bar-fill {
        height: 100%;
        border-radius: 999px;
    }

    /* === KHUNG CHAT PHONG CÁCH GOOGLE GEMINI AI === */
    .gemini-hero {
        max-width: 760px;
        margin: 13vh auto 24px auto;
        text-align: center;
        padding: 12px 16px;
    }
    .gemini-greeting {
        font-size: 2.35rem;
        font-weight: 700;
        letter-spacing: -0.025em;
        background: linear-gradient(90deg, #4f9cf9 0%, #9b72cb 50%, #d96570 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 10px;
        line-height: 1.25;
    }
    .gemini-sub {
        font-size: 1.05rem;
        color: #94a3b8;
    }

    /* Luồng tin nhắn căn giữa giống Gemini */
    div[data-testid="stChatMessage"] {
        max-width: 820px;
        margin: 0 auto 14px auto;
        padding: 13px 18px;
        border-radius: 20px;
        background: transparent;
        border: none;
    }
    div[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarUser"]) {
        background: #1c2233;
        border: 1px solid rgba(148, 163, 184, 0.14);
        border-radius: 22px 22px 6px 22px;
    }
    div[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarAssistant"]) {
        background: rgba(21, 26, 40, 0.55);
        border: 1px solid rgba(148, 163, 184, 0.08);
        border-radius: 20px;
    }

    /* Thanh nhập liệu ghim cố định dưới đáy màn hình kiểu Gemini */
    div[data-testid="stBottom"] {
        background: linear-gradient(180deg, rgba(14,17,26,0) 0%, #0e111a 38%) !important;
    }
    div[data-testid="stBottom"] > div {
        background: transparent !important;
        padding-bottom: 18px !important;
    }
    div[data-testid="stChatInput"] {
        max-width: 820px;
        margin: 0 auto;
    }
    div[data-testid="stChatInput"] > div {
        background-color: #1b2030 !important;
        border: 1px solid rgba(148, 163, 184, 0.24) !important;
        border-radius: 28px !important;
        padding: 6px 10px 6px 16px !important;
        box-shadow: 0 8px 28px rgba(0, 0, 0, 0.45) !important;
        transition: border-color 0.2s ease, box-shadow 0.2s ease;
    }
    div[data-testid="stChatInput"] > div:focus-within {
        border-color: #60a5fa !important;
        box-shadow: 0 0 0 2px rgba(96, 165, 250, 0.22), 0 10px 30px rgba(0, 0, 0, 0.5) !important;
    }
    div[data-testid="stChatInput"] textarea {
        color: #f1f5f9 !important;
        font-size: 0.96rem !important;
    }
    div[data-testid="stChatInput"] button {
        border-radius: 50% !important;
        background: linear-gradient(135deg, #4f9cf9, #7c5dfa) !important;
        color: #ffffff !important;
    }

    /* Thanh chip trạng thái thực thi trong mỗi câu trả lời AI */
    .meta-chip {
        display: inline-flex;
        align-items: center;
        flex-wrap: wrap;
        gap: 6px;
        font-size: 0.77rem;
        color: #94a3b8;
        background: rgba(14, 17, 26, 0.8);
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-radius: 999px;
        padding: 4px 12px;
        margin-bottom: 10px;
    }
    .meta-ok { color: #4ade80; font-weight: 600; }
    .meta-code {
        color: #60a5fa;
        font-family: monospace;
        font-size: 0.75rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ==============================================================================
# LOGIC GỌI MCP SERVER & AI AGENT
# ==============================================================================
async def call_single_mcp_tool(tool_name: str, tool_args: dict, source: str = "WebUI-Tool") -> dict:
    verdict = check_tool_call_guardrail(tool_name, tool_args)
    if not verdict.allowed:
        log_audit_event(
            source=source,
            prompt=f"{tool_name}({json.dumps(tool_args, ensure_ascii=False)})",
            status="BLOCKED",
            risk_level=verdict.risk_level,
            tools_called=[tool_name],
            note=verdict.matched_rule,
        )
        return {"blocked": True, "risk_level": verdict.risk_level, "output": verdict.reason, "elapsed_ms": 0.0}

    t0 = time.perf_counter()
    res = await mcp.call_tool(tool_name, tool_args)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    text_out = extract_tool_text(res)

    log_audit_event(
        source=source,
        prompt=f"{tool_name}({json.dumps(tool_args, ensure_ascii=False)})",
        status="ALLOWED",
        risk_level=verdict.risk_level,
        tools_called=[tool_name],
        note=f"{elapsed_ms:.0f} ms",
    )
    return {"blocked": False, "risk_level": verdict.risk_level, "output": text_out, "elapsed_ms": elapsed_ms}


@st.cache_data(ttl=3, show_spinner=False)
def get_cached_metrics() -> dict:
    """Cache nhẹ 3 giây giúp khung chat phản hồi tức thì không bị khựng bởi psutil."""
    return get_structured_metrics()


async def _run_one_tool(t_name: str, t_args: dict) -> tuple[str, str, str, float, bool]:
    t_verdict = check_tool_call_guardrail(t_name, t_args)
    if not t_verdict.allowed:
        return t_name, t_verdict.reason, "CRITICAL", 0.0, True
    t0 = time.perf_counter()
    res = await mcp.call_tool(t_name, t_args)
    return t_name, extract_tool_text(res), t_verdict.risk_level, (time.perf_counter() - t0) * 1000, False


async def collect_mcp_tools_parallel(prompt: str) -> dict:
    """Chạy Layer 1 Guardrail + thực thi song song các MCP Tools bằng asyncio.gather."""
    verdict = check_user_input_guardrail(prompt)
    if not verdict.allowed:
        log_audit_event(
            source="WebUI-Chat",
            prompt=prompt,
            status="BLOCKED",
            risk_level=verdict.risk_level,
            tools_called=[],
            note=verdict.matched_rule,
        )
        return {
            "blocked": True,
            "risk_level": verdict.risk_level,
            "reason": verdict.reason,
            "planned_tools": [],
            "tool_outputs": [],
            "blocked_tool": False,
        }

    planned = plan_tools_from_natural_language(prompt)
    results = await asyncio.gather(*(_run_one_tool(n, a) for n, a in planned))

    outputs = []
    highest_risk = "LOW"
    blocked_tool = False
    for t_name, t_text, t_risk, t_ms, is_blk in results:
        if is_blk:
            blocked_tool = True
            highest_risk = "CRITICAL"
        elif t_risk == "MEDIUM" and highest_risk == "LOW":
            highest_risk = "MEDIUM"
        outputs.append((t_name, t_text, t_ms))

    return {
        "blocked": False,
        "risk_level": highest_risk,
        "reason": verdict.reason,
        "planned_tools": [t[0] for t in planned],
        "tool_outputs": outputs,
        "blocked_tool": blocked_tool,
    }


def scroll_to_latest_response():
    """Giữ khung nhìn ngay tại câu hỏi mới nhất (ví dụ 'check log') và phần đầu câu trả lời của nó."""
    components.html(
        f"""
        <script>
        (function() {{
            const scrollToNewest = () => {{
                const doc = window.parent.document;
                const anchors = doc.querySelectorAll(".turn-anchor");
                if (anchors.length > 0) {{
                    const newest = anchors[anchors.length - 1];
                    newest.scrollIntoView({{ behavior: "smooth", block: "start" }});
                }}
            }};
            setTimeout(scrollToNewest, 120);
            setTimeout(scrollToNewest, 380);
        }})();
        </script>
        <!-- ts:{time.time()} -->
        """,
        height=0,
    )


def _bar_color(pct: float) -> str:
    if pct >= 85:
        return "#ef4444"
    if pct >= 70:
        return "#f59e0b"
    return "#38bdf8"


# ==============================================================================
# KHỞI TẠO STATE & ĐỌC THÔNG SỐ
# ==============================================================================
if "chat_history" not in st.session_state:
    st.session_state.chat_history = []
if "telemetry_history" not in st.session_state:
    st.session_state.telemetry_history = []
if "quick_output" not in st.session_state:
    st.session_state.quick_output = None
if "scroll_to_reply" not in st.session_state:
    st.session_state.scroll_to_reply = False

metrics = get_cached_metrics()
st.session_state.telemetry_history.append(
    {
        "Time": datetime.now().strftime("%H:%M:%S"),
        "CPU (%)": metrics["cpu_percent"],
        "RAM (%)": metrics["ram_percent"],
    }
)
st.session_state.telemetry_history = st.session_state.telemetry_history[-25:]

llm_online, llm_label = get_llm_status()
docker_ready = is_docker_sandbox_ready("agent-sandbox")

# ==============================================================================
# SIDEBAR THẨM MỸ & TINH GỌN (PHONG CÁCH GEMINI / LINEAR)
# ==============================================================================
with st.sidebar:
    st.markdown(
        f"""
        <div class="sb-brand">
            <div class="sb-logo">✨</div>
            <div>
                <div class="sb-name">LinuxSecAgent</div>
                <div class="sb-host">{metrics['hostname']} · {metrics['os_info']}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if st.button("＋  Cuộc trò chuyện mới", use_container_width=True, type="primary"):
        st.session_state.chat_history = []
        st.session_state.quick_output = None
        st.rerun()

    st.markdown('<div class="sb-section">Điều hướng</div>', unsafe_allow_html=True)
    page = st.radio(
        "Điều hướng",
        ["💬 AI Security Agent", "📊 Hệ thống & Audit Log"],
        label_visibility="collapsed",
    )

    st.markdown('<div class="sb-section">MCP Quick Tools</div>', unsafe_allow_html=True)
    tool_options = {
        "CPU Usage": ("get_cpu_usage", {}),
        "RAM Usage": ("get_ram_usage", {}),
        "Disk Usage": ("get_disk_usage", {}),
        "OS, Kernel & Uptime": ("get_system_uptime_and_info", {}),
        "Top Processes": ("check_top_processes", {"limit": 10, "sort_by": "cpu"}),
        "Service Status": ("check_service_status", {"service_name": "all"}),
        "User Accounts & Sudo": ("check_user_accounts", {}),
        "Cron Jobs (Persistence)": ("check_cron_jobs", {}),
        "Audit SSH Config": ("audit_ssh_configuration", {}),
        "System Logs (Auth)": ("analyze_system_logs", {"log_type": "auth", "lines": 50}),
        "Network & Ports": ("monitor_network_connections", {}),
        "Scan File lạ (/tmp)": ("detect_anomalous_files", {"target_dir": "/tmp"}),
        "Đề xuất Firewall": ("propose_firewall_rules", {"suspicious_ips": "", "allowed_ports": "22,80,443"}),
        "Full Security Audit": ("run_full_security_audit", {}),
    }
    selected_tool = st.selectbox("Công cụ MCP:", list(tool_options.keys()), label_visibility="collapsed")
    if st.button("▶  Chạy MCP Tool", use_container_width=True):
        t_name, t_args = tool_options[selected_tool]
        with st.spinner(f"Đang gọi {t_name}..."):
            res = asyncio.run(call_single_mcp_tool(t_name, t_args))
        if page == "💬 AI Security Agent":
            st.session_state.chat_history.append({"role": "user", "content": f"🧰 Chạy nhanh MCP Tool: `{t_name}`"})
            st.session_state.chat_history.append(
                {
                    "role": "assistant",
                    "content": f"```text\n{res['output']}\n```",
                    "tools": [t_name],
                    "engine_used": "Direct FastMCP",
                    "risk_level": res["risk_level"],
                    "elapsed_ms": res["elapsed_ms"],
                    "blocked": res["blocked"],
                }
            )
            st.session_state.quick_output = None
            st.session_state.scroll_to_reply = True
        else:
            st.session_state.quick_output = {
                "title": f"MCP Tool · `{t_name}` ({res['elapsed_ms']:.0f} ms)",
                "blocked": res["blocked"],
                "content": res["output"],
                "lang": "text",
            }

    st.markdown('<div class="sb-section">Zero-Trust Sandbox</div>', unsafe_allow_html=True)
    sb_cmd = st.text_input("Lệnh Linux:", placeholder="whoami && id && uname -a", label_visibility="collapsed")
    if st.button("🛡️  Chạy trong Sandbox", use_container_width=True) and sb_cmd.strip():
        cmd_clean = sb_cmd.strip()
        with st.spinner("Đang thực thi cô lập..."):
            res = asyncio.run(
                call_single_mcp_tool("execute_sandboxed_command", {"command": cmd_clean}, source="WebUI-Sandbox")
            )
        if page == "💬 AI Security Agent":
            st.session_state.chat_history.append({"role": "user", "content": f"📦 Sandbox Command: `{cmd_clean}`"})
            content_body = res["output"] if res["blocked"] else f"```json\n{res['output']}\n```"
            st.session_state.chat_history.append(
                {
                    "role": "assistant",
                    "content": content_body,
                    "tools": ["execute_sandboxed_command"],
                    "engine_used": "Zero-Trust Sandbox",
                    "risk_level": res["risk_level"],
                    "elapsed_ms": res["elapsed_ms"],
                    "blocked": res["blocked"],
                }
            )
            st.session_state.quick_output = None
            st.session_state.scroll_to_reply = True
        else:
            st.session_state.quick_output = {
                "title": f"Sandbox · `{cmd_clean}` ({res['elapsed_ms']:.0f} ms)",
                "blocked": res["blocked"],
                "content": res["output"],
                "lang": "json",
            }

    st.markdown('<div class="sb-section">Hệ thống</div>', unsafe_allow_html=True)
    st.markdown(
        f"""
        <div class="sb-card">
            <div class="sb-pulse">
                <span>CPU <b>{metrics['cpu_percent']}%</b></span>
                <span>RAM <b>{metrics['ram_percent']}%</b></span>
                <span>Ports <b>{metrics['listen_ports_count']}</b></span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if st.button("🔄  Làm mới dữ liệu", use_container_width=True):
        get_cached_metrics.clear()
        st.rerun()

    with st.expander("⚙️ Cài đặt API Key"):
        api_key_val = st.text_input(
            "GEMINI_API_KEY",
            value=os.environ.get("GEMINI_API_KEY", ""),
            type="password",
        )
        if api_key_val != os.environ.get("GEMINI_API_KEY", ""):
            os.environ["GEMINI_API_KEY"] = api_key_val
            llm_online, llm_label = get_llm_status()


# ==============================================================================
# HEADER 1 HÀNG GỌN ĐẸP
# ==============================================================================
llm_dot = "dot-green" if llm_online else "dot-amber"
sb_dot = "dot-green" if docker_ready else "dot-amber"
sb_text = "Docker Sandbox" if docker_ready else "Local Sandbox"
score_dot = "dot-green" if metrics["security_score"] >= 85 else ("dot-amber" if metrics["security_score"] >= 65 else "dot-red")

st.markdown(
    f"""
    <div class="top-header">
        <div class="brand-title">Linux<span class="brand-accent">Sec</span>Agent</div>
        <div class="status-group">
            <span class="pill"><span class="dot {llm_dot}"></span>{llm_label}</span>
            <span class="pill"><span class="dot dot-cyan"></span>15 MCP Tools</span>
            <span class="pill"><span class="dot {sb_dot}"></span>{sb_text}</span>
            <span class="pill"><span class="dot {score_dot}"></span>Score {metrics['security_score']}/100</span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# ==============================================================================
# TRANG 1: AI SECURITY AGENT (CHAT THUẦN KIỂU GEMINI, INPUT GHIM DƯỚI ĐÁY)
# ==============================================================================
if page == "💬 AI Security Agent":
    hero_placeholder = st.empty()
    if not st.session_state.chat_history:
        hero_placeholder.markdown(
            """
            <div class="gemini-hero">
                <div class="gemini-greeting">Xin chào Quản trị viên ✨</div>
                <div class="gemini-sub">Tôi có thể giúp gì cho hệ thống Linux của bạn hôm nay?</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    for idx, msg in enumerate(st.session_state.chat_history):
        avatar_icon = "👤" if msg["role"] == "user" else "✨"
        if msg["role"] == "user":
            st.markdown('<div class="turn-anchor" style="scroll-margin-top: 96px;"></div>', unsafe_allow_html=True)
        with st.chat_message(msg["role"], avatar=avatar_icon):
            if msg.get("blocked"):
                st.error(f"**Guardrail Blocked ({msg.get('risk_level', 'CRITICAL')})** — {msg['content']}")
            else:
                if msg.get("tools"):
                    st.markdown(
                        f"""<div class="meta-chip">
                            <span class="meta-ok">✓ Guardrail PASS</span> ·
                            <span class="meta-code">{', '.join(msg['tools'])}</span> ·
                            <span>{msg.get('engine_used', '')}</span> ·
                            <span>{msg.get('elapsed_ms', 0) / 1000:.1f}s</span>
                        </div>""",
                        unsafe_allow_html=True,
                    )
                st.markdown(msg["content"])
                if msg["role"] == "assistant" and not msg.get("blocked"):
                    st.download_button(
                        "📥 Tải báo cáo (.md)",
                        data=msg["content"].encode("utf-8"),
                        file_name=f"audit_report_{idx + 1}.md",
                        mime="text/markdown",
                        key=f"dl_{idx}",
                    )

    if st.session_state.scroll_to_reply:
        scroll_to_latest_response()
        st.session_state.scroll_to_reply = False

    # Đặt st.chat_input ở top-level -> luôn ghim cố định dưới đáy màn hình!
    user_prompt = st.chat_input("Hỏi LinuxSecAgent bất kỳ điều gì về hệ thống...")

    if user_prompt:
        # Xóa ngay lời chào ở giữa màn hình ngay khi bắt đầu chat
        hero_placeholder.empty()
        st.session_state.chat_history.append({"role": "user", "content": user_prompt})
        st.markdown('<div class="turn-anchor" style="scroll-margin-top: 96px;"></div>', unsafe_allow_html=True)
        with st.chat_message("user", avatar="👤"):
            st.write(user_prompt)

        with st.chat_message("assistant", avatar="✨"):
            t_start = time.perf_counter()
            chip_placeholder = st.empty()
            with st.spinner("Đang kiểm duyệt Guardrails & gọi MCP Tools song song..."):
                tool_res = asyncio.run(collect_mcp_tools_parallel(user_prompt))

            if tool_res["blocked"]:
                st.error(f"**Guardrail Blocked ({tool_res['risk_level']})** — {tool_res['reason']}")
                st.session_state.chat_history.append(
                    {
                        "role": "assistant",
                        "content": tool_res["reason"],
                        "blocked": True,
                        "risk_level": tool_res["risk_level"],
                    }
                )
            else:
                # Hiện ngay chip MCP Tools xong, rồi stream câu trả lời AI theo thời gian thực!
                chip_placeholder.markdown(
                    f"""<div class="meta-chip">
                        <span class="meta-ok">✓ Guardrail PASS</span> ·
                        <span class="meta-code">{', '.join(tool_res['planned_tools'])}</span> ·
                        <span>Đang phân tích...</span>
                    </div>""",
                    unsafe_allow_html=True,
                )
                with st.expander("Xem dữ liệu thô từ MCP Tools", expanded=False):
                    for t_name, t_out, t_ms in tool_res["tool_outputs"]:
                        st.caption(f"`{t_name}` ({t_ms:.0f} ms)")
                        st.code(t_out)

                raw_pairs = [(n, o) for n, o, _ in tool_res["tool_outputs"]]
                stream_meta = {"engine_used": "Hybrid Engine"}
                full_report = st.write_stream(stream_synthesize_response(user_prompt, raw_pairs, stream_meta))
                total_ms = (time.perf_counter() - t_start) * 1000
                engine_used = stream_meta["engine_used"]

                chip_placeholder.markdown(
                    f"""<div class="meta-chip">
                        <span class="meta-ok">✓ Guardrail PASS</span> ·
                        <span class="meta-code">{', '.join(tool_res['planned_tools'])}</span> ·
                        <span>{engine_used}</span> ·
                        <span>{total_ms / 1000:.1f}s</span>
                    </div>""",
                    unsafe_allow_html=True,
                )

                log_audit_event(
                    source="WebUI-Chat",
                    prompt=user_prompt,
                    status="BLOCKED" if tool_res["blocked_tool"] else "ALLOWED",
                    risk_level=tool_res["risk_level"],
                    tools_called=tool_res["planned_tools"],
                    note=f"{engine_used} ({total_ms:.0f} ms)",
                )
                st.download_button(
                    "📥 Tải báo cáo (.md)",
                    data=full_report.encode("utf-8"),
                    file_name=f"audit_report_{datetime.now().strftime('%H%M%S')}.md",
                    mime="text/markdown",
                    key=f"dl_new_{datetime.now().timestamp()}",
                )
                st.session_state.chat_history.append(
                    {
                        "role": "assistant",
                        "content": full_report,
                        "tools": tool_res["planned_tools"],
                        "engine_used": engine_used,
                        "risk_level": tool_res["risk_level"],
                        "elapsed_ms": total_ms,
                        "blocked": False,
                    }
                )
        scroll_to_latest_response()


# ==============================================================================
# TRANG 2: GIÁM SÁT HỆ THỐNG & NHẬT KÝ GUARDRAIL
# ==============================================================================
else:
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        col = _bar_color(metrics["cpu_percent"])
        st.markdown(
            f"""<div class="metric-card">
                <div class="metric-top"><span>CPU Usage</span><span>{metrics['cpu_cores_physical']}C / {metrics['cpu_cores_logical']}T</span></div>
                <div class="metric-val">{metrics['cpu_percent']}%</div>
                <div class="metric-sub">Tải xử lý hiện tại</div>
                <div class="bar-bg"><div class="bar-fill" style="width:{min(100, metrics['cpu_percent'])}%; background:{col};"></div></div>
            </div>""",
            unsafe_allow_html=True,
        )
    with c2:
        col = _bar_color(metrics["ram_percent"])
        st.markdown(
            f"""<div class="metric-card">
                <div class="metric-top"><span>RAM Usage</span><span>Swap {metrics['swap_percent']}%</span></div>
                <div class="metric-val">{metrics['ram_percent']}%</div>
                <div class="metric-sub">{metrics['ram_used_gb']} / {metrics['ram_total_gb']} GB</div>
                <div class="bar-bg"><div class="bar-fill" style="width:{min(100, metrics['ram_percent'])}%; background:{col};"></div></div>
            </div>""",
            unsafe_allow_html=True,
        )
    with c3:
        col = _bar_color(metrics["disk_percent"])
        st.markdown(
            f"""<div class="metric-card">
                <div class="metric-top"><span>Disk (/)</span><span>Trống {metrics['disk_free_gb']} GB</span></div>
                <div class="metric-val">{metrics['disk_percent']}%</div>
                <div class="metric-sub">Tổng {metrics['disk_total_gb']} GB</div>
                <div class="bar-bg"><div class="bar-fill" style="width:{min(100, metrics['disk_percent'])}%; background:{col};"></div></div>
            </div>""",
            unsafe_allow_html=True,
        )
    with c4:
        p_col = "#ef4444" if metrics["risky_ports_count"] > 0 else "#22c55e"
        p_pct = min(100, metrics["risky_ports_count"] * 25) if metrics["risky_ports_count"] > 0 else 100
        st.markdown(
            f"""<div class="metric-card">
                <div class="metric-top"><span>Listening Ports</span><span style="color:{p_col};">{metrics['risky_ports_count']} High Risk</span></div>
                <div class="metric-val">{metrics['listen_ports_count']}</div>
                <div class="metric-sub">Cổng dịch vụ đang mở</div>
                <div class="bar-bg"><div class="bar-fill" style="width:{p_pct}%; background:{p_col};"></div></div>
            </div>""",
            unsafe_allow_html=True,
        )

    st.write("")

    r1_col1, r1_col2 = st.columns([3, 2])
    with r1_col1:
        st.markdown("##### Biến động CPU & RAM")
        df_hist = pd.DataFrame(st.session_state.telemetry_history).set_index("Time")
        st.line_chart(df_hist, height=220)
    with r1_col2:
        st.markdown("##### Cổng mạng đang mở (LISTEN)")
        port_rows = get_structured_ports()
        if port_rows:
            st.dataframe(pd.DataFrame(port_rows)[["Port", "Process", "Scope", "Risk"]], use_container_width=True, hide_index=True, height=220)
        else:
            st.info("Không đọc được danh sách cổng mạng.")

    st.divider()

    r2_col1, r2_col2 = st.columns(2)
    with r2_col1:
        st.markdown("##### Top Tiến trình")
        proc_rows = get_structured_processes(limit=10, sort_by="cpu")
        st.dataframe(pd.DataFrame(proc_rows)[["PID", "Process", "CPU (%)", "RAM (%)"]], use_container_width=True, hide_index=True, height=260)

    with r2_col2:
        h_a, h_b = st.columns([4, 1])
        h_a.markdown("##### Nhật ký Guardrail & Audit Log")
        if h_b.button("Xóa", key="clear_audit", use_container_width=True):
            clear_audit_history()
            st.rerun()

        entries = read_audit_history(limit=20)
        if entries:
            df_audit = pd.DataFrame(
                [
                    {
                        "Giờ": e["timestamp"].split(" ")[-1],
                        "Trạng thái": "🛑 BLOCK" if e["status"] == "BLOCKED" else "✅ OK",
                        "Risk": e["risk_level"],
                        "Yêu cầu": e["prompt"],
                    }
                    for e in entries
                ]
            )
            st.dataframe(df_audit, use_container_width=True, hide_index=True, height=260)
        else:
            st.caption("Chưa có sự kiện nào trong nhật ký.")

    # Nếu đang ở trang Giám sát mà chạy MCP Tool / Sandbox từ Sidebar -> hiển thị ở cuối trang
    if st.session_state.quick_output:
        qo = st.session_state.quick_output
        st.divider()
        with st.container(border=True):
            h_col, x_col = st.columns([11, 1])
            h_col.markdown(f"**{qo['title']}**")
            if x_col.button("✕", key="close_quick"):
                st.session_state.quick_output = None
                st.rerun()
            if qo["blocked"]:
                st.error(qo["content"])
            else:
                st.code(qo["content"], language=qo["lang"])
