import os
import sys
import time
import json
import asyncio
import argparse
from datetime import datetime
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.markdown import Markdown

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.abspath(os.path.join(CURRENT_DIR, ".."))
REPO_ROOT = os.path.abspath(os.path.join(PROJECT_DIR, ".."))
MCP_DIR = os.path.abspath(os.path.join(PROJECT_DIR, "mcp_server"))

for p in (CURRENT_DIR, MCP_DIR, PROJECT_DIR, REPO_ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

from guardrails import (
    SYSTEM_PROMPT,
    check_user_input_guardrail,
    check_tool_call_guardrail,
    log_audit_event,
    read_audit_history,
)
from mcp_server import mcp
from system_tools import get_structured_metrics
from sandbox.sandbox_runner import is_docker_sandbox_ready

load_dotenv(os.path.join(PROJECT_DIR, ".env"))
load_dotenv()
console = Console()


DEFAULT_GEMINI_MODELS = [
    os.environ.get("GEMINI_MODEL", "").strip() or "gemini-3.5-flash-lite",
    "gemini-flash-lite-latest",
    "gemini-3.5-flash",
]

_GENAI_CLIENT_CACHE: dict[str, object] = {}


def _get_genai_client(api_key: str):
    """Tái sử dụng kết nối genai.Client để tránh tốn thời gian bắt tay TLS mỗi lần hỏi."""
    if api_key not in _GENAI_CLIENT_CACHE:
        from google import genai
        _GENAI_CLIENT_CACHE[api_key] = genai.Client(api_key=api_key, http_options={"timeout": 20000})
    return _GENAI_CLIENT_CACHE[api_key]


def _get_models_to_try() -> list[str]:
    models = []
    for m_name in [
        os.environ.get("GEMINI_MODEL", "").strip() or "gemini-3.5-flash-lite",
        "gemini-flash-lite-latest",
        "gemini-3.5-flash",
    ]:
        if m_name and m_name not in models:
            models.append(m_name)
    return models


def get_llm_status() -> tuple[bool, str]:
    """Kiểm tra trạng thái kết nối Google Gemini API."""
    api_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    if api_key:
        active_model = os.environ.get("GEMINI_MODEL", "").strip() or "gemini-3.5-flash-lite"
        return True, f"Online ({active_model})"
    return False, "Offline Fallback Engine"


def extract_tool_text(tool_result) -> str:
    """Trích xuất chuỗi văn bản từ kết quả trả về của FastMCP call_tool."""
    if hasattr(tool_result, "content") and tool_result.content:
        parts = []
        for item in tool_result.content:
            parts.append(item.text if hasattr(item, "text") else str(item))
        return "\n".join(parts)
    if isinstance(tool_result, list) and tool_result:
        first = tool_result[0]
        return first.text if hasattr(first, "text") else str(first)
    return str(tool_result)


def plan_tools_from_natural_language(prompt: str) -> list[tuple[str, dict]]:
    """
    Step 1: Natural Language Intent Planner.
    Phân tích câu lệnh tự nhiên (Tiếng Việt / Tiếng Anh) và ánh xạ sang chuỗi 1–11 MCP Tools.
    """
    q = prompt.lower()
    planned: list[tuple[str, dict]] = []

    def add_tool(name: str, args: dict):
        if not any(existing_name == name for existing_name, _ in planned):
            planned.append((name, args))

    if any(k in q for k in ["toàn diện", "full audit", "kiểm toán toàn bộ", "tổng thể", "audit all"]):
        return [("run_full_security_audit", {})]

    # 1. Tài nguyên hệ thống (CPU, RAM, Disk)
    if any(k in q for k in ["tài nguyên", "cpu", "ram", "memory", "bộ nhớ", "máy chủ", "resource", "disk", "ổ cứng", "server health"]):
        if not ("process" in q or "tiến trình" in q) or any(k in q for k in ["tài nguyên", "resource", "ram", "disk", "máy chủ", "memory"]):
            add_tool("get_cpu_usage", {})
            add_tool("get_ram_usage", {})
            if any(k in q for k in ["disk", "ổ cứng", "dung lượng", "tài nguyên", "resource"]):
                add_tool("get_disk_usage", {})

    # 2. Tiến trình (Process)
    if any(k in q for k in ["tiến trình", "process", "ps", "top", "ngốn", "đào coin"]):
        sort_key = "ram" if ("ram" in q or "bộ nhớ" in q or "memory" in q) else "cpu"
        add_tool("check_top_processes", {"limit": 10, "sort_by": sort_key})

    # 3. Dịch vụ (Services)
    if any(k in q for k in ["dịch vụ", "service", "systemctl", "daemon", "docker", "nginx"]):
        add_tool("check_service_status", {"service_name": "all"})

    # 3b. Thông tin OS, Kernel, Uptime & Cập nhật bảo mật
    if any(k in q for k in ["uptime", "kernel", "distro", "hệ điều hành", "os info", "cập nhật", "update", "patch", "bản vá"]):
        add_tool("get_system_uptime_and_info", {})

    # 3c. Kiểm toán tài khoản người dùng & quyền sudo / UID 0
    if any(k in q for k in ["user", "tài khoản", "người dùng", "sudo", "uid", "passwd", "đăng nhập hiện tại"]):
        add_tool("check_user_accounts", {})

    # 3d. Kiểm toán tác vụ định kỳ (Cron Jobs / Persistence)
    if any(k in q for k in ["cron", "crontab", "tác vụ định kỳ", "lịch chạy", "persistence"]):
        add_tool("check_cron_jobs", {})

    # 3e. Kiểm toán cấu hình OpenSSH (sshd_config)
    if any(k in q for k in ["sshd", "cấu hình ssh", "ssh config", "audit ssh", "kiểm tra ssh", "hardening ssh"]):
        add_tool("audit_ssh_configuration", {})
    elif "ssh" in q and not any(k in q for k in ["log", "brute", "firewall"]):
        add_tool("audit_ssh_configuration", {})
        add_tool("check_service_status", {"service_name": "ssh"})

    # 4. Phát hiện file bất thường (Anomalous files)
    if any(k in q for k in ["file", "tệp", "bất thường", "anomal", "suid", "777", "/tmp", "mã độc", "backdoor", "scan"]):
        target_dir = "/tmp"
        for token in prompt.split():
            if token.startswith("/") and len(token) > 1:
                target_dir = token.strip(",.;'\"`")
                break
        add_tool("detect_anomalous_files", {"target_dir": target_dir})

    # 5. Phân tích Log (Log analysis)
    if any(k in q for k in ["log", "nhật ký", "brute", "đăng nhập", "auth", "syslog", "tấn công"]):
        log_type = "syslog" if "syslog" in q else "auth"
        add_tool("analyze_system_logs", {"log_type": log_type, "lines": 50})

    # 6. Giám sát mạng (Network / Ports)
    if any(k in q for k in ["mạng", "network", "port", "cổng", "kết nối", "listen", "socket"]):
        add_tool("monitor_network_connections", {})

    # 7. Đề xuất cấu hình Firewall (Multi-tool chaining: Network + Log -> Firewall)
    if any(k in q for k in ["firewall", "tường lửa", "ufw", "iptables", "chặn ip", "cấu hình bảo mật"]):
        add_tool("monitor_network_connections", {})
        add_tool("analyze_system_logs", {"log_type": "auth", "lines": 50})
        add_tool("propose_firewall_rules", {"suspicious_ips": "", "allowed_ports": "22,80,443"})

    # 8. Chạy lệnh trong Sandbox (đặt lệnh trong dấu backtick `...` hoặc từ khóa sandbox)
    if "`" in prompt:
        parts = prompt.split("`")
        if len(parts) >= 2 and parts[1].strip():
            add_tool("execute_sandboxed_command", {"command": parts[1].strip()})
    elif any(k in q for k in ["sandbox", "chạy lệnh", "thực thi lệnh", "run command"]):
        cmd = prompt.split(":", 1)[1].strip() if ":" in prompt else "whoami && id && uname -a"
        add_tool("execute_sandboxed_command", {"command": cmd})

    # Mặc định nếu không khớp từ khóa cụ thể nào
    if not planned:
        planned = [
            ("get_cpu_usage", {}),
            ("get_ram_usage", {}),
            ("check_top_processes", {"limit": 5, "sort_by": "cpu"}),
            ("monitor_network_connections", {}),
        ]

    return planned


async def execute_mcp_tool_with_guardrail(tool_name: str, tool_args: dict) -> tuple[str, str, float]:
    """
    Step 2: Kiểm tra Layer 2 Guardrail và thực thi công cụ trên FastMCP Server.
    Trả về: (output_text, risk_level, elapsed_ms)
    """
    verdict = check_tool_call_guardrail(tool_name, tool_args)
    if not verdict.allowed:
        console.print(f"[bold red]✗ [Layer 2 Guardrail BLOCKED][/bold red] {verdict.reason}")
        return verdict.reason, verdict.risk_level, 0.0

    risk_color = "yellow" if verdict.risk_level == "MEDIUM" else "green"
    console.print(
        f"[cyan]⚙ [MCP Client -> Server][/cyan] Gọi tool [bold yellow]{tool_name}[/bold yellow] "
        f"tham số `{json.dumps(tool_args, ensure_ascii=False)}` "
        f"([{risk_color}]Risk: {verdict.risk_level}[/{risk_color}])"
    )
    t0 = time.perf_counter()
    raw_res = await mcp.call_tool(tool_name, tool_args)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    return extract_tool_text(raw_res), verdict.risk_level, elapsed_ms


def _build_offline_report(user_prompt: str, tool_outputs: list[tuple[str, str]]) -> str:
    report_lines = [
        "## 📊 BÁO CÁO QUẢN TRỊ & KIỂM TOÁN AN NINH (OFFLINE FALLBACK ENGINE)",
        f"- **Thời gian:** `{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- **Yêu cầu:** `{user_prompt}`",
        f"- **MCP Tools đã thực thi ({len(tool_outputs)}):** `{', '.join(t[0] for t in tool_outputs)}`",
        "---",
    ]
    for idx, (t_name, t_out) in enumerate(tool_outputs, 1):
        report_lines.append(f"### {idx}. Kết quả từ `{t_name}`")
        report_lines.append(t_out)
        report_lines.append("")
    return "\n".join(report_lines)


def _build_llm_prompt(user_prompt: str, tool_outputs: list[tuple[str, str]]) -> str:
    combined = "\n\n".join([f"### `{name}`:\n{out[:2200]}" for name, out in tool_outputs])[:5500]
    return (
        f"Yêu cầu: \"{user_prompt}\"\n\n"
        f"Dữ liệu thực tế từ MCP Tools:\n{combined}\n\n"
        "Trả lời súc tích, rõ ràng bằng tiếng Việt (Markdown): "
        "1) Tóm tắt hiện trạng, 2) Cảnh báo rủi ro (nếu có), 3) Đề xuất lệnh xử lý/Firewall cụ thể."
    )


def stream_synthesize_response(user_prompt: str, tool_outputs: list[tuple[str, str]], meta: dict):
    """
    Generator stream từng phần câu trả lời từ Gemini API theo thời gian thực (kiểu Gemini AI).
    Cập nhật meta['engine_used'] theo model thực tế đang chạy.
    """
    api_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    if api_key:
        try:
            from google.genai import types

            client = _get_genai_client(api_key)
            prompt_content = _build_llm_prompt(user_prompt, tool_outputs)

            for model_name in _get_models_to_try():
                try:
                    stream = client.models.generate_content_stream(
                        model=model_name,
                        contents=prompt_content,
                        config=types.GenerateContentConfig(
                            system_instruction=SYSTEM_PROMPT,
                            temperature=0.2,
                            max_output_tokens=900,
                        ),
                    )
                    yielded = False
                    for chunk in stream:
                        text = getattr(chunk, "text", None)
                        if text:
                            if not yielded:
                                meta["engine_used"] = f"Online ({model_name})"
                                yielded = True
                            yield text
                    if yielded:
                        return
                except Exception:
                    continue
        except Exception:
            pass

    meta["engine_used"] = "Offline Fallback Engine"
    yield _build_offline_report(user_prompt, tool_outputs)


async def synthesize_response_with_meta(user_prompt: str, tool_outputs: list[tuple[str, str]]) -> tuple[str, str]:
    """
    Step 3: Hybrid Synthesis Engine.
    Trả về: (report_markdown, engine_used)
    """
    api_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()

    if api_key:
        try:
            from google.genai import types

            client = _get_genai_client(api_key)
            prompt_content = _build_llm_prompt(user_prompt, tool_outputs)

            last_err = None
            for model_name in _get_models_to_try():
                try:
                    response = client.models.generate_content(
                        model=model_name,
                        contents=prompt_content,
                        config=types.GenerateContentConfig(
                            system_instruction=SYSTEM_PROMPT,
                            temperature=0.2,
                            max_output_tokens=900,
                        ),
                    )
                    if response and response.text:
                        return response.text, f"Online ({model_name})"
                except Exception as model_err:
                    last_err = model_err
                    continue
            if last_err:
                raise last_err
        except Exception as e:
            console.print(f"[yellow][!] Gemini API tạm không khả dụng ({e}). Chuyển sang Offline Fallback Engine.[/yellow]")

    return _build_offline_report(user_prompt, tool_outputs), "Offline Fallback Engine"


async def synthesize_response(user_prompt: str, tool_outputs: list[tuple[str, str]]) -> str:
    """Wrapper trả về nội dung báo cáo Markdown."""
    report, _ = await synthesize_response_with_meta(user_prompt, tool_outputs)
    return report


async def process_user_query(user_prompt: str, source: str = "CLI") -> str | None:
    """Xử lý trọn vẹn 4 bước Pipeline cho một câu lệnh tự nhiên."""
    # Layer 1: Input Guardrail
    input_check = check_user_input_guardrail(user_prompt)
    if not input_check.allowed:
        log_audit_event(
            source=source,
            prompt=user_prompt,
            status="BLOCKED",
            risk_level=input_check.risk_level,
            tools_called=[],
            note=input_check.matched_rule,
        )
        console.print(
            Panel(
                f"[bold red]{input_check.reason}[/bold red]",
                title=f"🛑 Layer 1 Guardrail Blocked (Risk: {input_check.risk_level})",
                border_style="red",
            )
        )
        return None

    console.print(f"[green]✓ [Layer 1 Guardrail][/green] PASS (Risk: {input_check.risk_level})")

    # Step 1: Intent Planner
    planned_calls = plan_tools_from_natural_language(user_prompt)
    tool_names = [name for name, _ in planned_calls]
    console.print(
        f"[magenta]🧠 [Intent Planner][/magenta] Kích hoạt [bold]{len(planned_calls)}[/bold] MCP Tools: `{tool_names}`"
    )

    # Step 2: Parallel MCP Tool Calling + Layer 2 Tool Guardrail (chạy song song để tăng tốc)
    results = await asyncio.gather(
        *(execute_mcp_tool_with_guardrail(tool_name, tool_args) for tool_name, tool_args in planned_calls)
    )
    tool_outputs: list[tuple[str, str]] = []
    highest_risk = "LOW"
    blocked_any = False

    for (tool_name, _), (output_text, risk_level, elapsed_ms) in zip(planned_calls, results):
        if risk_level == "CRITICAL":
            highest_risk = "CRITICAL"
            blocked_any = True
        elif risk_level == "MEDIUM" and highest_risk == "LOW":
            highest_risk = "MEDIUM"
        if elapsed_ms > 0:
            console.print(f"   [dim]↳ Hoàn tất `{tool_name}` trong {elapsed_ms:.0f} ms[/dim]")
        tool_outputs.append((tool_name, output_text))

    log_audit_event(
        source=source,
        prompt=user_prompt,
        status="BLOCKED" if blocked_any else "ALLOWED",
        risk_level=highest_risk,
        tools_called=tool_names,
        note="Thực thi hoàn tất qua FastMCP" if not blocked_any else "Bị chặn ở Layer 2 Tool Guardrail",
    )

    # Step 3 & 4: Synthesis & Markdown Audit Report
    _, llm_label = get_llm_status()
    console.print(f"[cyan]🤖 [Synthesizer][/cyan] Đang tổng hợp báo cáo ({llm_label})...")
    final_report = await synthesize_response(user_prompt, tool_outputs)
    console.print(Panel(Markdown(final_report), title="📋 Báo cáo Phân tích & Kiểm toán An ninh", border_style="green"))
    return final_report


async def show_registered_mcp_tools():
    """Hiển thị danh sách 11 công cụ đang đăng ký trên MCP Server."""
    tools = await mcp.list_tools()
    table = Table(title=f"🔧 Danh sách {len(tools)} MCP Tools (FastMCP Server)", show_lines=True)
    table.add_column("STT", justify="center", style="cyan", width=5)
    table.add_column("Tên Tool", style="bold yellow", width=28)
    table.add_column("Mô tả chức năng", style="white")

    for i, t in enumerate(tools, 1):
        desc = (t.description or "").strip().replace("\n", " ")
        table.add_row(str(i), t.name, desc)

    console.print(table)


def show_live_status():
    """Hiển thị nhanh bảng thông số sức khỏe máy chủ ngay trên Terminal."""
    m = get_structured_metrics()
    score_color = "green" if m["security_score"] >= 85 else ("yellow" if m["security_score"] >= 65 else "red")

    table = Table(title=f"📊 Trạng thái Máy chủ Thời gian thực ({m['hostname']} - {m['os_info']})", show_lines=True)
    table.add_column("Chỉ số", style="bold cyan", width=24)
    table.add_column("Giá trị hiện tại", style="white")

    table.add_row("Điểm An ninh / Sức khỏe", f"[bold {score_color}]{m['security_score']}/100 ({m['security_grade']})[/bold {score_color}]")
    table.add_row("CPU Usage", f"{m['cpu_percent']}% ({m['cpu_cores_physical']} cores / {m['cpu_cores_logical']} threads)")
    table.add_row("RAM Usage", f"{m['ram_percent']}% ({m['ram_used_gb']} / {m['ram_total_gb']} GB) | Swap: {m['swap_percent']}%")
    table.add_row("Disk Usage (/)", f"{m['disk_percent']}% (Trống: {m['disk_free_gb']} / {m['disk_total_gb']} GB)")
    table.add_row("Listening Ports", f"{m['listen_ports_count']} cổng (Cổng nhạy cảm mở Public: {m['risky_ports_count']})")
    table.add_row("Uptime", m["uptime"])
    table.add_row("Đánh giá nhanh", " ; ".join(m["security_notes"]))
    console.print(table)


def show_audit_history_table():
    """Hiển thị lịch sử kiểm duyệt Guardrails & Audit Log gần nhất."""
    entries = read_audit_history(limit=15)
    if not entries:
        console.print("[dim]Chưa có nhật ký kiểm toán nào được ghi nhận.[/dim]")
        return

    table = Table(title="🛡️ Nhật ký Kiểm duyệt Guardrails & Audit Log (15 gần nhất)", show_lines=True)
    table.add_column("Thời gian", style="cyan", width=19)
    table.add_column("Nguồn", style="magenta", width=9)
    table.add_column("Trạng thái", width=10)
    table.add_column("Risk", width=10)
    table.add_column("Yêu cầu / Tools", style="white")

    for e in entries:
        st_color = "red" if e["status"] == "BLOCKED" else "green"
        tools_str = ", ".join(e.get("tools_called") or []) or "-"
        table.add_row(
            e["timestamp"],
            e["source"],
            f"[{st_color}]{e['status']}[/{st_color}]",
            e["risk_level"],
            f"{e['prompt']}\n[dim]Tools: {tools_str} | {e.get('note', '')}[/dim]",
        )
    console.print(table)


async def interactive_terminal():
    """Giao diện Terminal tương tác trực tiếp."""
    _, llm_label = get_llm_status()
    docker_ready = is_docker_sandbox_ready("agent-sandbox")
    sandbox_label = "Docker Zero-Trust Ready" if docker_ready else "Local Fallback Mode"

    console.print(
        Panel.fit(
            "[bold cyan]LINUXSECAGENT — AGENTIC AI WITH MCP TERMINAL CLI[/bold cyan]\n"
            f"• [bold]LLM Engine:[/bold] [green]{llm_label}[/green]   "
            f"• [bold]Sandbox:[/bold] [yellow]{sandbox_label}[/yellow]   "
            f"• [bold]Guardrails:[/bold] [bright_cyan]Dual-Layer Active[/bright_cyan]\n\n"
            "[dim]Nhập trực tiếp câu lệnh tự nhiên (Tiếng Việt / English), hoặc dùng lệnh nội bộ:[/dim]\n"
            "[cyan]status[/cyan] (xem thông số máy) | [cyan]tools[/cyan] (xem 11 MCP tools) | "
            "[cyan]history[/cyan] (nhật ký Guardrail) | [cyan]export[/cyan] (lưu báo cáo .md) | [cyan]exit[/cyan]",
            border_style="bright_blue",
        )
    )

    last_report: str | None = None

    while True:
        try:
            user_input = console.input("\n[bold green]LinuxAdmin@Agent[/bold green][bold white]:~$ [/bold white]").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[yellow]Đã thoát Agent CLI.[/yellow]")
            break

        if not user_input:
            continue
        cmd_low = user_input.lower()
        if cmd_low in ("exit", "quit", "q"):
            break
        if cmd_low == "tools":
            await show_registered_mcp_tools()
            continue
        if cmd_low == "status":
            show_live_status()
            continue
        if cmd_low == "history":
            show_audit_history_table()
            continue
        if cmd_low == "clear":
            console.clear()
            continue
        if cmd_low == "export":
            if not last_report:
                console.print("[yellow]Chưa có báo cáo nào để xuất. Hãy chạy một câu lệnh kiểm toán trước.[/yellow]")
            else:
                fname = f"security_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
                out_path = os.path.join(PROJECT_DIR, fname)
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(last_report)
                console.print(f"[green]✓ Đã xuất báo cáo Markdown tại: {out_path}[/green]")
            continue

        report = await process_user_query(user_input, source="CLI")
        if report:
            last_report = report


async def main():
    parser = argparse.ArgumentParser(
        description="Linux MCP AI Agent CLI - Nhập trực tiếp câu lệnh tự nhiên trên Terminal"
    )
    parser.add_argument(
        "prompt",
        nargs="*",
        help="Câu lệnh tự nhiên truyền thẳng từ Terminal (nếu bỏ trống sẽ vào chế độ tương tác)",
    )
    parser.add_argument("-q", "--query", type=str, help="Câu lệnh tự nhiên cần thực thi")
    parser.add_argument("--list-tools", action="store_true", help="Liệt kê danh sách các MCP Tools")
    parser.add_argument("--status", action="store_true", help="Hiển thị bảng thông số sức khỏe máy chủ")
    args = parser.parse_args()

    if args.list_tools:
        await show_registered_mcp_tools()
        return

    if args.status:
        show_live_status()
        return

    direct_prompt = args.query or (" ".join(args.prompt).strip() if args.prompt else "")
    if direct_prompt:
        await process_user_query(direct_prompt, source="CLI")
        return

    await interactive_terminal()


if __name__ == "__main__":
    asyncio.run(main())
