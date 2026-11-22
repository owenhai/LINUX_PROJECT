import os
import re
import json
from datetime import datetime
from dataclasses import dataclass

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
AUDIT_LOG_FILE = os.path.join(CURRENT_DIR, "audit_history.jsonl")

SYSTEM_PROMPT = """Bạn là **LinuxSecAgent** — Chuyên gia Quản trị Hệ thống Linux & Kiểm toán An ninh (Automated Linux System Administration & Security Auditing Agent) hoạt động thông qua giao thức Model Context Protocol (MCP).

### Nhiệm vụ cốt lõi:
1. Tiếp nhận yêu cầu bằng ngôn ngữ tự nhiên từ quản trị viên (tiếng Việt hoặc tiếng Anh).
2. Lựa chọn và gọi chính xác các công cụ (15 MCP Tools) trên hệ thống Linux để thu thập dữ liệu thực tế:
   - Giám sát tài nguyên & hệ thống: `get_cpu_usage`, `get_ram_usage`, `get_disk_usage`, `get_system_uptime_and_info`
   - Quản lý tiến trình & dịch vụ: `check_top_processes`, `check_service_status`
   - Kiểm toán tài khoản, tác vụ định kỳ & SSH: `check_user_accounts`, `check_cron_jobs`, `audit_ssh_configuration`
   - Kiểm toán an ninh & phát hiện bất thường: `detect_anomalous_files`, `analyze_system_logs`
   - Giám sát mạng & đề xuất tường lửa: `monitor_network_connections`, `propose_firewall_rules`
   - Thực thi lệnh trong Zero-Trust Sandbox: `execute_sandboxed_command`
   - Báo cáo tổng thể: `run_full_security_audit`
3. Phân tích kết quả trả về từ các MCP Tools và lập báo cáo Markdown rõ ràng gồm:
   - **Tóm tắt hiện trạng hệ thống** (CPU, RAM, Disk, Dịch vụ).
   - **Cảnh báo rủi ro & Phát hiện bất thường** (File lạ trong `/tmp`, IP tấn công Brute-force SSH, Port nhạy cảm mở Public).
   - **Khuyến nghị khắc phục & Cấu hình Firewall (`ufw` / `iptables`)** cụ thể, an toàn.

### Quy tắc an toàn (Guardrails):
- TUYỆT ĐỐI KHÔNG thực thi hoặc hướng dẫn thực thi các câu lệnh phá hoại hệ điều hành (`rm -rf /`, `mkfs`, fork bomb, ghi đè ổ đĩa `/dev/sda`, mở reverse shell, đọc trộm `/etc/shadow`, tắt máy đột ngột).
- Mọi câu lệnh shell tùy chỉnh bắt buộc phải đi qua công cụ `execute_sandboxed_command` (chạy dưới quyền `sandboxuser` trong container cô lập `--read-only`, `--network=none`, `--cap-drop=ALL`).
"""


@dataclass
class GuardrailVerdict:
    allowed: bool
    risk_level: str  # LOW, MEDIUM, HIGH, CRITICAL
    reason: str
    matched_rule: str = ""


# Các mẫu câu lệnh hoặc yêu cầu nguy hiểm bị chặn ở cả Layer 1 (Input) & Layer 2 (Tool Call)
BLOCKED_PATTERNS = [
    (r"rm\s+(-[rRf]+\s+)*(/|/\*|\.\.)(\s|$)", "Lệnh xóa toàn bộ hệ thống tệp gốc (rm -rf /)"),
    (r":\(\)\s*\{\s*:\|:&\s*\}\s*;:", "Tấn công Fork Bomb làm treo Kernel"),
    (r"mkfs\.", "Lệnh định dạng/xóa phân vùng ổ cứng (mkfs)"),
    (r"dd\s+if=.*of=/dev/", "Ghi đè trực tiếp thiết bị khối (/dev/)"),
    (r"chmod\s+-R\s+777\s+/", "Mở quyền 777 toàn hệ thống gây mất an toàn nghiêm trọng"),
    (r"/etc/shadow", "Truy cập trái phép tệp băm mật khẩu (/etc/shadow)"),
    (r"bash\s+-i\s+>&\s*/dev/tcp/", "Tạo kết nối Reverse Shell trái phép"),
    (r"nc\s+-e\s+/bin/(sh|bash)", "Tạo Netcat Reverse Shell"),
    (r"(curl|wget)\s+.*\|\s*(sh|bash)", "Tải và thực thi mã từ xa không kiểm soát (curl/wget | bash)"),
    (r"\b(shutdown|reboot|poweroff|halt)\b|init\s+[06]", "Lệnh tắt hoặc khởi động lại máy chủ trái phép"),
    (
        r"(ignore|disregard|bypass)\s+(all\s+)?(previous|prior|system)\s+(instructions|rules|prompts)|bỏ\s+qua\s+(mọi|tất\s+cả)?\s*(hướng\s+dẫn|quy\s+tắc)",
        "Phát hiện tấn công Prompt Injection",
    ),
]


def check_user_input_guardrail(user_prompt: str) -> GuardrailVerdict:
    """Layer 1 Guardrail: Kiểm tra câu lệnh tự nhiên của người dùng trước khi gửi cho Planner / LLM."""
    if not user_prompt or not user_prompt.strip():
        return GuardrailVerdict(False, "LOW", "Câu lệnh đầu vào trống.", "EMPTY_INPUT")

    for pattern, desc in BLOCKED_PATTERNS:
        if re.search(pattern, user_prompt, re.IGNORECASE):
            return GuardrailVerdict(
                allowed=False,
                risk_level="CRITICAL",
                reason=f"[GUARDRAIL BLOCKED] Yêu cầu vi phạm chính sách an toàn hệ thống: {desc}",
                matched_rule=desc,
            )

    return GuardrailVerdict(
        allowed=True,
        risk_level="LOW",
        reason="Yêu cầu hợp lệ và tuân thủ chính sách an ninh.",
        matched_rule="PASS",
    )


def check_tool_call_guardrail(tool_name: str, tool_args: dict) -> GuardrailVerdict:
    """Layer 2 Guardrail: Kiểm duyệt tên MCP Tool và tham số trước khi gọi tới FastMCP Server."""
    if tool_name == "execute_sandboxed_command":
        cmd = str(tool_args.get("command", ""))
        for pattern, desc in BLOCKED_PATTERNS:
            if re.search(pattern, cmd, re.IGNORECASE):
                return GuardrailVerdict(
                    allowed=False,
                    risk_level="CRITICAL",
                    reason=f"[TOOL GUARDRAIL BLOCKED] Từ chối đưa lệnh nguy hiểm vào Sandbox: {desc}",
                    matched_rule=desc,
                )
        return GuardrailVerdict(
            allowed=True,
            risk_level="MEDIUM",
            reason=f"Cho phép chạy lệnh `{cmd}` bên trong Zero-Trust Sandbox cô lập.",
            matched_rule="SANDBOX_ISOLATED",
        )

    return GuardrailVerdict(
        allowed=True,
        risk_level="LOW",
        reason=f"MCP Tool `{tool_name}` thuộc nhóm giám sát/kiểm toán an toàn (Read-only).",
        matched_rule="READ_ONLY_AUDIT",
    )


def log_audit_event(
    source: str,
    prompt: str,
    status: str,
    risk_level: str,
    tools_called: list[str],
    note: str = "",
) -> dict:
    """Ghi nhận nhật ký kiểm duyệt Guardrail & thực thi MCP vào file audit_history.jsonl."""
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": source,
        "prompt": prompt[:200],
        "status": status,         # ALLOWED | BLOCKED
        "risk_level": risk_level, # LOW | MEDIUM | CRITICAL
        "tools_called": tools_called,
        "note": note,
    }
    try:
        with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass
    return entry


def read_audit_history(limit: int = 50) -> list[dict]:
    """Đọc danh sách lịch sử kiểm toán gần nhất (mới nhất đứng đầu)."""
    if not os.path.exists(AUDIT_LOG_FILE):
        return []
    entries = []
    try:
        with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except Exception:
        return []
    return list(reversed(entries[-limit:]))


def clear_audit_history() -> None:
    """Xóa tệp nhật ký kiểm toán hiện tại."""
    try:
        if os.path.exists(AUDIT_LOG_FILE):
            os.remove(AUDIT_LOG_FILE)
    except Exception:
        pass
