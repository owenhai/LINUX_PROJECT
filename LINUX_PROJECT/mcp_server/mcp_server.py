import os
import sys
import json
from fastmcp import FastMCP

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, ".."))
for path_item in (CURRENT_DIR, PROJECT_ROOT):
    if path_item not in sys.path:
        sys.path.insert(0, path_item)

from system_tools import (
    collect_cpu_metrics,
    collect_ram_metrics,
    collect_disk_metrics,
    inspect_top_processes,
    inspect_service_status,
    analyze_logs,
    monitor_network,
    scan_anomalous_files,
    generate_firewall_recommendations,
    inspect_user_accounts,
    inspect_cron_jobs,
    inspect_ssh_configuration,
    collect_system_info_and_updates,
)
from sandbox.sandbox_runner import run_command_in_sandbox

mcp = FastMCP("LinuxResourceAndSecurityMonitor")


@mcp.tool()
def get_cpu_usage() -> str:
    """Lấy thông tin phần trăm sử dụng CPU, số nhân và Load Average hiện tại của hệ thống Linux."""
    return collect_cpu_metrics()


@mcp.tool()
def get_ram_usage() -> str:
    """Lấy thông tin mức độ sử dụng RAM (Memory) và Swap hiện tại của máy chủ."""
    return collect_ram_metrics()


@mcp.tool()
def get_disk_usage() -> str:
    """Kiểm tra dung lượng ổ cứng các phân vùng trên máy chủ và cảnh báo nếu sắp đầy."""
    return collect_disk_metrics()


@mcp.tool()
def get_system_uptime_and_info() -> str:
    """Lấy thông tin tổng quan hệ điều hành (OS/Distro), phiên bản Kernel, Uptime và tình trạng gói cập nhật bảo mật."""
    return collect_system_info_and_updates()


@mcp.tool()
def check_top_processes(limit: int = 10, sort_by: str = "cpu") -> str:
    """
    Kiểm tra danh sách tiến trình (processes) đang tiêu thụ nhiều CPU hoặc RAM nhất,
    đồng thời phát hiện các tiến trình đáng ngờ.
    """
    return inspect_top_processes(limit=limit, sort_by=sort_by)


@mcp.tool()
def check_service_status(service_name: str = "all") -> str:
    """
    Kiểm tra trạng thái hoạt động của các dịch vụ hệ thống Linux (ssh, ufw, docker, cron, nginx...).
    Truyền 'all' để kiểm tra toàn bộ các dịch vụ quan trọng.
    """
    return inspect_service_status(service_name=service_name)


@mcp.tool()
def check_user_accounts() -> str:
    """
    Kiểm toán tài khoản người dùng & quyền quản trị trên Linux: phiên đăng nhập hiện tại,
    user có shell đăng nhập, phát hiện tài khoản UID=0 ngoài root và thành viên nhóm sudo/wheel/docker.
    """
    return inspect_user_accounts()


@mcp.tool()
def check_cron_jobs() -> str:
    """
    Kiểm tra các tác vụ chạy định kỳ (crontab, /etc/cron.d, /etc/cron.daily) để phát hiện
    mã độc cài cắm chạy ngầm (Persistence / Backdoor).
    """
    return inspect_cron_jobs()


@mcp.tool()
def audit_ssh_configuration() -> str:
    """
    Kiểm toán cấu hình OpenSSH Server (/etc/ssh/sshd_config) theo chuẩn bảo mật:
    PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, X11Forwarding và cổng SSH.
    """
    return inspect_ssh_configuration()


@mcp.tool()
def analyze_system_logs(log_type: str = "auth", lines: int = 50) -> str:
    """
    Phân tích log hệ thống Linux (auth.log, syslog, journalctl) để phát hiện đăng nhập thất bại,
    tấn công Brute-force SSH hoặc lỗi thực thi đặc quyền (sudo).
    """
    return analyze_logs(log_type=log_type, lines_count=lines)


@mcp.tool()
def monitor_network_connections() -> str:
    """
    Giám sát các kết nối mạng hiện tại, liệt kê các cổng (ports) đang mở LISTEN,
    kết nối ESTABLISHED và cảnh báo các cổng dịch vụ nhạy cảm mở ra ngoài.
    """
    return monitor_network()


@mcp.tool()
def detect_anomalous_files(target_dir: str = "/tmp") -> str:
    """
    Quét và phát hiện các file bất thường trong thư mục hệ thống (mặc định: /tmp):
    bao gồm file ẩn (.hidden), file quyền 777 (world-writable), SUID/SGID và script khả nghi.
    """
    return scan_anomalous_files(target_dir=target_dir)


@mcp.tool()
def propose_firewall_rules(
    suspicious_ips: str = "",
    allowed_ports: str = "22,80,443",
) -> str:
    """
    Tự động phân tích các cổng đang mở thực tế trên máy chủ và IP bất thường từ log
    để đề xuất bộ quy tắc cấu hình tường lửa (UFW và iptables).
    """
    return generate_firewall_recommendations(
        suspicious_ips=suspicious_ips,
        allowed_ports=allowed_ports,
    )


@mcp.tool()
def execute_sandboxed_command(command: str) -> str:
    """
    Thực thi một câu lệnh Linux bên trong môi trường Zero-Trust Sandbox cô lập
    (Non-root user, Read-only FS, Cap-drop ALL, Network isolated, cgroups CPU/RAM limit).
    """
    result = run_command_in_sandbox(command)
    return json.dumps(result, indent=2, ensure_ascii=False)


@mcp.tool()
def run_full_security_audit() -> str:
    """
    Thực hiện kiểm toán toàn diện hệ thống Linux (15 MCP Tools):
    OS/Kernel, Tài nguyên, Tiến trình, Dịch vụ, Tài khoản/Sudo, Cron Jobs, Cấu hình SSH,
    File bất thường, Log an ninh, Giám sát Mạng và Đề xuất Firewall.
    """
    sections = [
        "======================================================================",
        "   BÁO CÁO TỔNG HỢP QUẢN TRỊ HỆ THỐNG & KIỂM TOÁN AN NINH LINUX",
        "======================================================================",
        "\n[1] THÔNG TIN HỆ ĐIỀU HÀNH, KERNEL & UPTIME",
        collect_system_info_and_updates(),
        "\n[2] TÀI NGUYÊN MÁY CHỦ (CPU & RAM & DISK)",
        collect_cpu_metrics(),
        collect_ram_metrics(),
        collect_disk_metrics(),
        "\n[3] RÀ SOÁT TIẾN TRÌNH & DỊCH VỤ",
        inspect_top_processes(limit=8, sort_by="cpu"),
        inspect_service_status("all"),
        "\n[4] KIỂM TOÁN TÀI KHOẢN, CRON JOBS & CẤU HÌNH SSH",
        inspect_user_accounts(),
        inspect_cron_jobs(),
        inspect_ssh_configuration(),
        "\n[5] PHÁT HIỆN FILE BẤT THƯỜNG",
        scan_anomalous_files("/tmp"),
        "\n[6] PHÂN TÍCH LOG AN NINH (AUTH/SYSLOG)",
        analyze_logs("auth", lines_count=50),
        "\n[7] GIÁM SÁT MẠNG & CỔNG MỞ",
        monitor_network(),
        "\n[8] ĐỀ XUẤT CẤU HÌNH FIREWALL TỰ ĐỘNG",
        generate_firewall_recommendations(),
    ]
    return "\n".join(sections)


if __name__ == "__main__":
    print("MCP Server (FastMCP - 15 Linux Admin & Security Auditing Tools) đang chạy... (Nhấn Ctrl+C để thoát)")
    mcp.run()
