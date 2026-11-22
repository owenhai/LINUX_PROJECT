import os
import sys
import stat
import shutil
import platform
import subprocess
from datetime import datetime
import psutil

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from sandbox.sandbox_runner import run_command_in_sandbox


def collect_cpu_metrics() -> str:
    """Thu thập thông số CPU thực tế (%, số nhân, tần số, load average)."""
    cpu_percent = psutil.cpu_percent(interval=0.1)
    logical_cores = psutil.cpu_count(logical=True)
    physical_cores = psutil.cpu_count(logical=False) or logical_cores

    freq_info = ""
    try:
        freq = psutil.cpu_freq()
        if freq and freq.current:
            freq_info = f" | Xung nhịp: {freq.current:.0f} MHz"
    except Exception:
        pass

    load_str = ""
    if hasattr(os, "getloadavg"):
        try:
            l1, l5, l15 = os.getloadavg()
            load_str = f" | Load Average (1m/5m/15m): {l1:.2f}, {l5:.2f}, {l15:.2f}"
        except Exception:
            pass

    status = "BÌNH THƯỜNG"
    if cpu_percent >= 85:
        status = "CẢNH BÁO CAO (Overload)"
    elif cpu_percent >= 65:
        status = "TRUNG BÌNH - CAO"

    return (
        f"CPU Usage: {cpu_percent}% [{status}] "
        f"(Cores: {physical_cores} vật lý / {logical_cores} luồng{freq_info}{load_str})"
    )


def collect_ram_metrics() -> str:
    """Thu thập thông số bộ nhớ RAM và Swap thực tế."""
    ram = psutil.virtual_memory()
    swap = psutil.swap_memory()

    used_gb = ram.used / (1024 ** 3)
    avail_gb = ram.available / (1024 ** 3)
    total_gb = ram.total / (1024 ** 3)
    swap_used_gb = swap.used / (1024 ** 3)
    swap_total_gb = swap.total / (1024 ** 3)

    status = "BÌNH THƯỜNG"
    if ram.percent >= 85:
        status = "NGUY HIỂM (Sắp tràn RAM)"
    elif ram.percent >= 70:
        status = "CẢNH BÁO (Sử dụng cao)"

    return (
        f"RAM Usage: {ram.percent}% [{status}] "
        f"(Đã dùng: {used_gb:.2f} GB / Khả dụng: {avail_gb:.2f} GB / Tổng: {total_gb:.2f} GB) | "
        f"Swap: {swap.percent}% ({swap_used_gb:.2f} GB / {swap_total_gb:.2f} GB)"
    )


def collect_disk_metrics() -> str:
    """Kiểm tra dung lượng các phân vùng ổ cứng trên máy chủ."""
    lines = ["=== THÔNG TIN PHÂN VÙNG Ổ CỨNG (DISK USAGE) ==="]
    warnings = []

    partitions = psutil.disk_partitions(all=False)
    for part in partitions:
        if "cdrom" in part.opts or part.fstype == "":
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
            total_gb = usage.total / (1024 ** 3)
            used_gb = usage.used / (1024 ** 3)
            free_gb = usage.free / (1024 ** 3)
            flag = " [CẢNH BÁO ĐẦY >85%]" if usage.percent >= 85 else ""
            if usage.percent >= 85:
                warnings.append(f"Phân vùng {part.mountpoint} đạt {usage.percent}%!")
            lines.append(
                f"- Mount `{part.mountpoint}` ({part.fstype}): {usage.percent}% "
                f"(Đã dùng: {used_gb:.2f} GB / Trống: {free_gb:.2f} GB / Tổng: {total_gb:.2f} GB){flag}"
            )
        except PermissionError:
            continue

    if warnings:
        lines.append("\n[!] CẢNH BÁO DUNG LƯỢNG: " + "; ".join(warnings))
    return "\n".join(lines)


def inspect_top_processes(limit: int = 10, sort_by: str = "cpu") -> str:
    """Liệt kê các tiến trình tiêu thụ nhiều CPU/RAM nhất và rà soát tiến trình khả nghi (tối ưu tốc độ)."""
    procs = []
    suspicious_keywords = ["xmrig", "minerd", "cryptonight", "ncat", "netcat", "/tmp/."]
    suspicious_found = []

    # Chỉ đọc các thuộc tính nhẹ cho toàn bộ tiến trình để đạt tốc độ < 100ms
    for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent"]):
        try:
            info = p.info
            procs.append(info)
            name_low = (info.get("name") or "").lower()
            for kw in suspicious_keywords:
                if kw in name_low:
                    suspicious_found.append(
                        f"PID {info.get('pid')} ({info.get('name')}) chạy bởi {info.get('username')}: khớp dấu hiệu `{kw}`"
                    )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    key_field = "memory_percent" if sort_by.lower() in ("ram", "mem", "memory") else "cpu_percent"
    procs.sort(key=lambda x: x.get(key_field) or 0.0, reverse=True)

    top_list = procs[: max(1, min(limit, 30))]
    lines = [f"=== TOP {len(top_list)} TIẾN TRÌNH THEO {sort_by.upper()} ==="]

    for idx, p in enumerate(top_list, 1):
        pid = p.get("pid")
        name = p.get("name") or "unknown"
        user = p.get("username") or "system"
        cpu_p = p.get("cpu_percent") or 0.0
        mem_p = p.get("memory_percent") or 0.0
        cmd_str = name
        try:
            cl = psutil.Process(pid).cmdline()
            if cl:
                cmd_str = " ".join(cl)[:80]
                cmd_low = cmd_str.lower()
                for kw in suspicious_keywords:
                    if kw in cmd_low:
                        suspicious_found.append(f"PID {pid} ({name}): cmdline khớp `{kw}`")
        except Exception:
            pass

        lines.append(
            f"{idx}. PID {pid:<6} | {name:<22} | CPU: {cpu_p:>5.1f}% | RAM: {mem_p:>5.1f}% | User: {user} | Cmd: `{cmd_str}`"
        )

    if suspicious_found:
        lines.append("\n[!] PHÁT HIỆN TIẾN TRÌNH ĐÁNG NGỜ:")
        for s in set(suspicious_found):
            lines.append(f"  - {s}")
    else:
        lines.append("\n[+] Đánh giá an ninh tiến trình: Không phát hiện tiến trình bất thường.")

    return "\n".join(lines)


def inspect_service_status(service_name: str = "all") -> str:
    """Kiểm tra trạng thái dịch vụ hệ thống qua systemctl hoặc bảng tiến trình."""
    core_services = ["ssh", "sshd", "ufw", "docker", "cron", "rsyslog", "systemd-journald", "nginx"]
    target_services = core_services if service_name.lower() in ("all", "*", "") else [service_name]

    is_linux = platform.system().lower() == "linux"
    lines = ["=== TRẠNG THÁI DỊCH VỤ HỆ THỐNG (SERVICE STATUS) ==="]

    if is_linux and shutil.which("systemctl"):
        for svc in target_services:
            try:
                res = subprocess.run(
                    ["systemctl", "is-active", svc],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                state = res.stdout.strip() or "inactive"
                icon = "[RUNNING]" if state == "active" else "[INACTIVE]"
                lines.append(f"- Dịch vụ `{svc}`: {icon} (systemctl: {state})")
            except Exception as e:
                lines.append(f"- Dịch vụ `{svc}`: Không thể kiểm tra ({e})")
    else:
        running_names = {p.info["name"].lower() for p in psutil.process_iter(["name"]) if p.info.get("name")}
        for svc in target_services:
            matched = any(svc.lower() in rname for rname in running_names)
            state_str = "[RUNNING]" if matched else "[INACTIVE]"
            lines.append(f"- Dịch vụ `{svc}`: {state_str}")

    return "\n".join(lines)


def _read_system_log_lines(log_type: str = "auth", lines_count: int = 50) -> tuple[str, list[str]]:
    """Đọc trực tiếp file log hệ thống Linux hoặc journalctl."""
    log_paths = {
        "auth": ["/var/log/auth.log", "/var/log/secure"],
        "syslog": ["/var/log/syslog", "/var/log/messages"],
    }
    selected_paths = log_paths.get(log_type.lower(), ["/var/log/auth.log", "/var/log/syslog"])

    for path in selected_paths:
        if os.path.exists(path) and os.access(path, os.R_OK):
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    all_l = f.readlines()
                    return path, [l.strip() for l in all_l[-lines_count:] if l.strip()]
            except Exception:
                continue

    if shutil.which("journalctl"):
        try:
            res = subprocess.run(
                ["journalctl", "-n", str(lines_count), "--no-pager"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0 and res.stdout.strip():
                return "journalctl", [l.strip() for l in res.stdout.splitlines() if l.strip()]
        except Exception:
            pass

    if shutil.which("dmesg"):
        try:
            res = subprocess.run(
                ["dmesg", "--time-format=iso"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0 and res.stdout.strip():
                out_lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
                return "dmesg", out_lines[-lines_count:]
        except Exception:
            pass

    return "unavailable", []


def extract_suspicious_ips_from_logs(lines_count: int = 100) -> list[str]:
    """Trích xuất danh sách IP đăng nhập thất bại thực tế từ log hệ thống."""
    _, raw_lines = _read_system_log_lines("auth", lines_count=lines_count)
    ips = set()
    for line in raw_lines:
        low = line.lower()
        if "failed password" in low or "invalid user" in low or "authentication failure" in low:
            parts = line.split()
            if "from" in parts:
                idx = parts.index("from")
                if idx + 1 < len(parts):
                    ips.add(parts[idx + 1])
    return sorted(ips)


def analyze_logs(log_type: str = "auth", lines_count: int = 50) -> str:
    """Phân tích nhật ký hệ thống Linux thực tế (/var/log/auth.log, /var/log/syslog, journalctl)."""
    source_used, raw_lines = _read_system_log_lines(log_type=log_type, lines_count=lines_count)

    if not raw_lines:
        return (
            "=== KẾT QUẢ PHÂN TÍCH LOG HỆ THỐNG ===\n"
            "- Không đọc được `/var/log/auth.log`, `/var/log/syslog` hoặc `journalctl` "
            "(cần chạy trên Linux hoặc cấp quyền đọc nhóm `adm` / `sudo`)."
        )

    failed_ssh = [
        l for l in raw_lines
        if "failed password" in l.lower() or "invalid user" in l.lower() or "authentication failure" in l.lower()
    ]
    sudo_events = [l for l in raw_lines if "sudo:" in l.lower() or "command=" in l.lower()]
    error_events = [l for l in raw_lines if any(k in l.lower() for k in ["error", "fail", "denied", "segfault"])]

    attacker_ips = extract_suspicious_ips_from_logs(lines_count=lines_count)

    report = [
        f"=== KẾT QUẢ PHÂN TÍCH LOG HỆ THỐNG (Nguồn: `{source_used}`) ===",
        f"- Tổng số dòng log đã đọc: {len(raw_lines)}",
        f"- Sự kiện xác thực thất bại (Failed Auth/SSH): {len(failed_ssh)}",
        f"- Sự kiện thực thi sudo/privilege: {len(sudo_events)}",
        f"- Sự kiện cảnh báo/lỗi (Error/Denied): {len(error_events)}",
    ]

    if attacker_ips:
        report.append(f"- [!] Phát hiện IP đăng nhập thất bại: {', '.join(attacker_ips)}")

    if failed_ssh:
        report.append("\n--- Các dòng log xác thực thất bại gần nhất ---")
        for item in failed_ssh[-5:]:
            report.append(f"  * {item}")

    if sudo_events:
        report.append("\n--- Các dòng log Sudo gần nhất ---")
        for item in sudo_events[-5:]:
            report.append(f"  * {item}")

    if not failed_ssh and not sudo_events:
        report.append("\n--- 5 dòng log hệ thống mới nhất ---")
        for item in raw_lines[-5:]:
            report.append(f"  * {item}")

    return "\n".join(report)


def monitor_network() -> str:
    """Giám sát kết nối mạng, các cổng đang mở LISTEN và kết nối ESTABLISHED thực tế."""
    lines = ["=== GIÁM SÁT MẠNG & CỔNG ĐANG MỞ (NETWORK & LISTENING PORTS) ==="]
    listening_ports = []
    established_conns = []

    try:
        conns = psutil.net_connections(kind="inet")
        for c in conns:
            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "-"
            raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "-"
            pid = c.pid or "-"
            proc_name = "unknown"
            if c.pid:
                try:
                    proc_name = psutil.Process(c.pid).name()
                except Exception:
                    pass

            if c.status == psutil.CONN_LISTEN:
                listening_ports.append((c.laddr.port, laddr, pid, proc_name))
            elif c.status == psutil.CONN_ESTABLISHED:
                established_conns.append((laddr, raddr, pid, proc_name))
    except psutil.AccessDenied:
        lines.append("[!] Quyền truy cập hạn chế một số socket hệ thống (chạy sudo trên Linux để xem đầy đủ PID).")
    except Exception as e:
        lines.append(f"[!] Lỗi đọc socket: {e}")

    seen_ports = set()
    unique_listen = []
    for port, laddr, pid, pname in sorted(listening_ports, key=lambda x: x[0]):
        if (port, laddr) not in seen_ports:
            seen_ports.add((port, laddr))
            unique_listen.append((port, laddr, pid, pname))

    lines.append(f"\n1. Các cổng đang lắng nghe (LISTEN): {len(unique_listen)} cổng")
    risky_ports = {21: "FTP", 23: "Telnet", 3306: "MySQL", 4444: "ReverseShell/Metasploit", 6379: "Redis", 5432: "PostgreSQL"}
    detected_risky = []

    for port, laddr, pid, pname in unique_listen[:25]:
        risk_note = ""
        if port in risky_ports and not laddr.startswith("127.0.0.1") and not laddr.startswith("::1"):
            risk_note = f" [CẢNH BÁO: Cổng {risky_ports[port]} mở toàn cục]"
            detected_risky.append(f"Port {port} ({risky_ports[port]} - {laddr}) bởi {pname}")
        lines.append(f"   - Port {port:<5} ({laddr:<20}) | PID: {str(pid):<6} | Process: {pname}{risk_note}")

    lines.append(f"\n2. Kết nối đang thiết lập (ESTABLISHED): {len(established_conns)} kết nối")
    for laddr, raddr, pid, pname in established_conns[:10]:
        lines.append(f"   - {laddr:<22} -> {raddr:<22} | PID: {str(pid):<6} ({pname})")

    net_io = psutil.net_io_counters()
    sent_mb = net_io.bytes_sent / (1024 ** 2)
    recv_mb = net_io.bytes_recv / (1024 ** 2)
    lines.append(f"\n3. Lưu lượng I/O Mạng: Đã gửi {sent_mb:.2f} MB | Đã nhận {recv_mb:.2f} MB")

    if detected_risky:
        lines.append("\n[!] CẢNH BÁO CỔNG NHẠY CẢM MỞ PUBLIC: " + "; ".join(detected_risky))
    return "\n".join(lines)


def scan_anomalous_files(target_dir: str = "/tmp") -> str:
    """Quét và phát hiện các file bất thường trong thư mục chỉ định trên máy."""
    scan_path = target_dir
    if not os.path.exists(scan_path):
        import tempfile
        scan_path = tempfile.gettempdir()

    anomalies = []
    scanned_count = 0
    suspicious_exts = (".sh", ".elf", ".bin", ".pl", ".php", ".py", ".exe", ".bat", ".ps1")

    try:
        for root, dirs, files in os.walk(scan_path):
            if scanned_count > 500:
                break
            for fname in files:
                scanned_count += 1
                if scanned_count > 500:
                    break
                fpath = os.path.join(root, fname)
                try:
                    st = os.stat(fpath)
                    mode = st.st_mode

                    if fname.startswith("."):
                        anomalies.append(f"[Hidden File] `{fpath}`")

                    if mode & stat.S_ISUID:
                        anomalies.append(f"[SUID Bit Set] `{fpath}`")
                    if mode & stat.S_ISGID:
                        anomalies.append(f"[SGID Bit Set] `{fpath}`")

                    if platform.system().lower() == "linux" and (mode & stat.S_IWOTH):
                        anomalies.append(f"[World-Writable 777] `{fpath}`")

                    if fname.lower().endswith(suspicious_exts):
                        mtime_str = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                        anomalies.append(
                            f"[Executable/Script] `{fpath}` (Sửa đổi: {mtime_str}, Size: {st.st_size} bytes)"
                        )
                except (PermissionError, FileNotFoundError, OSError):
                    continue
    except Exception as e:
        return f"Lỗi khi quét thư mục `{scan_path}`: {e}"

    lines = [
        "=== BÁO CÁO QUÉT FILE BẤT THƯỜNG (ANOMALY FILE SCAN) ===",
        f"- Thư mục kiểm tra: `{scan_path}`",
        f"- Số lượng tệp đã quét: {scanned_count}",
        f"- Số dấu hiệu bất thường phát hiện: {len(anomalies)}",
    ]

    if anomalies:
        lines.append("\n--- Danh sách các file đáng ngờ phát hiện thực tế ---")
        for item in anomalies[:15]:
            lines.append(f"  ! {item}")
        lines.append(
            "\n[Khuyến nghị]: Kiểm tra và xóa các script lạ trong `/tmp`, gỡ quyền thực thi (`chmod -x`) và cấu hình `noexec,nosuid` cho `/tmp`."
        )
    else:
        lines.append("\n[+] Không phát hiện file thực thi ẩn, SUID lạ hoặc script đáng ngờ trong vùng quét.")

    return "\n".join(lines)


def generate_firewall_recommendations(
    suspicious_ips: str = "",
    allowed_ports: str = "22,80,443",
) -> str:
    """
    Tự động phân tích các cổng đang mở thực tế trên máy chủ và IP bất thường từ log
    để đề xuất cấu hình Firewall (UFW và iptables).
    """
    ips = [ip.strip() for ip in suspicious_ips.split(",") if ip.strip()]
    if not ips:
        ips = extract_suspicious_ips_from_logs(lines_count=100)

    allow_list = [p.strip() for p in allowed_ports.split(",") if p.strip().isdigit()]

    active_ports = set()
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status == psutil.CONN_LISTEN and c.laddr:
                if not c.laddr.ip.startswith("127.") and c.laddr.ip != "::1":
                    active_ports.add(str(c.laddr.port))
    except Exception:
        pass

    unexpected_ports = sorted([p for p in active_ports if p not in allow_list and int(p) < 49152])

    lines = [
        "=== ĐỀ XUẤT CẤU HÌNH FIREWALL TỰ ĐỘNG (UFW & IPTABLES HARDENING) ===",
        f"- Cổng dịch vụ cho phép (Whitelist): {', '.join(allow_list)}",
        f"- Cổng đang mở (0.0.0.0/:::) ngoài Whitelist phát hiện trên máy: {', '.join(unexpected_ports) if unexpected_ports else 'Không có'}",
        f"- IP đăng nhập thất bại trích xuất từ Log: {', '.join(ips) if ips else 'Không phát hiện IP bất thường trong log'}",
        "\n1. Cấu hình UFW (Uncomplicated Firewall):",
        "```bash",
        "sudo ufw default deny incoming",
        "sudo ufw default allow outgoing",
    ]

    if ips:
        lines.append("\n# Chặn các IP có dấu hiệu tấn công trong log")
        for ip in ips:
            lines.append(f"sudo ufw deny from {ip} to any")

    lines.append("\n# Mở các cổng dịch vụ hợp lệ (kèm chống Brute-force cho SSH)")
    for port in allow_list:
        if port == "22":
            lines.append("sudo ufw limit 22/tcp comment 'SSH Rate Limit'")
        else:
            lines.append(f"sudo ufw allow {port}/tcp")

    if unexpected_ports:
        lines.append("\n# Đóng các cổng đang mở ngoài danh sách cho phép")
        for up in unexpected_ports[:10]:
            lines.append(f"sudo ufw deny {up}/tcp")

    lines.extend([
        "\nsudo ufw --force enable",
        "sudo ufw status numbered",
        "```",
        "\n2. Cấu hình IPTABLES tương đương:",
        "```bash",
        "sudo iptables -P INPUT DROP",
        "sudo iptables -P FORWARD DROP",
        "sudo iptables -P OUTPUT ACCEPT",
        "sudo iptables -A INPUT -i lo -j ACCEPT",
        "sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    ])
    for ip in ips:
        lines.append(f"sudo iptables -A INPUT -s {ip} -j DROP")
    for port in allow_list:
        lines.append(f"sudo iptables -A INPUT -p tcp --dport {port} -j ACCEPT")
    lines.append("```")

    return "\n".join(lines)


def inspect_user_accounts() -> str:
    """
    Kiểm tra tài khoản người dùng & quyền quản trị trên hệ thống:
    - Phát hiện tài khoản có UID=0 ngoài root (dấu hiệu backdoor)
    - Liệt kê các user có quyền đăng nhập shell và thành viên nhóm sudo/wheel
    - Liệt kê các phiên đăng nhập hiện tại (active sessions)
    """
    lines = ["=== KIỂM TOÁN TÀI KHOẢN NGƯỜI DÙNG & QUYỀN SUDO (USER AUDIT) ==="]

    # 1. Phiên đăng nhập hiện tại (chạy được trên cả Linux & Windows)
    active_users = psutil.users()
    lines.append(f"\n1. Phiên đang đăng nhập hiện tại: {len(active_users)} phiên")
    for u in active_users[:10]:
        started = datetime.fromtimestamp(u.started).strftime("%Y-%m-%d %H:%M:%S")
        host_str = u.host or "local"
        lines.append(f"   - User `{u.name}` | Terminal: `{u.terminal or '-'}` | Host: `{host_str}` | Từ: {started}")

    # 2. Kiểm tra /etc/passwd & /etc/group trên Linux
    if os.path.exists("/etc/passwd") and os.access("/etc/passwd", os.R_OK):
        uid0_accounts = []
        shell_users = []
        try:
            with open("/etc/passwd", "r", encoding="utf-8", errors="ignore") as f:
                for row in f:
                    parts = row.strip().split(":")
                    if len(parts) < 7:
                        continue
                    uname, _, uid_str, _, _, home_dir, shell = parts[:7]
                    if uid_str == "0":
                        uid0_accounts.append(uname)
                    if not shell.endswith(("nologin", "false", "sync")):
                        shell_users.append(f"`{uname}` (UID={uid_str}, Shell={shell}, Home={home_dir})")
        except Exception as e:
            lines.append(f"[!] Lỗi đọc /etc/passwd: {e}")

        lines.append(f"\n2. Tài khoản có quyền đăng nhập Shell ({len(shell_users)} tài khoản):")
        for su in shell_users[:15]:
            lines.append(f"   - {su}")

        non_root_uid0 = [u for u in uid0_accounts if u != "root"]
        if non_root_uid0:
            lines.append(f"\n[!] CẢNH BÁO NGHIÊM TRỌNG: Phát hiện tài khoản UID=0 ngoài root: {', '.join(non_root_uid0)}")
        else:
            lines.append("\n[+] Kiểm tra UID=0: An toàn (chỉ có duy nhất `root`).")

        # Kiểm tra nhóm sudo / wheel / docker
        if os.path.exists("/etc/group") and os.access("/etc/group", os.R_OK):
            priv_groups = []
            with open("/etc/group", "r", encoding="utf-8", errors="ignore") as gf:
                for row in gf:
                    parts = row.strip().split(":")
                    if len(parts) >= 4 and parts[0] in ("sudo", "wheel", "admin", "docker"):
                        members = parts[3] or "(trống)"
                        priv_groups.append(f"   - Nhóm `{parts[0]}`: {members}")
            if priv_groups:
                lines.append("\n3. Thành viên các nhóm đặc quyền (sudo/wheel/docker):")
                lines.extend(priv_groups)
    else:
        lines.append("\n[i] Không tìm thấy `/etc/passwd` (đang chạy ngoài môi trường Linux).")

    return "\n".join(lines)


def inspect_cron_jobs() -> str:
    """
    Kiểm tra các tác vụ chạy định kỳ (Cron Jobs) để phát hiện mã độc cài cắm chạy ngầm (Persistence).
    """
    lines = ["=== KIỂM TOÁN TÁC VỤ ĐỊNH KỲ (CRON JOBS & PERSISTENCE AUDIT) ==="]
    suspicious_markers = ["curl ", "wget ", "base64", "/tmp/", "/dev/tcp/", "nc ", "python -c", "bash -i"]
    found_jobs = []
    suspicious_jobs = []

    cron_files = ["/etc/crontab"]
    for cron_dir in ("/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly"):
        if os.path.isdir(cron_dir):
            try:
                for fname in sorted(os.listdir(cron_dir)):
                    fpath = os.path.join(cron_dir, fname)
                    if os.path.isfile(fpath):
                        cron_files.append(fpath)
            except PermissionError:
                continue

    for cfile in cron_files:
        if os.path.exists(cfile) and os.access(cfile, os.R_OK):
            try:
                with open(cfile, "r", encoding="utf-8", errors="ignore") as f:
                    for raw in f:
                        s = raw.strip()
                        if not s or s.startswith("#") or "=" in s.split()[0]:
                            continue
                        found_jobs.append(f"[{cfile}] {s}")
                        if any(m in s.lower() for m in suspicious_markers):
                            suspicious_jobs.append(f"[{cfile}] {s}")
            except Exception:
                continue

    # Kiểm tra crontab cá nhân của user hiện tại trên Linux
    if shutil.which("crontab"):
        try:
            res = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
            if res.returncode == 0 and res.stdout.strip():
                for raw in res.stdout.splitlines():
                    s = raw.strip()
                    if s and not s.startswith("#"):
                        found_jobs.append(f"[user crontab] {s}")
                        if any(m in s.lower() for m in suspicious_markers):
                            suspicious_jobs.append(f"[user crontab] {s}")
        except Exception:
            pass

    if not found_jobs:
        lines.append("- Không phát hiện tác vụ cron tùy chỉnh nào (hoặc hệ thống hiện tại không chạy Linux Cron).")
    else:
        lines.append(f"- Tổng số dòng cấu hình cron tìm thấy: {len(found_jobs)}")
        lines.append("\n--- Danh sách tác vụ định kỳ tiêu biểu ---")
        for job in found_jobs[:15]:
            lines.append(f"  * {job}")

    if suspicious_jobs:
        lines.append("\n[!] CẢNH BÁO CRON JOB ĐÁNG NGỜ (Có dấu hiệu tải mã / chạy script từ /tmp):")
        for sj in suspicious_jobs:
            lines.append(f"  ! {sj}")
    else:
        lines.append("\n[+] Đánh giá Persistence: Không phát hiện cron job độc hại (curl/wget/reverse shell).")

    return "\n".join(lines)


def inspect_ssh_configuration() -> str:
    """
    Kiểm toán tệp cấu hình SSH Server (/etc/ssh/sshd_config) theo chuẩn bảo mật CIS Benchmark.
    """
    sshd_path = "/etc/ssh/sshd_config"
    lines = ["=== KIỂM TOÁN CẤU HÌNH SSH SERVER (SSHD HARDENING AUDIT) ==="]

    if not os.path.exists(sshd_path):
        lines.append(f"- Không tìm thấy tệp `{sshd_path}` (OpenSSH Server chưa được cài đặt hoặc đang chạy ngoài Linux).")
        lines.append("\n[Khuyến nghị chuẩn khi triển khai OpenSSH Server trên Linux]:")
        lines.append("  1. `PermitRootLogin no` (Cấm đăng nhập trực tiếp bằng root)")
        lines.append("  2. `PasswordAuthentication no` (Chỉ cho phép xác thực bằng SSH Key)")
        lines.append("  3. `PermitEmptyPasswords no` (Cấm mật khẩu rỗng)")
        lines.append("  4. `MaxAuthTries 3` (Giới hạn số lần thử mật khẩu sai)")
        lines.append("  5. `X11Forwarding no` (Tắt chuyển tiếp đồ họa không cần thiết)")
        return "\n".join(lines)

    if not os.access(sshd_path, os.R_OK):
        return f"=== KIỂM TOÁN SSH ===\n[!] Không có quyền đọc `{sshd_path}` (cần chạy với quyền `sudo`)."

    settings: dict[str, str] = {}
    try:
        with open(sshd_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split(None, 1)
                if len(parts) == 2:
                    settings[parts[0].lower()] = parts[1].strip()
    except Exception as e:
        return f"Lỗi đọc `{sshd_path}`: {e}"

    checks = [
        ("permitrootlogin", "no", "Cấm đăng nhập trực tiếp bằng root"),
        ("passwordauthentication", "no", "Tắt đăng nhập mật khẩu, dùng SSH Key"),
        ("permitemptypasswords", "no", "Cấm tài khoản mật khẩu rỗng"),
        ("x11forwarding", "no", "Tắt X11 Forwarding nếu không cần GUI"),
        ("port", "22", "Cổng SSH hiện tại (khuyến nghị bật ufw limit 22/tcp)"),
    ]

    warnings = []
    lines.append(f"- Tệp cấu hình kiểm tra: `{sshd_path}`\n")
    for key, expected, desc in checks:
        current = settings.get(key, "(mặc định hệ thống)")
        if key != "port" and current.lower() == "yes":
            warnings.append(f"`{key} = yes` → Nên đổi thành `{expected}` ({desc})")
            status = "[CẢNH BÁO]"
        else:
            status = "[OK / REVIEW]"
        lines.append(f"  - `{key}`: `{current}` {status} — {desc}")

    if warnings:
        lines.append("\n[!] CÁC ĐIỂM CẦN HARDENING NGAY TRONG `/etc/ssh/sshd_config`:")
        for w in warnings:
            lines.append(f"  ! {w}")
        lines.append("  → Sau khi chỉnh sửa, chạy: `sudo sshd -t && sudo systemctl reload ssh`")
    else:
        lines.append("\n[+] Cấu hình SSH cơ bản an toàn, không phát hiện cờ nguy hiểm bật công khai.")

    return "\n".join(lines)


def collect_system_info_and_updates() -> str:
    """
    Thu thập thông tin tổng quan Hệ điều hành, phiên bản Kernel, Uptime
    và kiểm tra danh sách gói cập nhật bảo mật đang chờ (trên Debian/Ubuntu).
    """
    boot_dt = datetime.fromtimestamp(psutil.boot_time())
    uptime_secs = max(0, int(datetime.now().timestamp() - psutil.boot_time()))
    days, rem = divmod(uptime_secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60

    distro = f"{platform.system()} {platform.release()}"
    if os.path.exists("/etc/os-release"):
        try:
            with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        distro = line.split("=", 1)[1].strip().strip('"')
                        break
        except Exception:
            pass

    lines = [
        "=== THÔNG TIN HỆ ĐIỀU HÀNH, KERNEL & BẢN VÁ BẢO MẬT ===",
        f"- Hostname: `{platform.node()}`",
        f"- Hệ điều hành / Distro: `{distro}`",
        f"- Phiên bản Kernel: `{platform.version()}`",
        f"- Kiến trúc CPU: `{platform.machine()}`",
        f"- Thời điểm khởi động (Boot time): `{boot_dt.strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- Thời gian hoạt động liên tục (Uptime): `{days} ngày {hours} giờ {mins} phút`",
    ]

    # Kiểm tra số gói cập nhật trên Ubuntu/Debian nếu có lệnh apt
    if shutil.which("apt"):
        try:
            res = subprocess.run(
                ["apt", "list", "--upgradable"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if res.returncode == 0:
                pkg_lines = [l for l in res.stdout.splitlines() if "/" in l]
                sec_pkgs = [l for l in pkg_lines if "security" in l.lower()]
                lines.append(f"- Tổng số gói phần mềm có bản cập nhật (`apt`): {len(pkg_lines)} gói (trong đó bản vá bảo mật: {len(sec_pkgs)})")
                if sec_pkgs:
                    lines.append("  [!] Khuyến nghị chạy `sudo apt update && sudo apt upgrade -y` để vá lỗ hổng bảo mật.")
        except Exception:
            pass

    return "\n".join(lines)


# ==============================================================================
# CÁC HÀM DỮ LIỆU CÓ CẤU TRÚC (PHỤC VỤ HIỂN THỊ BẢNG & BIỂU ĐỒ TRÊN DASHBOARD/CLI)
# ==============================================================================

RISKY_PORTS_MAP = {
    21: "FTP (Không mã hóa)",
    23: "Telnet (Không mã hóa)",
    445: "SMB Public",
    3306: "MySQL Public",
    4444: "ReverseShell / Metasploit",
    5432: "PostgreSQL Public",
    6379: "Redis Public",
    27017: "MongoDB Public",
}


def get_structured_ports() -> list[dict]:
    """Trả về danh sách các cổng đang LISTEN kèm phân loại mức độ rủi ro."""
    rows = []
    seen = set()
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status != psutil.CONN_LISTEN or not c.laddr:
                continue
            port = c.laddr.port
            ip = c.laddr.ip
            if (port, ip) in seen:
                continue
            seen.add((port, ip))

            proc_name = "unknown"
            if c.pid:
                try:
                    proc_name = psutil.Process(c.pid).name()
                except Exception:
                    pass

            is_local = ip.startswith("127.") or ip == "::1"
            if port in RISKY_PORTS_MAP and not is_local:
                risk = f"HIGH ({RISKY_PORTS_MAP[port]})"
            elif port in (22, 80, 443):
                risk = "STANDARD"
            elif is_local:
                risk = "LOCALHOST"
            else:
                risk = "REVIEW"

            rows.append({
                "Port": port,
                "Address": f"{ip}:{port}",
                "PID": c.pid or 0,
                "Process": proc_name,
                "Scope": "Local" if is_local else "Public/All",
                "Risk": risk,
            })
    except Exception:
        pass

    rows.sort(key=lambda r: (0 if r["Risk"].startswith("HIGH") else 1, r["Port"]))
    return rows


def get_structured_processes(limit: int = 15, sort_by: str = "cpu") -> list[dict]:
    """Trả về danh sách top tiến trình dạng bảng để hiển thị trên Dashboard."""
    rows = []
    for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent", "status"]):
        try:
            info = p.info
            rows.append({
                "PID": info.get("pid"),
                "Process": info.get("name") or "unknown",
                "User": info.get("username") or "system",
                "CPU (%)": round(float(info.get("cpu_percent") or 0.0), 1),
                "RAM (%)": round(float(info.get("memory_percent") or 0.0), 2),
                "Status": info.get("status") or "-",
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    sort_col = "RAM (%)" if sort_by.lower() in ("ram", "mem", "memory") else "CPU (%)"
    rows.sort(key=lambda r: r[sort_col], reverse=True)
    return rows[: max(1, min(limit, 50))]


def get_structured_disks() -> list[dict]:
    """Trả về thông tin các phân vùng ổ cứng dạng bảng."""
    rows = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts or part.fstype == "":
            continue
        try:
            u = psutil.disk_usage(part.mountpoint)
            rows.append({
                "Mount": part.mountpoint,
                "Filesystem": part.fstype,
                "Used (GB)": round(u.used / (1024 ** 3), 2),
                "Free (GB)": round(u.free / (1024 ** 3), 2),
                "Total (GB)": round(u.total / (1024 ** 3), 2),
                "Usage (%)": round(u.percent, 1),
            })
        except PermissionError:
            continue
    return rows


def get_structured_metrics() -> dict:
    """
    Tổng hợp toàn bộ thông số thời gian thực của máy chủ và tính Điểm Sức Khỏe / An Ninh (0-100).
    Công thức tính điểm rõ ràng, minh bạch để dễ giải thích khi trình bày:
    - Khởi đầu: 100 điểm
    - CPU >= 85%: -15 điểm | CPU >= 70%: -7 điểm
    - RAM >= 85%: -15 điểm | RAM >= 75%: -7 điểm
    - Disk >= 85%: -15 điểm
    - Mỗi cổng nhạy cảm mở Public (MySQL/SMB/FTP/Telnet...): -10 điểm (tối đa -30 điểm)
    """
    cpu = psutil.cpu_percent(interval=0.05)
    ram = psutil.virtual_memory()
    swap = psutil.swap_memory()
    disk = psutil.disk_usage("/")
    ports = get_structured_ports()
    risky_ports = [p for p in ports if p["Risk"].startswith("HIGH")]

    score = 100
    notes = []

    if cpu >= 85:
        score -= 15
        notes.append(f"CPU quá tải ({cpu}%)")
    elif cpu >= 70:
        score -= 7
        notes.append(f"CPU khá cao ({cpu}%)")

    if ram.percent >= 85:
        score -= 15
        notes.append(f"RAM sắp đầy ({ram.percent}%)")
    elif ram.percent >= 75:
        score -= 7
        notes.append(f"RAM sử dụng cao ({ram.percent}%)")

    if disk.percent >= 85:
        score -= 15
        notes.append(f"Ổ cứng sắp đầy ({disk.percent}%)")

    unique_risky_ports = sorted({p["Port"] for p in risky_ports})
    if unique_risky_ports:
        penalty = min(30, len(unique_risky_ports) * 10)
        score -= penalty
        port_list = ", ".join(str(p) for p in unique_risky_ports[:6])
        notes.append(f"Phát hiện {len(unique_risky_ports)} cổng nhạy cảm mở Public (Port: {port_list})")

    score = max(0, score)
    if score >= 85:
        grade = "AN TOÀN"
    elif score >= 65:
        grade = "CẦN CHÚ Ý"
    else:
        grade = "CẢNH BÁO CAO"

    boot_ts = psutil.boot_time()
    uptime_secs = max(0, int(datetime.now().timestamp() - boot_ts))
    uptime_h = uptime_secs // 3600
    uptime_m = (uptime_secs % 3600) // 60

    return {
        "cpu_percent": round(cpu, 1),
        "cpu_cores_logical": psutil.cpu_count(logical=True) or 1,
        "cpu_cores_physical": psutil.cpu_count(logical=False) or 1,
        "ram_percent": round(ram.percent, 1),
        "ram_used_gb": round(ram.used / (1024 ** 3), 2),
        "ram_total_gb": round(ram.total / (1024 ** 3), 2),
        "swap_percent": round(swap.percent, 1),
        "disk_percent": round(disk.percent, 1),
        "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        "disk_total_gb": round(disk.total / (1024 ** 3), 2),
        "listen_ports_count": len({p["Port"] for p in ports}),
        "risky_ports_count": len(unique_risky_ports),
        "security_score": score,
        "security_grade": grade,
        "security_notes": notes if notes else ["Tài nguyên ổn định, không phát hiện cổng nhạy cảm mở công khai."],
        "os_info": f"{platform.system()} {platform.release()}",
        "hostname": platform.node(),
        "uptime": f"{uptime_h}h {uptime_m}m",
    }

