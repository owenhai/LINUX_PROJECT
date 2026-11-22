# Agentic AI, Guardrails & Giao diện Tương tác (Thành viên 3)

Phân hệ **AI Agent** tích hợp mô hình ngôn ngữ lớn (**Google Gemini 3.5 Flash** kèm **Offline Fallback Engine**), cơ chế kiểm duyệt an toàn **Guardrails 2 lớp** + **Audit Log**, giao diện dòng lệnh **Terminal CLI** và **Streamlit Web Dashboard (SOC UI)**.

---

## 📂 Cấu trúc Thư mục `agent/`

- `dashboard.py`: Giao diện Web Dashboard tối giản hiện đại bằng **Streamlit** gồm 4 thẻ KPI (CPU, RAM, Disk, Ports), Sidebar gọi nhanh MCP Tool / Sandbox và 2 Tab tập trung:
  1. **💬 AI Security Agent**: Chat ngôn ngữ tự nhiên thoáng gọn, thanh chip Pipeline 1 dòng (`Guardrail PASS · MCP Tools · Engine · Thời gian`) và tải báo cáo Markdown (`.md`).
  2. **📊 Hệ thống & Audit Log**: Biểu đồ CPU/RAM, bảng Cổng mạng (`LISTEN`), Top Tiến trình và Nhật ký Guardrails (`ALLOWED` / `BLOCKED`).
- `agent_cli.py`: Giao diện dòng lệnh (CLI) nhận câu lệnh tự nhiên trực tiếp trên Linux Terminal, hỗ trợ các lệnh nhanh: `status`, `tools`, `history`, `export`, `clear`, `exit`.
- `guardrails.py`: Định nghĩa `SYSTEM_PROMPT`, **Layer 1 Input Guardrail**, **Layer 2 Tool Call Guardrail** (chặn `rm -rf /`, Fork Bomb, `mkfs`, `/etc/shadow`, Reverse Shell, `curl|bash`, `shutdown/reboot`, Prompt Injection VI/EN) và bộ ghi nhật ký `audit_history.jsonl`.
- `mock_agent.py`: Script kiểm tra kết nối cơ bản từ Agent tới MCP Server.

---

## 🐧 Hướng dẫn Sử dụng trên Linux

### 1. Khởi chạy giao diện Web Dashboard (`dashboard.py`)
```bash
cd LINUX_PROJECT
streamlit run agent/dashboard.py
```
Truy cập `http://localhost:8501` trên trình duyệt.

### 2. Chạy lệnh tự nhiên trực tiếp từ dòng lệnh Terminal (`agent_cli.py`)
```bash
cd LINUX_PROJECT

# Kiểm tra tài nguyên, quét file bất thường và đề xuất firewall
python3 agent/agent_cli.py "Kiểm tra tài nguyên máy chủ, phát hiện file bất thường và tự động đề xuất cấu hình firewall"

# Xem nhanh bảng sức khỏe & điểm an ninh hệ thống
python3 agent/agent_cli.py --status

# Xem danh sách toàn bộ 11 MCP Tools
python3 agent/agent_cli.py --list-tools
```

### 3. Chế độ Terminal tương tác liên tục (`LinuxAdmin@Agent:~$`)
```bash
cd LINUX_PROJECT
python3 agent/agent_cli.py
```
Các lệnh nội bộ hữu ích trong phiên tương tác: `status`, `tools`, `history`, `export`, `clear`, `exit`.
