# EDR Agent - gửi endpoint telemetry lên XDR

Agent hỗ trợ Windows (Sysmon/Event Log) và Ubuntu/Linux (auditd, auth log, Apache
access/error log). Agent cũng poll `GET /api/agent/commands` bằng cùng thông tin
xác thực. Lệnh chỉ được phát sau khi admin khác người tạo đã duyệt. Trên Ubuntu,
agent có thể dừng PID, dùng nftables chặn IP, cô lập host và khôi phục luật cô lập.
Các thao tác phản hồi cần quyền root; chỉ thử trong VM/lab và kiểm tra allowlist
trước khi yêu cầu cô lập máy.

Agent đọc sự kiện từ `Microsoft-Windows-Sysmon/Operational`, ghi event bền vững vào `spool.jsonl`, rồi gửi theo batch tới API XDR `POST /api/events/batch`. Bookmark chỉ tiến sau khi event đã được ghi xuống spool. XDR lưu event vào SQLite; cảnh báo chỉ được tạo nếu event khớp rule đã cấu hình.

## Điều kiện

- Máy EDR chạy Windows có Sysmon, hoặc Ubuntu 22.04 có auditd, rsyslog/auth log,
  Apache và nftables (nftables chỉ cần cho các lệnh phản hồi Linux).
- Máy XDR chạy ứng dụng trong thư mục `XDR` và cho phép máy EDR truy cập TCP port `8000`.
- Python 3.10 trở lên trên máy EDR; Windows cần quyền phù hợp để đọc Sysmon.

## 1. Khởi chạy XDR

Chọn một trong hai cách ở máy XDR.

### Chạy bằng Docker Compose

Mở PowerShell tại thư mục `XDR`, đặt khóa agent:

```powershell
$env:XDR_AGENT_KEY = "A19-EDR-DEMO-KEY"
docker compose up --build -d
```

### Chạy trực tiếp bằng Python

```powershell
cd D:\DATN\XDR
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
$env:XDR_AGENT_KEY = "A19-EDR-DEMO-KEY"
cd backend
py -m uvicorn main:app --host 0.0.0.0 --port 8000
```

Kiểm tra từ máy XDR:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
```

Kết quả cần có `status: ok`. Nếu EDR và XDR ở hai máy khác nhau, cho phép inbound TCP `8000` trên firewall của máy XDR và ghi nhận IP LAN của máy đó.

## 2. Cài và cấu hình EDR

Trên máy Windows có Sysmon, mở PowerShell tại thư mục `EDR`:

```powershell
cd D:\DATN\EDR
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
```

Tạo file cấu hình từ mẫu:

```powershell
Copy-Item config.example.yaml config.yaml
```

Mở `config.yaml` và cấu hình `sender.url`:

```yaml
sender:
  url: "http://127.0.0.1:8000/api/events/batch"
```

- Đặt `XDR_AGENT_KEY` trong PowerShell cho agent; giá trị phải khớp với khóa trên XDR:

```powershell
$env:XDR_AGENT_KEY = "A19-EDR-DEMO-KEY"
```

- Nếu XDR ở máy khác, thay `127.0.0.1` bằng IP LAN của máy XDR, ví dụ `http://10.10.10.60:8000/api/events/batch`.
- Để `agent_id` trống để tự lấy hostname; có thể đặt ID riêng nếu cần.

## 3. Chạy và kiểm tra

Từ thư mục `EDR`, chạy agent bằng quyền phù hợp để đọc Sysmon:

```powershell
.\.venv\Scripts\Activate.ps1
$env:XDR_AGENT_KEY = "A19-EDR-DEMO-KEY"
python edr_agent.py --config config.yaml
```

Tạo event mới bằng cách mở ứng dụng hoặc chạy lệnh mới, ví dụ `whoami`. Agent gửi theo lô sau tối đa `flush_interval` giây hoặc khi đủ `batch_size`.

Kiểm tra dữ liệu ở XDR:

```powershell
Invoke-RestMethod "http://127.0.0.1:8000/api/events?limit=10"
Invoke-RestMethod "http://127.0.0.1:8000/api/hosts"
```

Event được lưu với `source: edr`, tên máy ở `host_id`, và dữ liệu Sysmon gốc trong `raw`. Các event Sysmon thông thường được lưu để giám sát; chúng không tự tạo alert nếu chưa có detection rule phù hợp.

## Chạy agent trên Ubuntu 22.04 với Apache

Trên Ubuntu, cài các thành phần log cần thiết:

```bash
sudo apt update
sudo apt install python3 python3-venv auditd audispd-plugins rsyslog nftables
sudo systemctl enable --now auditd rsyslog
```

Thêm rule auditd để ghi tiến trình mới và thay đổi nội dung web/config Apache:

```bash
sudo tee /etc/audit/rules.d/edr.rules >/dev/null <<'EOF'
-a always,exit -F arch=b64 -S execve,execveat -k edr_exec
-w /etc/apache2 -p wa -k edr_apache
-w /var/www -p wa -k edr_webroot
EOF
sudo augenrules --load
```

Trên máy Ubuntu có kiến trúc khác `x86_64`, thay `arch=b64` bằng kiến trúc audit phù hợp. Hãy xác nhận `/var/log/audit/audit.log`, `/var/log/auth.log` và Apache logs tồn tại; nếu hệ thống chỉ ghi auth vào journald, cần bật rsyslog hoặc cấu hình đường dẫn log khác trong YAML.

Tạo virtualenv và cấu hình agent:

```bash
cd /opt/EDR
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
cp config.example.yaml config.yaml
```

Trong `config.yaml`, giữ các đường dẫn Ubuntu mặc định dưới `collector.linux.logs`, đặt URL XDR thật, và đặt `response.linux.isolation_allowlist` thành địa chỉ IP/CIDR quản trị đáng tin cậy, ví dụ:

```yaml
response:
  poll_interval: 5
  linux:
    isolation_allowlist: ["198.51.100.25/32"] # thay bằng IP quản trị thật
```

Không để allowlist mẫu trong môi trường thật. Lệnh cô lập sẽ chặn traffic còn lại trên host; agent chỉ cho phép loopback, kết nối đã thiết lập, allowlist và kết nối tới XDR. Khôi phục bằng lệnh restore từ XDR. Lệnh block IP/isolate cần `nftables`; kill process cần quyền root.

Chạy thử agent (nên chuyển source code vào thư mục chỉ root sửa được vì agent chạy với quyền root):

```bash
sudo env XDR_AGENT_KEY='your-agent-key' /opt/EDR/.venv/bin/python \
  /opt/EDR/edr_agent.py --config /opt/EDR/config.yaml
```

Linux events được gửi với `source: linux` ở raw event và được XDR chuẩn hóa vào cùng inventory `source: edr`. `web_access`, `web_error`, `authentication_failure`, `process_create` và `file_activity` là các event type ban đầu; để tạo alert, thêm detection rule phù hợp trong XDR.

## Lọc event trước khi gửi

Agent áp dụng `filters` trong `config.yaml` trước khi đưa event vào hàng đợi XDR. Mặc định, nội dung event giống hệt nhau trên cùng máy trong vòng 10 giây chỉ gửi một lần; các rule loại trừ khác đang để trống để tránh bỏ mất telemetry quan trọng. Ví dụ:

```yaml
filters:
  enabled: true
  dedupe_window_seconds: 10
  dedupe_cache_size: 10000
  exclude_event_ids: []
  keep_event_ids_when:
    10:
      TargetImage: ["\\lsass.exe"] # chỉ giữ ProcessAccess hướng tới LSASS
  exclude_process_names: ["SearchIndexer.exe"]
  exclude_path_contains: ["\\Temp\\benign-app\\"]
  exclude_data_contains:
    QueryName: ["example.local"]
```

`exclude_event_ids` loại toàn bộ Event ID; `keep_event_ids_when` chỉ giữ Event ID đó khi ít nhất một trường khớp chuỗi đã cấu hình (các giá trị dùng phép chứa, không phân biệt hoa thường); `exclude_process_names` khớp tên exe ở trường `Image`/`ProcessName`; `exclude_path_contains` dò chuỗi trong giá trị `data`; `exclude_data_contains` dò chuỗi trong trường chỉ định. Cấu hình mặc định giảm nhiễu Event ID 10 bằng cách chỉ giữ event có `TargetImage` là LSASS. Xóa block `10` trong `keep_event_ids_when` để nhận lại toàn bộ ProcessAccess. Đặt `dedupe_window_seconds: 0` để tắt chống trùng lặp.

## Xử lý lỗi thường gặp

| Lỗi | Cách kiểm tra |
|---|---|
| `Connection refused` hoặc timeout | Kiểm tra XDR đang chạy, URL/IP, TCP 8000 và firewall. |
| HTTP `401` | Đảm bảo `agent_key` và `XDR_AGENT_KEY` giống nhau. |
| HTTP `503` | XDR chưa được khởi chạy với biến môi trường `XDR_AGENT_KEY`. |
| Không thấy event Windows | Kiểm tra Sysmon có ghi event mới trong Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational. |
| Không thấy event Ubuntu | Kiểm tra agent có quyền đọc các file log; chạy `sudo ausearch -k edr_exec`, xác nhận log Apache/auth tồn tại và đường dẫn khớp YAML. |
| `nft command not found` | Cài `nftables`; các lệnh phản hồi Linux cần quyền root. |
| Thiếu `win32evtlog` | Kích hoạt virtualenv EDR rồi cài lại requirements; chỉ cần trên Windows. |

Khi XDR tạm thời không truy cập được, event vẫn được ghi và đồng bộ xuống `spool.jsonl`; agent tự gửi lại khi kết nối được. `sender.max_spool_mb` mặc định là `1024`. Khi spool đầy, agent dừng thay vì tiến bookmark qua event chưa lưu; giải phóng dung lượng rồi khởi động lại để đọc tiếp. Dừng agent bằng `Ctrl+C` để thử gửi phần queue còn lại.

> Đây là prototype phục vụ demo/lab. Khóa mẫu trong hướng dẫn không phù hợp môi trường production; hãy thay bằng khóa ngẫu nhiên riêng và chỉ triển khai trên mạng tin cậy hoặc bảo vệ API bằng HTTPS.
