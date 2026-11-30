# Danh tính và phạm vi site

API chạy một site và một lab trong mỗi tiến trình. Dùng cùng `--site-id` và `--lab` cho API, Collector, runner và hai tệp SQLite. Cơ sở dữ liệu lab đơn VM tiếp tục dùng SQLite. Chế độ triển khai PostgreSQL chưa được cấu hình.

## OIDC

Cài Python dependencies bằng `python -m pip install -r requirements-api.txt`. Keycloak phát access token RS256 với audience riêng cho API. Bật trường audience trong access token ở protocol mapper. Cấu hình dùng mã ủy quyền cho cổng người dùng và cấp quyền chủ căn, quản trị hoặc kỹ sư từ danh mục phía máy chủ. [Keycloak Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/index.html)

Danh mục `--access-directory` là JSON chỉ tiến trình API đọc. Ví dụ dữ liệu giả lập:

```json
{
  "issuer": "https://login.example.invalid/realms/condonet",
  "staff": [
    {"site_id": "site-demo", "subject": "demo-admin-sub", "role": "condo_admin"},
    {"site_id": "site-demo", "subject": "demo-engineer-sub", "role": "provider_engineer"}
  ],
  "apartments": [
    {"site_id": "site-demo", "id": "a101", "display_name": "Căn 101 · Tầng 1 · Tòa A",
     "probe_ids": ["resident-dns-udp", "resident-portal-http"]}
  ],
  "owners": [
    {"site_id": "site-demo", "apartment_id": "a101", "subject": "demo-owner-sub"}
  ]
}
```

Thay danh mục bằng thao tác đổi tên tệp nguyên tử khi cấp hoặc thu hồi quyền. Gán chủ căn có thể dùng `valid_from`, `valid_until` theo ISO 8601 có múi giờ hoặc `revoked: true`. Khách thuê liên hệ chủ căn để báo lỗi. Quyền quản trị và kỹ sư lấy từ `staff`, còn quyền cư dân lấy từ gán căn đang hiệu lực. API đọc lại danh mục khi xử lý mỗi yêu cầu.

Khởi động FastAPI bằng tài khoản riêng không có quyền Docker.

```bash
setpriv --no-new-privs python -m app.api \
  --site-id site-demo --lab condonet-demo \
  --access-directory /duong-dan-rieng/access.json \
  --oidc-issuer https://login.example.invalid/realms/condonet \
  --oidc-audience condonet-api \
  --oidc-jwks-url https://login.example.invalid/realms/condonet/protocol/openid-connect/certs \
  --incident-db /duong-dan-rieng/incidents.sqlite \
  --approval-db /duong-dan-rieng/approvals.sqlite \
  --probe-socket /duong-dan-rieng/probe.sock \
  --action-socket /duong-dan-rieng/action.sock
```

Phiên tái hiện Ngày 10 dùng `--legacy-lab-token` trong `scripts/evaluation_runtime.py` với token riêng cho từng lượt chạy. API gắn site và dữ liệu đã cách ly từ chối chế độ này.

## Collector và runner

Dùng các UID dịch vụ riêng cho API, Collector và runner. Đặt `--socket-gid` theo nhóm chia sẻ quyền truy cập socket. Runner probe nhận hai cờ `--client-uid` cho UID API và UID Collector. Runner thao tác chỉ nhận UID API qua `--api-uid`. Collector gắn site dùng `--probe-socket` để đọc probe và ghi vào SQLite, nên tài khoản Collector cần quyền kết nối socket và quyền ghi thư mục DB. API và runner cần quyền truy cập chung vào DB approvals. Cấp quyền tạo tệp WAL và SHM trong các thư mục DB tương ứng. Endpoint metrics của Collector nghe trên loopback VM.

## Sao lưu và di chuyển SQLite

Dừng Collector và chờ thao tác đang chạy kết thúc trước khi sao lưu cặp DB của cùng một site. Ghi kết quả vào đường dẫn mới. Công cụ đọc tệp nguồn ở chế độ chỉ đọc và giữ nguyên bản gốc.

```bash
python -m app.site_storage --kind incidents \
  --source incidents.sqlite --destination site-demo-incidents.sqlite \
  --site site-demo --lab condonet-demo
python -m app.site_storage --kind approvals \
  --source approvals.sqlite --destination site-demo-approvals.sqlite \
  --site site-demo --lab condonet-demo
```

Dùng `--site` và `--lab` khi hồ sơ triển khai xác nhận phạm vi toàn bộ tệp. Nếu phạm vi chưa rõ, bỏ cả hai cờ để tạo bản sao cách ly. Giữ các tệp và danh mục quyền ở vị trí riêng ngoài Git.

## Kiểm thử

```bash
python -m pip install -r requirements-test.txt
python -m pytest -q tests/test_site_identity.py tests/test_read_tools.py
python -m pytest -q tests
```
