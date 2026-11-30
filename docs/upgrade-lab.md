# Chạy bản nâng cấp CondoNet AI trong lab

Chạy từ Git root trên Ubuntu VM. Bản nâng cấp giữ topology `lab/condonet.clab.yml` và tạo cấu hình mở rộng riêng từ `lab/expanded-profile.json`. Lab mở rộng dùng cùng image `condonet/lab-node:day03`, thêm hai switch tầng và bốn host căn hộ.

Profile pilot hai tầng có quy trình riêng để nghiệm thu qua Collector và API. [Bản đồ và lệnh chạy pilot](floor-pilot.md)

| Tầng | Cổng core và switch tầng | Căn | VLAN | Subnet |
| --- | --- | --- | --- | --- |
| Tầng 1 | `sw:eth7` → `asw-a:eth1` | Căn 101 | 201 | `10.61.1.0/24` |
| Tầng 1 | `sw:eth7` → `asw-a:eth1` | Căn 102 | 202 | `10.61.2.0/24` |
| Tầng 2 | `sw:eth8` → `asw-b:eth1` | Căn 201 | 203 | `10.61.3.0/24` |
| Tầng 2 | `sw:eth8` → `asw-b:eth1` | Căn 202 | 204 | `10.61.4.0/24` |

## Topology và ma trận live

Chuẩn bị Python 3.14 và cài `requirements-test.txt`. Chọn tên lab riêng chưa tồn tại. Dùng một thư mục đầu ra mới cho mỗi lần triển khai hoặc kiểm thử.

```bash
lab=condonet-day10-expanded-demo
mkdir -p evidence/evaluation
run=$(mktemp -d "$PWD/evidence/evaluation/expanded-XXXXXXXX")
python -m lab.expanded_topology --name "$lab" --site site-demo --output "$run/profile"
test -z "$(docker ps -aq --filter "label=containerlab=$lab")" && \
  CLAB_VERSION_CHECK=disable containerlab deploy \
    --topo "$run/profile/condonet-expanded.clab.yml" --format json --skip-labdir-acl > "$run/deploy.json"
python -m scripts.verify_expanded --lab "$lab" --out-dir "$run/baseline"
python -m scripts.verify_expanded_faults --lab "$lab" --site site-demo \
  --inventory "$run/profile/inventory.json" --out-dir "$run/faults"
```

Ma trận chạy probe trong lab và dùng host `wan` làm điểm đối chứng mô phỏng. Mỗi lỗi ghi phép đo trước, khi lỗi và sau khi khôi phục. Ca mất switch tầng trong ma trận tắt chức năng chuyển mạch của `br0` và bật lại sau phép đo. Cáp và Wi-Fi thật cần thiết bị riêng để nghiệm thu vật lý.

## Chạy OIDC và cổng Streamlit

Dùng [hướng dẫn danh tính và phạm vi site](site-identity.md) để cấu hình Keycloak, API, Collector và runner. Cấp `--inventory "$run/profile/inventory.json"` cho cả Collector và API. Dùng địa chỉ IP hoặc tên DNS phù hợp với máy truy cập khi cấu hình HTTPS ở staging.

Streamlit lấy access token bằng luồng mã ủy quyền OIDC. Tạo `.streamlit/secrets.toml` ngoài Git với các giá trị do môi trường cấp. Cổng Keycloak có thể dùng Google Identity Provider hoặc luồng xác minh qua số điện thoại đã cấu hình. Quyền căn hộ và vai trò vận hành vẫn do danh mục của API cấp. [Cấu hình `st.login`](https://docs.streamlit.io/develop/api-reference/user/st.login) · [Cấu hình Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html)

```toml
[auth]
redirect_uri = "http://127.0.0.1:8501/oauth2callback"
cookie_secret = "<secret-cua-ung-dung>"
client_id = "condonet-portal"
client_secret = "<secret-cua-client-oidc>"
server_metadata_url = "https://login.example.invalid/realms/condonet/.well-known/openid-configuration"
expose_tokens = ["access"]
```

```bash
CONDONET_API_PORT=8080 python -m streamlit run ui/app.py \
  --server.address 127.0.0.1 --server.port 8501 --server.headless true
```

- Cổng cư dân ở `/?portal=resident`.
- Cổng vận hành ở `/?portal=operations`.

## Duyệt ca và phiên bản tri thức

Khi quản trị xác minh một ca đã phục hồi, backend tạo bản ghi ứng viên gồm trường chuẩn hóa. Kỹ sư duyệt ứng viên và phát hành theo phiên bản. Backend chạy replay trên `runbooks/field-holdout.json`, lưu kết quả trước và sau rồi cập nhật phiên bản phục vụ. Rollback chuyển về phiên bản đã phát hành hoặc `baseline`. Phiên bản này cập nhật hướng dẫn hiện trường và tiếp tục dùng Ollama local, cùng allowlist runbook thao tác của lab.

## Kiểm thử

```bash
python -m pytest -q tests
```

Kết quả live, fixture, replay và ảnh browser nằm trong thư mục bằng chứng của lượt chạy. Các tệp dữ liệu SQLite, cấu hình quyền và bản ghi thô trong lượt thử nằm ngoài Git.
