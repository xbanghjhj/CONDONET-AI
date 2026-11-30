# Pilot mạng hai tầng CondoNet AI

Profile dùng topology 8 node của `lab/condonet.clab.yml` và danh mục `lab/expanded-profile.json`. Tên `condonet-floor-pilot` hoặc tên này kèm hậu tố tám ký tự hex chọn profile 14 node, 13 link. ID căn trong ứng dụng tách khỏi tên container.

```mermaid
flowchart LR
    admin["admin · VLAN 10"] ---|"eth2"| core["sw"]
    resident["resident · VLAN 20 · DHCP"] ---|"eth3"| core
    guest["guest · VLAN 30 · DHCP"] ---|"eth4"| core
    camera["camera · VLAN 40"] ---|"eth5"| core
    svc["svc · VLAN 50 · DNS/portal 10.60.50.10 · F08"] ---|"eth6"| core
    core ---|"eth1 ↔ eth1 · VLAN 10, 20, 30, 40, 50, 201–204"| gw["gw · định tuyến, firewall, NAT"]
    gw ---|"eth2 ↔ eth1"| wan["wan · HTTP 10.60.254.2"]
    core ---|"eth7 ↔ eth1 · VLAN 201, 202 · F02"| aswA["asw-a · Tầng 1"]
    core ---|"eth8 ↔ eth1 · VLAN 203, 204"| aswB["asw-b · Tầng 2"]
    aswA ---|"eth2 ↔ eth1 · VLAN 201 · F03"| aptA101["apt-a101 · Căn 101"]
    aswA ---|"eth3 ↔ eth1 · VLAN 202"| aptA102["apt-a102 · Căn 102"]
    aswB ---|"eth2 ↔ eth1 · VLAN 203"| aptB201["apt-b201 · Căn 201"]
    aswB ---|"eth3 ↔ eth1 · VLAN 204"| aptB202["apt-b202 · Căn 202"]
    core -.-> runner["Runner probe chỉ đọc"]
    runner -.-> collector["Collector · F11"]
    collector --> db["SQLite và JSONL"]
    db --> api["API CondoNet AI"]
```

| Căn | ID ứng dụng | VLAN | IP tĩnh | Gateway |
|---|---|---:|---|---|
| 101 | `a101` | 201 | `10.61.1.10/24` | `10.61.1.1` |
| 102 | `a102` | 202 | `10.61.2.10/24` | `10.61.2.1` |
| 201 | `a201` | 203 | `10.61.3.10/24` | `10.61.3.1` |
| 202 | `a202` | 204 | `10.61.4.10/24` | `10.61.4.1` |

DNS tại `10.60.50.10` phân giải `portal.condo.test`. WAN trả địa chỉ nguồn quan sát được tại `/source`. Phép kiểm liên căn khởi động HTTP tạm trong từng căn đích, kiểm nội dung tại chỗ, kiểm ba căn còn lại bị chặn và đối chiếu bộ đếm drop trên gateway.

## Chạy lại trên VM

Cần Ubuntu, Docker Engine và Containerlab với quyền deploy, Python 3.14 cùng các dependency API, đánh giá và danh tính, image cached `condonet/lab-node:day03`, `bwrap` và `setpriv`. Dùng `tcpdump` trên VM nếu chạy thu gói của baseline. Dành các cổng loopback `9108` cho Collector và `9090` cho Prometheus nếu dùng Compose. Ollama và model `qwen3.5:2b` dùng cho lượt gợi ý probe.

Khi chưa có image, build bằng `docker build -t condonet/lab-node:day03 images/lab-node`. Biên bản deploy ghi image và ID container thực tế.

Chạy từ Git root và đặt `python_bin` thành Python của venv dự án.

```bash
python3.14 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
```

```bash
python_bin="$PWD/.venv/bin/python"
export CLAB_VERSION_CHECK=disable PYTHONDONTWRITEBYTECODE=1
mkdir -p "$HOME/evidence"
run=$(mktemp -d "$HOME/evidence/condonet-floor-pilot-XXXXXXXX")
lab=condonet-floor-pilot
site=site-floor-pilot
if [ -n "$(docker ps -aq --filter "label=containerlab=$lab")" ]; then
    lab="condonet-floor-pilot-$("$python_bin" -c 'import secrets; print(secrets.token_hex(4))')"
fi
test -z "$(docker ps -aq --filter "label=containerlab=$lab")" || exit 1

baseline="$lab-baseline"
test -z "$(docker ps -aq --filter "label=containerlab=$baseline")" || exit 1
sed -e "s/^name: condonet$/name: $baseline/" -e "s#../configs/#$PWD/configs/#g" \
    lab/condonet.clab.yml > "$run/baseline.clab.yml"
containerlab deploy --topo "$run/baseline.clab.yml" --format json --skip-labdir-acl > "$run/baseline-deploy.json"
"$python_bin" -m scripts.verify --lab "$baseline" --out-dir "$run/baseline"
sh scripts/capture.sh "$run/capture" "$baseline"

"$python_bin" -m lab.expanded_topology --name "$lab" --site "$site" --output "$run/pilot"
containerlab deploy --topo "$run/pilot/condonet-expanded.clab.yml" --format json --skip-labdir-acl > "$run/pilot-deploy.json"
"$python_bin" -m scripts.verify_expanded --lab "$lab" --out-dir "$run/network"
```

Harness chạy `runner.probe_socket`, `app.collector` và `app.api` trong các tiến trình riêng, dùng issuer OIDC thử nghiệm trên loopback và ghi lệnh đầy đủ trong `commands.log`. API chạy với Docker socket được che và `no-new-privs`. Collector và API cùng dùng `--inventory`, `--site-id`, `--lab`, `--incident-db` và `--probe-socket`. Để nối issuer của VM, dùng cấu hình site hiện có. [Cách chạy API và Collector theo site](site-identity.md)

```bash
docker compose -p "$lab-metrics" -f observability/compose.yml up -d --pull never prometheus
"$python_bin" -m scripts.floor_pilot --lab "$lab" --site "$site" \
    --inventory "$run/pilot/inventory.json" --out-dir "$run/telemetry" --phase telemetry --prometheus-port 9090
"$python_bin" -m scripts.floor_pilot --lab "$lab" --site "$site" \
    --inventory "$run/pilot/inventory.json" --out-dir "$run/faults" --phase faults --streamlit --ollama
docker compose -p "$lab-metrics" -f observability/compose.yml stop prometheus
```

Bỏ `--ollama` nếu chưa có model. `--streamlit` chạy AppTest của màn hình sự cố hiện có với phản hồi API live. Mỗi ca lưu `before.json`, `during.json`, `after.json` và bằng chứng liên quan. `summary.json` ghi giờ gây lỗi, giờ phát hiện, thời điểm hoàn tất undo và hậu kiểm.

| Ca | Điểm mô phỏng | Kết quả cần quan sát |
|---|---|---|
| F03 | Hạ `apt-a101:eth1` | `asw-a:eth2` mất carrier khi cổng vẫn bật. Căn 102 và uplink còn hoạt động. |
| F02 | Hạ `asw-a:eth1` | Căn 101 và 102 mất gateway, Tầng 2 còn hoạt động. Một ID sự cố phạm vi Tầng 1 qua nhiều lượt thu. |
| F08 | Đổi bản ghi DNS bằng fixture trong `svc` | DNS trả IP sai. HTTP theo IP vẫn qua, HTTP theo tên thất bại. |
| F11 | Tạm dừng tiến trình Collector của pilot | API đánh dấu mẫu quá hạn và mất giám sát. Probe gateway, portal và WAN độc lập vẫn đạt. |

Khi cần dọn lab, đối chiếu tên và ID container với biên bản deploy trước. Dùng đúng YAML của lượt tương ứng.

```bash
containerlab destroy --topo "$run/baseline.clab.yml"
containerlab destroy --topo "$run/pilot/condonet-expanded.clab.yml"
```
