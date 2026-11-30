# CONDONET-AI

CondoNet AI mô phỏng mạng chung cư 8 node và 5 VLAN. Collector lấy bằng chứng từ đúng VLAN. Agent Ollama chọn chẩn đoán hoặc runbook có căn cứ. Người vận hành xem và duyệt kế hoạch ở Streamlit trước khi runner thay đổi lab.

Profile pilot mở rộng lên hai tầng, bốn căn và 14 node. Dùng bản đồ hạ tầng và hướng dẫn riêng để dựng lab, nối Collector với API và chạy bốn ca mô phỏng. [Pilot hai tầng](docs/floor-pilot.md)

## Môi trường đã dùng

| Thành phần | Phiên bản |
|---|---|
| VM | Ubuntu 26.04.1 LTS, x86-64, 4 vCPU, khoảng 7,2 GiB RAM |
| Runtime | Docker 29.8.2, Docker Compose 5.6.0, Containerlab 0.79.0 |
| Python | 3.14.4, dependency theo `requirements-evaluation.txt` |
| Model | Ollama 0.40.0, `qwen3.5:2b`, CPU |
| Quan sát | Suricata 8.0.8, Prometheus 3.13.5, Grafana 12.4.12 |

Dùng venv của dự án nếu đã có. Trên máy có wheel cache, chuẩn bị môi trường bằng `python3 -m venv .venv` và `.venv/bin/python -m pip install --no-index --find-links /đường/dẫn/wheels -r requirements-evaluation.txt`. Kiểm tra image, model và cấu hình theo manifest. [Manifest môi trường đánh giá](configs/evaluation-manifest.json)

## Dựng và smoke

Chạy tại Git root. Chọn tên lab đánh giá riêng. Cần quyền Docker và Containerlab trên VM. Nạp bốn image đã cache và model Ollama trước khi cô lập mạng. Lệnh build sau dành cho bước chuẩn bị image khi chưa có cache. Bản build mới cần chốt lại digest.

```bash
docker build -t condonet/lab-node:day03 images/lab-node
```

```bash
lab=condonet-day10-demo
python_bin="$PWD/.venv/bin/python"
mkdir -p "$PWD/evidence/evaluation"
run=$(mktemp -d "$PWD/evidence/evaluation/run-XXXXXXXX")
topology=$(mktemp "$PWD/lab/.condonet-demo-XXXXXXXX.clab.yml")
sed "s/^name: condonet$/name: $lab/" lab/condonet.clab.yml > "$topology"
"$python_bin" -m scripts.evaluation_manifest
CLAB_VERSION_CHECK=disable containerlab deploy --topo "$topology" --format json --skip-labdir-acl > "$run/deploy.json"
"$python_bin" -m scripts.verify --lab "$lab" --out-dir "$run/baseline"
sh security/sensor.sh check "$lab" "$run/sensor-config"
sh security/sensor.sh start "$lab" "$run/sensor"
docker compose -f observability/compose.yml up -d --pull never
```

`scripts.verify` kiểm topology, VLAN, DHCP, DNS, HTTP, đường WAN mô phỏng và policy. Compose cung cấp Grafana ở `127.0.0.1:3000` và Prometheus ở `127.0.0.1:9090`.

## Chạy lỗi và khôi phục

Harness bật collector, API, Streamlit và hai socket runner. API chạy với `no-new-privs` và đường dẫn Docker socket bị che khi shell có quyền Docker. Chỉ dùng tên lab thử nghiệm `condonet-day09*` hoặc `condonet-day10*`. Dùng `--slot r1-01` để chọn một lượt DNS hoặc bỏ `--slot` để chạy theo toàn bộ ma trận.

```bash
"$python_bin" -m scripts.evaluation --lab "$lab" --eve "$run/sensor/eve.json" \
  --output "$run/evaluation" --ui-port 8501 --slot r1-01
```

Mở `http://127.0.0.1:8501` trên VM khi harness in địa chỉ. Với RB01, RB02 và RB03, chọn incident, đọc bằng chứng và kế hoạch rồi duyệt hoặc từ chối trong 5 phút. Harness thu kết quả và chạy cleanup kể cả khi lỗi hoặc Ctrl+C. `after.json` là bằng chứng baseline đã quay lại. Nếu cleanup lỗi, harness dừng trước lượt kế tiếp.

| Slot đầu | Fixture | Cleanup thực hiện |
|---|---|---|
| r1-01 | DNS trả `10.60.50.11` cho portal | Gỡ dấu fixture, khởi động lại riêng DNS nếu dấu còn tồn tại |
| r1-02 | Dừng Nginx trên svc | Khởi động riêng Nginx nếu còn dừng, đối chiếu PID DNS |
| r1-03 | Bỏ VLAN 20 khỏi trunk | Thêm lại VLAN 20 ở dạng tagged |
| r1-04 | Dừng DHCP và reset địa chỉ guest | Bật lại DHCP, chờ guest lấy lease |
| r1-05 | Netem loss 20% trên resident | Xóa qdisc fixture có handle `909:` |
| r1-06 | Request `/lab-alert` | Runner xác minh cách ly, canary và hết hạn; rollback theo dấu sở hữu nếu postcheck fail |
| r1-07, r1-08 | Kiểm policy hoặc quan sát 60 giây | Không tạo thay đổi |

Dừng sensor của phiên và xem danh sách container theo nhãn, đường dẫn topology và ID đã ghi lúc deploy. Khi có phép dọn đúng phiên đã xem, chạy lại lệnh `scripts.lab_cleanup` với `--apply`.

```bash
sh security/sensor.sh stop "$lab"
"$python_bin" -m scripts.lab_cleanup --lab "$lab" --topology "$topology" --receipt "$run/deploy.json"
```

Tính lại báo cáo từ kết quả gốc. Khi có retry, truyền thêm `--runs` theo thứ tự chạy. Mỗi retry giữ run ID và hồ sơ riêng.

```bash
"$python_bin" -m scripts.evaluation_summary --runs "$run/evaluation/runs.csv" --policy "$run/baseline/summary.json" --output "$run/report"
```

Mỗi lượt đánh giá tạo hồ sơ dưới `evidence/evaluation/`. Git bỏ qua đầu ra sinh tự động. Khi cần tổng hợp một lượt đã lưu trữ, khôi phục hồ sơ về đường dẫn tương ứng dưới `evidence/` để công cụ đối chiếu CSV với dữ liệu từng lượt.

Xem thêm hướng dẫn chạy và kiến trúc dự án. [Hướng dẫn chạy](docs/huong-dan-chay.md) · [Kiến trúc](docs/architecture.md)

Tùy chọn của CLI triển khai. [Containerlab deploy](https://containerlab.dev/cmd/deploy/).
