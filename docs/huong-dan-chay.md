# Hướng dẫn chạy CondoNet AI

Chạy các lệnh trên Ubuntu VM từ thư mục gốc của repo. Dùng cùng một terminal để giữ các biến `lab`, `run` và `python_bin` giữa các bước.

Hướng dẫn bên dưới dùng cho baseline 8 node. [Hướng dẫn pilot hai tầng](floor-pilot.md)

## 1. Chuẩn bị môi trường

Trên VM của dự án, mở terminal tại Git root và xác nhận nhánh hiện tại.

```bash
git branch --show-current
```

Nếu dùng VM mới, lấy nhánh `condonet-ai` từ GitHub.

```bash
git clone --branch condonet-ai --single-branch https://github.com/xbanghjhj/CONDONET-AI.git
cd CONDONET-AI
```

Cần Docker, Docker Compose, Containerlab, Ollama, `bwrap` và `setpriv`. Chạy Python bằng tài khoản thường có quyền dùng Docker. Bản nghiệm thu dùng Python 3.14.

```bash
python_bin="$PWD/.venv/bin/python"

if [ -x "$python_bin" ]; then
    "$python_bin" --version
else
    python3.14 -m venv .venv
    "$python_bin" -m pip install -r requirements-evaluation.txt
fi

docker info --format '{{.ServerVersion}}'
docker compose version
containerlab version
ollama list
```

Nếu Ollama đang tắt, chạy `ollama serve` ở terminal riêng. Nếu danh sách chưa có `qwen3.5:2b`, chạy `ollama pull qwen3.5:2b`.

## 2. Chọn lab và kiểm tra baseline

Tạo một thư mục hồ sơ mới cho phiên chạy.

```bash
mkdir -p evidence/evaluation
run=$(mktemp -d "$PWD/evidence/evaluation/web-XXXXXXXX")
```

Nếu tái sử dụng lab `condonet-day10-release`, kiểm tra gateway trước. Sau reboot, container có thể báo `Up` trong khi gateway chỉ còn `lo`. Khi đó hãy dựng một lab demo mới theo khối lệnh tiếp theo.

```bash
lab=condonet-day10-release
docker exec "clab-$lab-gw" ip -br link
```

Nếu chưa có lab hoạt động, dựng lab riêng `condonet-day10-demo`. Lệnh chỉ deploy khi tên này chưa có container. Nếu tên đã tồn tại và gateway có `eth1`, `eth2` cùng các interface VLAN, kiểm baseline để dùng lại lab đó.

```bash
lab=condonet-day10-demo

if ! docker image inspect condonet/lab-node:day03 >/dev/null 2>&1; then
    docker build -t condonet/lab-node:day03 images/lab-node
fi

if [ -z "$(docker ps -aq --filter "label=containerlab=$lab")" ]; then
    topology=$(mktemp "$PWD/lab/.condonet-demo-XXXXXXXX.clab.yml")
    sed "s/^name: condonet$/name: $lab/" lab/condonet.clab.yml > "$topology"
    CLAB_VERSION_CHECK=disable containerlab deploy --topo "$topology" \
        --format json --skip-labdir-acl > "$run/deploy.json"
else
    printf 'Đã có container nhãn %s. Kiểm gateway trước khi dùng lại.\n' "$lab"
    docker exec "clab-$lab-gw" ip -br link
fi
```

Chạy smoke trước khi bật web. Baseline hợp lệ có đủ 8 node, 5 VLAN và 41/41 phép kiểm policy. Nếu bước này lỗi, xem `baseline/summary.json` và log tương ứng trong thư mục phiên.

```bash
"$python_bin" -m scripts.verify --lab "$lab" --out-dir "$run/baseline"
```

## 3. Mở Streamlit, Grafana và Prometheus

Kiểm tra cổng trước khi chạy. Khi cổng bị chiếm, dùng cột `Process` để xác định dịch vụ hoặc phiên đang giữ cổng.

```bash
ss -ltnp | awk 'NR==1 || $4 ~ /:(3000|8501|9090|9108)$/'
```

Compose dùng các image Grafana và Prometheus khai báo trong repo. Lệnh `pull` lấy image còn thiếu. Phiên web khởi động API, Streamlit và collector liên tục. Giữ terminal này mở trong lúc xem web.

```bash
docker compose -f observability/compose.yml pull --policy missing
docker compose -f observability/compose.yml up -d --pull never && \
"$python_bin" - "$lab" "$run" <<'PY'
import signal
import sys
from pathlib import Path
from threading import Event

import httpx
from scripts.evaluation_runtime import EvaluationRuntime

lab, directory = sys.argv[1], Path(sys.argv[2])
stopping = Event()
signal.signal(signal.SIGINT, lambda *_: stopping.set())
signal.signal(signal.SIGTERM, lambda *_: stopping.set())

def metrics_ready():
    return httpx.get("http://127.0.0.1:9108/metrics", trust_env=False, timeout=2).is_success

with EvaluationRuntime(lab, directory, 8501) as runtime:
    collector = (
        sys.executable, "-m", "app.collector", "--lab", lab,
        "--out-dir", str(directory / "collector"),
        "--incident-db", str(runtime.incidents),
    )
    with runtime.serve("collector", collector, metrics_ready):
        print(f"Streamlit đang chạy tại {runtime.ui_url}", flush=True)
        stopping.wait()
PY
```

## 4. Vào ba trang web

Mở các địa chỉ này bằng trình duyệt trên Ubuntu VM.

| Trang | Địa chỉ | Nội dung |
| --- | --- | --- |
| **CondoNet AI · Streamlit** | [127.0.0.1:8501](http://127.0.0.1:8501/) | Topology, danh sách sự cố, bằng chứng, duyệt runbook và audit. |
| **Grafana** | [Dashboard CondoNet](http://127.0.0.1:3000/d/condonet-day04/condonet-lab-observability) | Trạng thái portal, DNS, HTTP, RTT và mất gói theo nguồn probe. |
| **Prometheus** | [127.0.0.1:9090](http://127.0.0.1:9090/) | Xem metric gốc. Truy vấn `up{job="condonet"}` trả về `1` khi Prometheus lấy được metric ở cổng nội bộ `9108`. |

Nếu mở từ Windows, chạy `ip -4 -br address` trên Ubuntu để lấy IP của card mạng VM. SSH server trên VM cần nghe ở cổng `22`. Trên VM đã cài OpenSSH, dùng `sudo systemctl start ssh` khi dịch vụ đang tắt.

Từ PowerShell, thay `vm-user@vm-address` bằng tài khoản và địa chỉ của VM.

```powershell
ssh -N -o ExitOnForwardFailure=yes -L 8501:127.0.0.1:8501 -L 3000:127.0.0.1:3000 -L 9090:127.0.0.1:9090 vm-user@vm-address
```

Giữ PowerShell mở và dùng ba đường dẫn `127.0.0.1` trong bảng. Sau mỗi lần reboot, kiểm tra lại IP VM nếu kết nối SSH lỗi.

## 5. Xem incident thử nghiệm

Trong phiên theo dõi bình thường, danh sách **Incidents** có thể trống khi lab khỏe. Muốn xem luồng RB01, nhấn `Ctrl+C` ở terminal đang chạy phiên web để giải phóng cổng `8501` và `9108`. Sau đó chạy ca DNS có kiểm soát trên lab đã qua baseline.

```bash
"$python_bin" -m scripts.evaluation --lab "$lab" \
    --output "$run/dns-demo" --ui-port 8501 --slot r1-01
```

Mở Streamlit, bấm **Làm mới dữ liệu** khi terminal báo `REVIEW`, chọn incident và xem bằng chứng cùng kế hoạch RB01. Người vận hành quyết định **Duyệt và chạy** hoặc **Từ chối** trong UI. Harness kiểm tra và đưa lab về baseline trước khi kết thúc. Dùng một đường dẫn output mới nếu chạy lại. Để quay lại phiên theo dõi, tạo một thư mục `run` mới như ở bước 2 rồi chạy lại bước 3.

## 6. Dừng web khi xem xong

Nhấn `Ctrl+C` ở terminal chạy web hoặc harness. Sau đó dừng đúng hai dịch vụ quan sát của repo.

```bash
docker compose -f observability/compose.yml stop grafana prometheus
ss -ltnp | awk 'NR==1 || $4 ~ /:(3000|8501|9090|9108)$/'
```

Khi lệnh kiểm cổng chỉ in tiêu đề, các cổng đã trống. `docker compose stop` giữ dữ liệu Grafana và Prometheus để dùng lần sau.

## Khi giao diện hoặc metric chưa lên

| Dấu hiệu | Cách kiểm tra |
| --- | --- |
| `Address already in use` | Xem `ss -ltnp` trên VM hoặc kiểm tra cửa sổ SSH khác nếu lỗi xuất hiện trên Windows. Dừng đúng phiên đang giữ cổng rồi chạy lại. |
| Streamlit báo lỗi API | Đọc `api.log` và `ui.log` trong `$run`. Kiểm tra Python được chạy bằng tài khoản thường và `bwrap`, `setpriv` có sẵn. |
| Grafana mở được nhưng biểu đồ trống | Kiểm tra `up{job="condonet"}` trong Prometheus. Nếu giá trị là `0`, đọc `$run/collector.log` và kiểm tra cổng `9108` trên VM. |
