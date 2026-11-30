# Kiến trúc CondoNet AI

## Đường đi gói

| VLAN | Nút mẫu | Gateway |
|---|---|---|
| 10 quản trị | admin | 10.60.10.1 |
| 20 cư dân | resident, DHCP | 10.60.20.1 |
| 30 khách | guest, DHCP | 10.60.30.1 |
| 40 camera | camera | 10.60.40.1 |
| 50 dịch vụ | svc | 10.60.50.1 |

Hai node mạng là sw và gw. WAN mô phỏng là node thứ tám ở `10.60.254.2/30`. Resident gửi khung Ethernet không tag vào cổng access. Bridge áp PVID 20 và đẩy gói có tag VLAN 20 qua trunk sw eth1 → gw eth1. Gw nhận gói ở `eth1.20`, kiểm chính sách nftables và định tuyến đến dịch vụ qua `eth1.50`. Sw bỏ tag trên access port của svc. Chiều trả về đi qua gw theo trạng thái conntrack. Chỉ lưu lượng được phép ra WAN mô phỏng mới qua SNAT `10.60.254.1`; endpoint WAN trả về IP nguồn đã quan sát.

Guest được phép DNS và WAN theo matrix. Portal và camera bị chặn. Khi kiểm deny, verifier làm probe dương từ nguồn hợp lệ và kiểm counter drop của gw. Cách kiểm này phân biệt chính sách chặn với lỗi dịch vụ.

## Thu thập, duyệt và xác minh

```mermaid
flowchart LR
    Lab["8 node Containerlab"] --> Collector["Collector và probe allowlist"]
    Lab --> EVE["Suricata EVE"]
    Collector --> Store["SQLite incident và bằng chứng"]
    EVE --> Store
    Store --> Agent["Agent và Ollama CPU"]
    Agent --> API["FastAPI và Streamlit"]
    Operator["Người vận hành"] --> API
    API --> Ticket["Approval SQLite, actor, digest và TTL"]
    Ticket --> Runner["Runner qua Unix socket"]
    Runner --> Lab
    Runner --> Audit["Snapshot, postcheck, canary, rollback và audit"]
    Collector --> Metrics["Prometheus và Grafana"]
```

Collector theo dõi trạng thái probe từ từng node. Ba mẫu DNS hoặc HTTP lỗi liên tiếp mới mở incident. EVE chỉ đưa các sự kiện khớp rule lab, VLAN, interface, IP và lease vào SQLite. Các ca VLAN, DHCP và mất gói lấy bằng chứng trực tiếp từ phép kiểm mở rộng trong lab và chỉ dẫn tới đề xuất điều tra. Ca policy giữ kết quả deny ở trạng thái đã chẩn đoán.

Backend lọc bằng chứng, giới hạn probe và xây danh sách lựa chọn cho model. Approval ràng buộc actor, hash kế hoạch, incident và thời hạn. Runner kiểm lại plan khi claim, khóa tài nguyên trong suốt action, lấy snapshot rồi mới chạy lệnh cố định. Runner xác minh đích, nguồn probe và canary. Với RB03, phần tử nftables mang dấu sở hữu theo approval và tự hết hạn sau 120 giây. Nếu postcheck fail, runner khôi phục snapshot và xác minh lại. Audit giữ trạng thái escalated khi baseline vẫn chưa phục hồi hoặc canary fail.

Entry point API vẫn dùng `POST /incidents/{id}/investigate`, `POST /incidents/{id}/approve`, `POST /incidents/{id}/reject` và `GET /incidents/{id}/action`. API còn có `/health`, `/topology`, `/incidents` và `/metrics`. UI truyền hash kế hoạch. Gateway và host lab dùng network mode `none` và chỉ được nối bằng các link topology.

## Hồ sơ đánh giá

`EvidenceStore` giữ đường dẫn gốc của repo và tra đường dẫn đã chuyển trong `evidence/migration-manifest.json`. Lệnh tổng hợp kiểm run ID, trường CSV, khoảng thời gian monotonic và audit trước khi tính các chỉ số. `trial.json` giữ các giá trị nguồn. `action-audit.json` giữ hồ sơ action theo incident và plan hash. Các đường dẫn lịch sử trong CSV vẫn tra được từ manifest, giữ nguyên byte gốc của từng lượt.

## Phạm vi mô phỏng

Packet path là IPv4. Cư dân dùng chung VLAN và có thể có lưu lượng nội VLAN ngoài tầm quan sát của sensor tại gw. Camera là HTTP nội bộ và WAN là điểm trả nguồn NAT. Những mẫu lab nhỏ dùng để kiểm chứng kịch bản và phạm vi, không dùng để suy rộng độ chính xác triển khai thật. Tài liệu dự án cũng giả định một operator và một VM dùng cùng đồng hồ monotonic.

Nguồn cấu hình và giao thức. [Containerlab Linux nodes](https://containerlab.dev/manual/kinds/linux/) · [Linux bridge](https://www.kernel.org/doc/html/latest/networking/bridge.html) · [Ollama structured output](https://docs.ollama.com/capabilities/structured-outputs) · [Suricata EVE JSON](https://docs.suricata.io/en/suricata-8.0.3/output/eve/eve-json-output.html) · [nftables](https://netfilter.org/projects/nftables/index.html).
