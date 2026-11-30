# Inventory và telemetry theo site

`lab/inventory-demo.json` ánh xạ Căn 101 vào lab gốc. `resident:eth1` là interface được đo. `sw:eth3`, patch panel và ổ mạng là các phần tử của tuyến ánh xạ. Khi thay đổi tuyến hoặc cấu hình điểm đo, tăng `revision` để mỗi quan sát gắn đúng bản đồ.

Cấp cùng `--inventory` cho API và Collector, kèm `--site-id` và chuỗi socket đã mô tả trong hướng dẫn danh tính. Collector ghi mẫu thô của lab và các sự kiện chuẩn hóa vào DB cùng site. Quản trị đọc bản đồ ở `GET /topology` và các nhóm sự cố đang mở ở `GET /network-incidents`. [Hướng dẫn danh tính](site-identity.md)

`GET /diagnostics` trả mẫu còn hạn trong `samples` và mẫu đã hết hạn trong `stale_samples`. Mỗi mẫu có nguồn, đích, thời điểm đo, TTL, trạng thái và `evidence_id`. Trạng thái `missing` trên mẫu mới cho biết probe không thu được dữ liệu. Quản trị dùng `GET /diagnostics/evidence/{evidence_id}` để đọc mẫu thô của điểm đo đã cấu hình. `POST /diagnostics/{scope_id}/suggest` nhận `hypothesis` và chỉ gợi ý probe trong danh sách đọc đã định.

Tình trạng kiểm soát và trạng thái vận hành là hai tín hiệu riêng. Nếu kiểm đối chứng đạt, mất carrier khoanh tuyến access. Việc xác định dây, thiết bị hoặc nguồn điện cần bằng chứng hiện trường. Khi có lỗi uplink hoặc switch tầng, nhóm sự cố dùng các căn đi qua thiết bị hoặc cổng đó. Sự kiện mất giám sát, thiếu đối chứng và tín hiệu mâu thuẫn có trạng thái riêng.

Schema hỗ trợ khai báo nguồn `snmpv3` với đích và tham chiếu thông tin đăng nhập chỉ đọc, hoặc nguồn `syslog` với máy gửi đã cấu hình. Chỉ phép đo Containerlab đã được nối với Collector trong lab hiện tại. Kết quả replay nằm riêng theo nguồn và provenance.

```bash
python -m pytest -q tests/test_network_diagnosis.py tests/test_collector.py tests/test_read_tools.py
```

## Phiếu và xác minh hiện trường

Chủ căn gửi phiếu qua `POST /apartments/{apartment_id}/tickets` với `Idempotency-Key` cố định cho mỗi lần gửi. Backend kiểm gán căn hiện hành. Phiếu trùng phạm vi và thời điểm được nối với một sự cố đang mở. Phiếu chưa có sự cố tương ứng xuất hiện ở `GET /field/tickets`.

Quản trị nhận ca từ phiếu hoặc sự cố, rồi ghi quan sát, nguyên nhân xác nhận và hậu kiểm qua các endpoint dưới `/field/incidents/{id}`. Hậu kiểm `probe` dùng tất cả mẫu liên quan còn mới sau mốc xác nhận. Hậu kiểm `field` lưu kết quả do người nhận ca ghi. Sau khi xác minh phục hồi, các phiếu đã liên kết đổi sang `restored` và lưu lịch sử trong hồ sơ sự cố. Một sự kiện mới sau khi ca đã đóng tạo hồ sơ mới.
