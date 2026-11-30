import httpx
from streamlit.testing.v1 import AppTest


APARTMENT = {"id": "a101", "site_id": "alpha", "display_name": "Căn 101 · Tầng 1 · Tòa A"}


def render_resident(client, apartments):
    from ui.portal import resident

    resident(client, {"apartments": apartments})


def test_resident_ui_uses_display_name_and_missing_status():
    def respond(request):
        assert request.url.path == "/apartments/a101/status"
        return httpx.Response(200, json={"status": "missing", "measured_at": None})

    with httpx.Client(base_url="http://local", transport=httpx.MockTransport(respond)) as client:
        screen = AppTest.from_function(render_resident, args=(client, [APARTMENT])).run()
        assert not screen.exception
        assert screen.selectbox[0].options == [APARTMENT["display_name"]]
        assert any("Chưa có dữ liệu mới" in element.value for element in screen.markdown)
        no_apartments = AppTest.from_function(render_resident, args=(client, [])).run()
        assert "chưa được gán căn hộ" in no_apartments.info[0].value


def test_report_reuses_idempotency_key_after_send_error():
    keys = []

    def respond(request):
        if request.method == "GET":
            return httpx.Response(200, json={"status": "healthy", "measured_at": "2026-11-29T01:00:00Z"})
        assert request.method == "POST" and request.url.path == "/apartments/a101/tickets"
        keys.append(request.headers["Idempotency-Key"])
        if len(keys) == 1:
            return httpx.Response(503)
        return httpx.Response(200, json={"id": "cn-demo", "details": {"symptom": "wifi_missing", "description": ""},
                                        "status": "received"})

    with httpx.Client(base_url="http://local", transport=httpx.MockTransport(respond)) as client:
        screen = AppTest.from_function(render_resident, args=(client, [APARTMENT])).run()
        screen.selectbox[1].select("Báo lỗi mạng").run()
        screen.radio[0].set_value("wifi_missing").run()
        button = next(item for item in screen.button if item.label == "Gửi phiếu")
        button.click().run()
        assert screen.error and "Hãy thử lại" in screen.error[0].value
        next(item for item in screen.button if item.label == "Gửi phiếu").click().run()
        assert keys[0] == keys[1]
        assert any("Đã gửi phiếu cn-demo" in row.value for row in screen.success)
