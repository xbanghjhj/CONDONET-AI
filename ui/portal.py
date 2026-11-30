import json
import os
from datetime import datetime
from uuid import uuid4
from zoneinfo import ZoneInfo

import httpx
import streamlit as st


PORTALS = {"resident": "Cổng cư dân", "operations": "Cổng vận hành"}
ROLES = {"condo_admin": "Quản trị tòa", "provider_engineer": "Kỹ sư nhà cung cấp"}
SYMPTOMS = {
    "wifi_missing": ("Không thấy tên Wi-Fi nhà tôi", "Mở danh sách Wi-Fi mà không thấy tên mạng thường dùng."),
    "wifi_join_failed": ("Thấy Wi-Fi nhưng không kết nối được", "Bấm vào tên Wi-Fi, máy vẫn báo không thể kết nối."),
    "wifi_no_internet": ("Đã kết nối Wi-Fi nhưng không vào Internet được", "Máy vẫn hiện biểu tượng Wi-Fi nhưng nhiều trang hoặc ứng dụng không tải."),
    "slow_or_intermittent": ("Mạng chậm hoặc lúc có lúc mất", "Video hay đứng hoặc cuộc gọi thường gián đoạn."),
    "one_app_or_site": ("Chỉ một ứng dụng hoặc trang web không dùng được", "Một ứng dụng lỗi nhưng các ứng dụng khác vẫn hoạt động."),
    "wired_no_internet": ("Máy cắm dây mạng không vào được Internet", "Máy đã cắm dây mạng nhưng trang web không mở."),
    "unknown": ("Tôi chưa rõ tình trạng", "Bạn có thể mô tả ngắn theo cách của mình."),
}
NETWORK_STATES = {"healthy": ("Đường mạng đang hoạt động", "green"), "failed": ("Đang có vấn đề đường mạng", "orange"),
                  "missing": ("Chưa có dữ liệu mới", "gray")}
TICKET_STATES = {"received": "Đã tiếp nhận", "checking": "Đang kiểm tra đường mạng", "restored": "Đã xác minh phục hồi"}
HYPOTHESES = {"access_path": "Tuyến access", "floor_path": "Kết nối tầng", "shared_path": "Tuyến dùng chung",
              "port_disabled": "Cổng bị tắt", "route_unavailable": "Thiếu route", "wan_failure": "Kết nối WAN",
              "gateway_unreachable": "Gateway không phản hồi", "resident_report": "Cư dân tự báo",
              "dns_failure": "Lỗi DNS", "web_failure": "Lỗi portal"}
CAUSES = {"access_path": "Đường access", "floor_uplink": "Uplink tầng", "wifi_cpe": "Wi-Fi hoặc CPE",
          "ip_address": "Cấp IP hoặc tuyến", "isp_handoff": "Điểm bàn giao ISP", "dns": "DNS", "web": "Portal"}


def local_time(value):
    if value is None:
        return "Chưa có mẫu"
    return datetime.fromisoformat(value).astimezone(ZoneInfo("Asia/Ho_Chi_Minh")).strftime("%d/%m/%Y %H:%M")


def api(client, method, path, **options):
    try:
        response = client.request(method, path, **options)
        response.raise_for_status()
    except httpx.HTTPStatusError as error:
        messages = {401: "Phiên đăng nhập đã hết hạn. Hãy đăng xuất và đăng nhập lại.",
                    403: "Tài khoản chưa được cấp quyền cho thao tác này.",
                    404: "Không tìm thấy dữ liệu trong phạm vi tài khoản.",
                    409: "Hồ sơ đã thay đổi hoặc chưa đủ điều kiện. Hãy kiểm tra lại trạng thái.",
                    422: "Một số thông tin chưa đúng định dạng. Hãy kiểm tra rồi gửi lại."}
        st.error(messages.get(error.response.status_code, "Hệ thống chưa xử lý được yêu cầu. Hãy thử lại."))
        return None
    except httpx.RequestError:
        st.error("Chưa kết nối được hệ thống. Hãy thử lại khi có mạng.")
        return None
    return response.json()


def send_ticket(client, apartment):
    identifier = apartment["id"]
    endpoint = f"/apartments/{identifier}/tickets"
    receipt_key = f"receipt-{identifier}"
    if receipt := st.session_state.get(receipt_key):
        st.success(f"Đã gửi phiếu {receipt['id']}")
        st.write(apartment["display_name"])
        st.write(SYMPTOMS[receipt["details"]["symptom"]][0])
        if receipt["details"]["description"]:
            st.text(receipt["details"]["description"])
        st.caption(TICKET_STATES[receipt["status"]])
        if st.button("Gửi phiếu khác", key=f"another-{identifier}"):
            del st.session_state[receipt_key]
            st.session_state.pop(f"idempotency-{identifier}", None)
            st.rerun()
        return

    symptom = st.radio("Bạn đang gặp tình trạng nào?", list(SYMPTOMS), index=None,
                       format_func=lambda value: SYMPTOMS[value][0], key=f"symptom-{identifier}")
    if symptom is None:
        return
    st.caption(SYMPTOMS[symptom][1])
    with st.form(f"report-{identifier}"):
        devices = st.number_input("Bao nhiêu thiết bị gặp lỗi?", min_value=1, max_value=1000, value=None, step=1,
                                  placeholder="Tôi chưa thử")
        estimate = st.selectbox("Bạn gặp lỗi từ khi nào?", ["unknown", "minutes", "hours", "today", "earlier"],
            format_func={"unknown": "Tôi không nhớ", "minutes": "Vài phút trước", "hours": "Vài giờ trước",
                         "today": "Hôm nay", "earlier": "Trước hôm nay"}.get)
        ongoing = st.selectbox("Lỗi còn xảy ra không?", [None, True, False],
                               format_func={None: "Tôi chưa rõ", True: "Còn xảy ra", False: "Đã hết"}.get)
        detail = ""
        if symptom == "one_app_or_site":
            value = st.text_input("Tên ứng dụng hoặc trang web (tùy chọn)", max_chars=150)
            detail = f"Ứng dụng hoặc trang web · {value}\n" if value else ""
        elif symptom == "wifi_missing":
            lights = st.selectbox("Hộp phát Wi-Fi còn sáng đèn không?", ["Tôi chưa xem", "Còn sáng", "Đã tắt"])
            detail = f"Đèn hộp phát · {lights}\n" if lights != "Tôi chưa xem" else ""
        description = st.text_area("Mô tả thêm (tùy chọn)", max_chars=800)
        st.write(f"Gửi cho **{apartment['display_name']}**")
        submitted = st.form_submit_button("Gửi phiếu", type="primary", width="stretch")
    if submitted:
        body = {"symptom": symptom, "device_count": devices, "start_estimate": estimate, "ongoing": ongoing,
                "description": detail + description}
        key = f"idempotency-{identifier}"
        payload = json.dumps(body, sort_keys=True, ensure_ascii=False)
        previous = st.session_state.get(key)
        if previous is None or previous[0] != payload:
            st.session_state[key] = (payload, uuid4().hex)
        with st.spinner("Đang gửi phiếu"):
            receipt = api(client, "POST", endpoint, json=body, headers={"Idempotency-Key": st.session_state[key][1]})
        if receipt:
            st.session_state[receipt_key] = receipt
            st.rerun()


def resident(client, profile):
    st.title("Mạng căn hộ")
    apartments = {item["id"]: item for item in profile["apartments"]}
    if not apartments:
        st.info("Tài khoản chưa được gán căn hộ. Hãy liên hệ ban quản lý tòa nhà.")
        return
    identifier = st.selectbox("Căn của bạn", list(apartments), format_func=lambda apt: apartments[apt]["display_name"])
    apartment = apartments[identifier]
    page = st.selectbox("Trang cư dân", ["Mạng căn hộ", "Báo lỗi mạng", "Phiếu của tôi"])
    if page == "Mạng căn hộ":
        with st.spinner("Đang lấy trạng thái mạng"):
            status = api(client, "GET", f"/apartments/{identifier}/status")
        if status:
            with st.container(border=True):
                st.subheader(apartment["display_name"])
                label, color = NETWORK_STATES[status["status"]]
                st.badge(label, color=color)
                st.caption(f"Cập nhật · {local_time(status['measured_at'])}")
                st.caption("Phạm vi đo · Đường mạng hệ thống theo dõi đến căn hộ")
    elif page == "Báo lỗi mạng":
        st.header(page)
        send_ticket(client, apartment)
    else:
        st.header(page)
        tickets = api(client, "GET", f"/apartments/{identifier}/tickets")
        if tickets == []:
            st.info("Bạn chưa gửi phiếu cho căn này.")
        for ticket in tickets or []:
            with st.container(border=True):
                st.subheader(SYMPTOMS[ticket["details"]["symptom"]][0])
                state = TICKET_STATES[ticket["status"]]
                if ticket["status"] == "checking":
                    state = f"{state} đến {apartment['display_name']}"
                st.write(state)
                st.caption(f"{ticket['id']} · {local_time(ticket['received_at'])}")


def field_detail(client, identifier):
    endpoint = f"/field/incidents/{identifier}"
    detail = api(client, "GET", endpoint)
    if detail is None:
        return
    finding = detail["finding"]
    st.subheader("Bằng chứng")
    for row in finding["observations"]:
        st.text(f"{row['point_id']} · {row['state']} · {local_time(row['observed_at'])} · {row['evidence_id']}")
    if not finding["observations"]:
        st.info("Hồ sơ đang chờ kiểm tra hiện trường.")
    st.subheader("Đề xuất và xác minh")
    st.write(f"Giả thuyết · {HYPOTHESES.get(finding['hypothesis'], finding['hypothesis'])}")
    if finding["confirmed_cause"]:
        st.text(f"Đã xác nhận · {finding['confirmed_cause']}")
    if not detail["closed_at"]:
        if st.button("Nhận ca", key=f"claim-{identifier}") and api(client, "POST", f"{endpoint}/claim"):
            st.rerun()
        with st.expander("Phân công"):
            subject = st.text_input("Định danh OIDC của quản trị nhận việc", key=f"assignee-{identifier}")
            if st.button("Giao ca", key=f"assign-{identifier}", disabled=not subject):
                if api(client, "POST", f"{endpoint}/assign", json={"subject": subject}):
                    st.rerun()
        if detail["work"]:
            phase = detail["work"]["state"]
            with st.form(f"field-{identifier}-{phase}"):
                labels = ["Ghi quan sát", "Xác nhận nguyên nhân"] if phase == "checking" else ["Ghi quan sát"]
                if phase == "awaiting_verification":
                    labels = ["Xác minh phục hồi", "Ghi nhận vẫn còn lỗi"]
                action = st.selectbox("Thao tác hiện trường", labels)
                note = st.text_area("Nội dung và kết quả kiểm tra", max_chars=1500)
                method = st.selectbox("Cách hậu kiểm", ["probe", "field"], format_func={"probe": "Probe", "field": "Hiện trường"}.get) if phase == "awaiting_verification" else None
                submit = st.form_submit_button("Lưu thao tác", type="primary")
            if submit and not note.strip():
                st.warning("Hãy ghi nội dung và kết quả kiểm tra.")
            elif submit:
                route = {"Ghi quan sát": "observe", "Xác nhận nguyên nhân": "confirm"}.get(action, "verify")
                body = {"note": note}
                if route == "verify":
                    body.update(method=method, result="restored" if action == "Xác minh phục hồi" else "still_failing")
                if api(client, "POST", f"{endpoint}/{route}", json=body):
                    st.rerun()
    st.subheader("Lịch sử")
    for row in detail["history"]:
        st.text(f"{local_time(row['recorded_at'])} · {row['event']} · {row['note'] or ''}")


def administration(client, render_review, show_topology):
    st.title("Vận hành tòa nhà")
    page = st.selectbox("Trang quản trị", ["Sự cố", "Sơ đồ tòa và tầng", "Phiếu hiện trường", "Duyệt thao tác"])
    if page == "Sự cố":
        st.header(page)
        incidents = api(client, "GET", "/network-incidents")
        if incidents == []:
            st.info("Chưa có sự cố mạng đang mở.")
        if incidents:
            indexed = {row["id"]: row for row in incidents}
            selected = st.selectbox("Sự cố đang xem", list(indexed), format_func=lambda key:
                f"{HYPOTHESES.get(indexed[key]['finding']['hypothesis'], indexed[key]['finding']['hypothesis'])} · "
                f"{indexed[key]['finding']['scope_id']} · {len(indexed[key]['finding']['affected_apartments'])} căn")
            field_detail(client, selected)
    elif page == "Sơ đồ tòa và tầng":
        graph = api(client, "GET", "/topology")
        if graph:
            show_topology(graph)
            assets = (graph.get("inventory") or {}).get("assets", [])
            for row in assets:
                st.text(f"{row['label']} · {row['kind']}")
    elif page == "Phiếu hiện trường":
        st.header(page)
        queue = api(client, "GET", "/field/tickets")
        if queue == []:
            st.info("Không có phiếu chờ kiểm tra.")
        for ticket in queue or []:
            with st.container(border=True):
                st.write(f"{ticket['apartment_id']} · {SYMPTOMS[ticket['details']['symptom']][0]}")
                st.caption(f"{ticket['id']} · {local_time(ticket['received_at'])}")
                if st.button("Nhận phiếu", key=f"ticket-{ticket['id']}"):
                    incident = api(client, "POST", f"/field/tickets/{ticket['id']}/claim")
                    if incident:
                        st.success("Đã nhận phiếu. Mở mục Sự cố để tiếp tục.")
    else:
        render_review(client)


def provider(client):
    st.title("Tri thức và phiên bản AI")
    page = st.selectbox("Trang kỹ sư", ["Ca chờ duyệt", "Kho kiến thức", "Đánh giá", "Phiên bản AI"])
    st.header(page)
    cases = api(client, "GET", "/knowledge/cases")
    versions = api(client, "GET", "/knowledge/versions")
    if cases is None or versions is None:
        return
    if page == "Ca chờ duyệt":
        pending = [case for case in cases if case["status"] == "pending"]
        if not pending:
            st.info("Chưa có ca chờ duyệt.")
        for case in pending:
            with st.form(f"candidate-{case['id']}"):
                st.caption(f"{case['id']} · {local_time(case['verified_at'])}")
                for symptom in case["symptoms"]:
                    st.text(SYMPTOMS[symptom][0])
                cause = st.selectbox("Nguyên nhân chuẩn hóa", list(CAUSES), format_func=CAUSES.get,
                                     index=list(CAUSES).index(case["cause"]) if case["cause"] in CAUSES else None)
                if st.form_submit_button("Duyệt ca"):
                    if cause is None:
                        st.warning("Chọn nguyên nhân chuẩn hóa trước khi duyệt.")
                    elif api(client, "POST", f"/knowledge/cases/{case['id']}/approve", json={"cause": cause}):
                        st.rerun()
    elif page == "Kho kiến thức":
        active = next((row for row in versions["releases"] if row["version"] == versions["active"]), None)
        st.caption(f"Đang phục vụ · {versions['active']}")
        if not active:
            st.info("Chưa phát hành hướng dẫn hiện trường.")
        for row in active["cards"] if active else []:
            st.subheader(CAUSES[row["cause"]])
            st.write(row["guidance"])
            st.write(row["verify"])
    elif page == "Đánh giá":
        st.caption("Replay quy tắc và hướng dẫn hiện trường")
        if not versions["releases"]:
            st.info("Chưa có kết quả đánh giá phiên bản.")
        for row in versions["releases"]:
            st.subheader(row["version"])
            st.table([{"Giai đoạn": label, **metrics} for label, metrics in row["evaluation"].items()],
                     hide_index=True, alt="Điểm replay trước và sau phát hành")
    else:
        st.caption(f"Đang phục vụ · {versions['active']}")
        available = [case["id"] for case in cases if case["status"] == "approved"]
        with st.form("release"):
            release = st.text_input("Mã phiên bản")
            selected = st.multiselect("Ca đã duyệt", available)
            if st.form_submit_button("Đánh giá và phát hành", type="primary"):
                if api(client, "POST", "/knowledge/versions", json={"version": release, "candidate_ids": selected}):
                    st.rerun()
        previous = ["baseline", *(row["version"] for row in versions["releases"])]
        version = st.selectbox("Phiên bản khôi phục", [name for name in previous if name != versions["active"]], index=None)
        if st.button("Rollback phiên bản", disabled=version is None):
            if api(client, "POST", f"/knowledge/versions/{version}/rollback"):
                st.rerun()


def render_portal(render_review, show_topology):
    st.set_page_config(page_title="CondoNet AI", page_icon=":material/hub:", layout="wide")
    chosen = st.query_params.get("portal")
    with st.container(horizontal=True, vertical_alignment="center"):
        st.caption("CondoNet AI")
        for key, label in PORTALS.items():
            if st.button(label, key=f"portal-{key}"):
                st.query_params["portal"] = key
                st.rerun()
    if not st.user.is_logged_in:
        st.title(PORTALS.get(chosen, PORTALS["resident"]))
        if chosen == "operations":
            st.write("Dành cho quản trị tòa nhà và kỹ sư nhà cung cấp.")
        else:
            st.write("Chủ căn theo dõi mạng và gửi phiếu. Khách thuê liên hệ chủ căn để báo lỗi.")
        if st.button("Đăng nhập hoặc tạo tài khoản", type="primary"):
            st.login()
        return
    if st.button("Đăng xuất", key="portal-logout"):
        st.logout()
    token = st.user.tokens.get("access")
    if not token:
        st.error("Phiên đăng nhập chưa có quyền truy cập API. Hãy đăng nhập lại.")
        return
    port = int(os.environ.get("CONDONET_API_PORT", "8080"))
    with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False,
                      headers={"Authorization": f"Bearer {token}"}, timeout=20) as client:
        profile = api(client, "GET", "/me")
        if profile is None:
            return
        staff = [role for role in ROLES if role in profile["roles"]]
        operations = chosen == "operations" or (chosen is None and staff and "resident" not in profile["roles"])
        if not operations:
            resident(client, profile)
        elif not staff:
            st.info("Tài khoản chưa được cấp quyền vận hành.")
        else:
            role = st.selectbox("Vai trò vận hành", staff, format_func=ROLES.get) if len(staff) > 1 else staff[0]
            if role == "condo_admin":
                administration(client, render_review, show_topology)
            else:
                provider(client)
