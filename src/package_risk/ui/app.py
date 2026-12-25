"""Streamlit Web Dashboard for DT076 Package Risk Analyzer (IMPLEMENTATION_PLAN §X).

5 trang tiếng Việt:
1. Tổng quan (System Overview)
2. Tra cứu package (Package Explorer & Risk Breakdown)
3. Graph (Interactive Dependency & CVE Graph via Plotly)
4. Cảnh báo (Triage Ranking & Analyst Review Form)
5. Thực nghiệm (Experiments, Ablation & Benchmark Metrics)
"""

from __future__ import annotations

import json
import os
from urllib.parse import quote

import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from lucide import lucide_icon

from package_risk import storage
from package_risk.analyst.reviews import list_reviews, submit_review
from package_risk.graph.builder import build_graph, pid
from package_risk.graph.export import neighbourhood
from package_risk.processing.importer import read_name_list
from package_risk.processing.names import canonical
from package_risk.scoring import combined
from package_risk.settings import active_dataset_name, get_dataset, load_config
from package_risk.ui.graph_view import (
    COLOR_CENTER,
    COLOR_NO_MAPPING,
    COLOR_REFERENCE,
    COLOR_RELEASE,
    COLOR_UNCERTAIN,
    COLOR_VERIFIED,
    GRAY_DISCLAIMER,
    compute_neighbourhood_metrics,
    create_network_plot,
    find_transitive_risk_nodes,
    label_file,
    load_cve_lookup,
    load_typosquatting_candidates,
)

st.set_page_config(
    page_title="DT076 - Package Risk Analyzer",
    page_icon=":material/security:",
    layout="wide",
)


def icon(name: str, size: int = 22, css_class: str = "") -> str:
    """Render a consistent Lucide SVG icon for dashboard HTML blocks."""
    return lucide_icon(name, cls=css_class, width=size, height=size, stroke_width=2)


def icon_mask(name: str) -> str:
    """Encode a Lucide SVG for CSS masks used by native Streamlit controls."""
    svg = lucide_icon(name, width=20, height=20, stroke="black", stroke_width=2)
    return f"url(\"data:image/svg+xml,{quote(svg)}\")"


def page_heading(title: str, subtitle: str, icon_name: str) -> None:
    st.markdown(
        f'<div class="page-head"><div class="page-title-wrap"><div class="page-icon">{icon(icon_name, 28)}</div>'
        f'<div><h1 class="page-title">{title}</h1><p class="page-subtitle">{subtitle}</p></div></div></div>',
        unsafe_allow_html=True,
    )

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@400;500;600;700;800&display=swap');
    :root { --ink:#0b1739; --muted:#60708d; --green:#078447; --line:#e4ebe8; }
    html, body, [class*="css"] { font-family:'Be Vietnam Pro', sans-serif; }
    .stApp {
        color:var(--ink);
        background:
          radial-gradient(circle at 84% 4%, rgba(201,244,218,.42), transparent 25rem),
          linear-gradient(140deg,#f8fbfa 0%,#ffffff 55%,#f4fbf7 100%);
    }
    .block-container { max-width:1600px; padding:1.35rem 2rem 3rem; }
    [data-testid="stSidebar"] { background:rgba(255,255,255,.92); border-right:1px solid #edf1f0; }
    [data-testid="stSidebar"] > div:first-child { padding-top:1.15rem; }
    [data-testid="stSidebar"] [data-testid="stRadio"] > label { display:none; }
    [data-testid="stSidebar"] [role="radiogroup"] { gap:.35rem; }
    [data-testid="stSidebar"] [role="radiogroup"] label {
        padding:.72rem .8rem; border-radius:12px; transition:.15s ease; color:#263b5e;
    }
    [data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
        background:#e3f5e9; color:#08763e; font-weight:700;
    }
    [data-testid="stSidebar"] [role="radiogroup"] label > div:first-child { display:none; }
    [data-testid="stSidebar"] .stSelectbox label { color:#718096; font-size:.82rem; }
    [data-testid="stSidebar"] .stAlert { border-radius:12px; }
    .brand { display:flex; gap:.8rem; align-items:center; margin:.2rem .2rem .7rem; }
    .brand-shield { width:50px; height:50px; display:grid; place-items:center; color:white;
      background:linear-gradient(145deg,#079151,#006b3d); border-radius:15px;
      box-shadow:0 8px 18px rgba(5,125,68,.2); }
    .brand-shield svg, .page-icon svg, .metric-icon svg, .inline-icon svg { display:block; }
    .inline-icon { display:inline-block; vertical-align:-4px; margin-right:.35rem; }
    .brand-name { font-size:1.22rem; font-weight:800; line-height:1.15; color:#071536; }
    .brand-name span { display:block; color:#08783f; }
    .brand-copy { color:#687895; line-height:1.65; font-size:.86rem; margin:0 .25rem 1.5rem; }
    .page-head { display:flex; justify-content:space-between; align-items:flex-start; gap:1rem; margin-bottom:1.2rem; }
    .page-title-wrap { display:flex; align-items:center; gap:1.05rem; }
    .page-icon { width:56px; height:56px; border-radius:15px; display:grid; place-items:center;
      color:#078447; background:rgba(255,255,255,.86); box-shadow:0 5px 18px rgba(18,75,51,.10); }
    .page-title { margin:0; font-size:2rem; line-height:1.2; font-weight:800; letter-spacing:-.035em; }
    .page-subtitle { margin:.28rem 0 0; color:#687b98; font-size:.95rem; }
    .updated { color:#48617e; font-size:.78rem; background:rgba(255,255,255,.72); padding:.65rem 1rem;
      border-radius:16px; text-align:center; box-shadow:0 5px 20px rgba(18,75,51,.04); }
    .updated b { display:block; margin-top:.15rem; color:#233b5d; }
    .metric-grid { display:grid; grid-template-columns:repeat(6,minmax(150px,1fr)); gap:1rem; margin:.6rem 0 1.35rem; }
    .metric-card { min-height:136px; background:rgba(255,255,255,.88); border:1px solid var(--line);
      border-radius:16px; padding:1rem; box-shadow:0 7px 22px rgba(21,64,48,.045); }
    .metric-top { display:flex; align-items:center; gap:.75rem; min-height:45px; }
    .metric-icon { width:42px; height:42px; flex:0 0 42px; border-radius:13px; display:grid; place-items:center; }
    .green{background:#dcf6e3;color:#13a04e}.blue{background:#e3f0ff;color:#0878df}
    .orange{background:#fff0d9;color:#e7830d}.violet{background:#eee3ff;color:#873fe4}
    .red{background:#ffe4e7;color:#ce1532}
    .metric-label { color:#405371; font-size:.75rem; line-height:1.35; }
    .metric-value { font-size:1.72rem; font-weight:800; letter-spacing:-.03em; margin:.45rem 0 .15rem 3.35rem; color:#071536; }
    .metric-note { color:#6a7b95; font-size:.68rem; margin-left:3.35rem; }
    .info-panel { border:1px solid #cdebd7; border-radius:16px; background:rgba(242,253,247,.76);
      padding:1rem 1.35rem 1.2rem; margin-bottom:1.25rem; }
    .panel-title { font-size:1rem; font-weight:750; color:#076f3d; margin-bottom:.9rem; }
    .data-types { display:grid; grid-template-columns:repeat(3,1fr); gap:0; }
    .data-type { display:grid; grid-template-columns:42px 1fr; gap:.8rem; padding:.15rem 1.25rem; border-right:1px solid #cde5d6; }
    .data-type:last-child { border-right:0; }
    .num { width:38px; height:38px; border-radius:50%; display:grid; place-items:center; color:#fff;
      background:linear-gradient(145deg,#48c55d,#15a242); font-weight:750; }
    .data-type b { display:block; color:#08733e; font-size:.84rem; margin:.15rem 0 .25rem; }
    .data-type p { margin:0; color:#536984; font-size:.76rem; line-height:1.55; }
    [data-testid="stExpander"] { border:1px solid #e1e9ec; border-radius:16px; background:rgba(255,255,255,.88); overflow:hidden; }
    [data-testid="stExpander"] summary { font-weight:700; color:#13233f; }
    [data-testid="stMetric"] { background:#fbfdff; border:1px solid #e2eaf0; border-radius:13px; padding:.8rem 1rem; }
    [data-testid="stMetricValue"] { color:#0a1a3e; font-weight:800; }
    @media(max-width:1200px){.metric-grid{grid-template-columns:repeat(3,1fr)}.data-types{grid-template-columns:1fr}.data-type{border-right:0;border-bottom:1px solid #cde5d6;padding:.8rem}}
    @media(max-width:700px){.block-container{padding:1rem}.metric-grid{grid-template-columns:repeat(2,1fr)}.page-head{display:block}.updated{margin-top:1rem}.page-title{font-size:1.55rem}}
    </style>
    """,
    unsafe_allow_html=True,
)


def get_ctx():
    cfg = load_config()
    ds_name = active_dataset_name()
    ds = get_dataset(cfg, ds_name)
    return ds, cfg


# ---------------- SIDEBAR NAVIGATION ----------------
ds, cfg = get_ctx()
st.sidebar.markdown(
    f"""
    <div class="brand"><div class="brand-shield">{icon('shield-check', 27)}</div><div class="brand-name">DT076<span>Risk Analyzer</span></div></div>
    <div class="brand-copy">Phát hiện package dependency<br>đáng ngờ bằng metadata<br>và graph</div>
    """,
    unsafe_allow_html=True,
)

# Dataset selector in sidebar (default: real)
selected_dataset = st.sidebar.selectbox(
    "Chế độ",
    options=["real", "fixture"],
    index=0 if ds.name == "real" else 1,
    help="Chuyển đổi giữa real (dữ liệu nghiên cứu) và fixture (kiểm thử/demo)",
)
if selected_dataset != ds.name:
    os.environ["PACKAGE_RISK_DATASET"] = selected_dataset
    st.rerun()

if ds.is_demo:
    st.sidebar.error("DỮ LIỆU MẪU (DEMO FIXTURE)", icon=":material/science:")
else:
    st.sidebar.success("Dữ liệu PyPI + NVD thật (RESEARCH)", icon=":material/database:")

# Top banner if demo fixture is chosen
if ds.is_demo:
    st.error("DỮ LIỆU MẪU, KHÔNG DÙNG CHO BÁO CÁO (FIXTURE - DEMO ONLY)", icon=":material/warning:")

page = st.sidebar.radio(
    "Điều hướng",
    options=[
        "1. Tổng quan",
        "2. Tra cứu package",
        "3. Đồ thị phụ thuộc (Graph)",
        "4. Cảnh báo & Triage",
        "5. Kết quả thực nghiệm",
    ],
    format_func=lambda item: {
        "1. Tổng quan": "Tổng quan",
        "2. Tra cứu package": "Dữ liệu & Tiền xử lý",
        "3. Đồ thị phụ thuộc (Graph)": "Xây dựng đồ thị",
        "4. Cảnh báo & Triage": "Phát hiện & Phân tích",
        "5. Kết quả thực nghiệm": "Đánh giá & Kết quả",
    }[item],
)

menu_icons = ["layout-dashboard", "database", "network", "scan-search", "chart-no-axes-combined"]
menu_css = "".join(
    f'[data-testid="stSidebar"] [role="radiogroup"] label:nth-child({index})::before {{'
    f'content:"";width:20px;height:20px;flex:0 0 20px;background:currentColor;'
    f'-webkit-mask:{icon_mask(name)} center/contain no-repeat;mask:{icon_mask(name)} center/contain no-repeat;}}'
    for index, name in enumerate(menu_icons, start=1)
)
st.markdown(f"<style>{menu_css}</style>", unsafe_allow_html=True)


# ---------------- TRANG 1: TỔNG QUAN ----------------
if page == "1. Tổng quan":
    st.markdown(
        f"""
        <div class="page-head">
          <div class="page-title-wrap"><div class="page-icon">{icon('layout-dashboard', 28)}</div><div>
            <h1 class="page-title">Tổng quan hệ thống</h1>
            <p class="page-subtitle">Hệ thống phân tích rủi ro từ package dependency dựa trên metadata, nguồn công khai và đồ thị liên kết.</p>
          </div></div>
          <div class="updated"><span class="inline-icon">{icon('calendar-days', 17)}</span> Cập nhật lần cuối<b>{ds.data_cutoff.strftime('%Y-%m-%d')}</b></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not ds.db_path.is_file():
        st.error(f"Cơ sở dữ liệu chưa được khởi tạo tại `{ds.db_path}`. Vui lòng chạy `python scripts/prepare.py`.")
    else:
        conn = storage.connect(ds.db_path)
        try:
            counts = storage.counts(conn)
        finally:
            conn.close()

        metric_cards = [
            ("green", "package-check", "Tổng số packages", counts["projects"], "Gói đã thu thập và xử lý"),
            ("blue", "database", "Packages từ CSDL (Rổ)", counts["reference_projects"], "Từ PyPI & NVD thật"),
            ("orange", "git-branch", "Số phiên bản (Release)", counts["releases"], "Phiên bản được phân tích"),
            ("violet", "network", "Ràng buộc phụ thuộc", counts["dependency_requirements"], "Quan hệ dependency"),
            ("red", "shield-alert", "CVE trong Snapshot", counts["cves"], "CVE đã phát hiện"),
            ("blue", "file-check-corner", "CVE đã xác minh", counts["cve_mappings_verified"], "Verified mappings"),
        ]
        cards_html = "".join(
            f'<div class="metric-card"><div class="metric-top"><div class="metric-icon {color}">{icon(icon_name, 22)}</div>'
            f'<div class="metric-label">{label}</div></div><div class="metric-value">{value:,}</div>'
            f'<div class="metric-note">{note}</div></div>'
            for color, icon_name, label, value, note in metric_cards
        )
        st.markdown(f'<div class="metric-grid">{cards_html}</div>', unsafe_allow_html=True)

        st.markdown(
            """
            <div class="info-panel"><div class="panel-title">Phân biệt ba loại dữ liệu trong hệ thống</div>
              <div class="data-types">
                <div class="data-type"><div class="num">1</div><div><b>Dữ liệu thực tế (real)</b><p>Dữ liệu lấy từ PyPI, NVD JSON và các nguồn công khai đáng tin cậy: metadata, package info và CVE.</p></div></div>
                <div class="data-type"><div class="num">2</div><div><b>Dữ liệu kiểm thử (fixture)</b><p>Dữ liệu giả lập phục vụ kiểm thử chức năng, offline và demo; không dùng để báo cáo kết quả nghiên cứu.</p></div></div>
                <div class="data-type"><div class="num">3</div><div><b>Nhãn / Chân lý (ground truth)</b><p>Danh sách package độc hại được kiểm chứng độc lập. Khi thiếu nhãn, hệ thống gắn cờ NO_GROUND_TRUTH để tránh nhầm lẫn.</p></div></div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        nvd_report_path = ds.processed_dir / "nvd_feed_report.json"
        if nvd_report_path.is_file():
            with st.expander("Chi tiết tập dữ liệu NVD đã xử lý (Processed Feed)", expanded=True, icon=":material/security:"):
                nvd_rep = json.loads(nvd_report_path.read_text(encoding="utf-8"))
                col_n1, col_n2, col_n3 = st.columns(3)
                col_n1.metric("Tổng CVE trong Feed", f"{nvd_rep['total_cves']:,}")
                col_n2.metric("CVE có điểm CVSS", f"{nvd_rep['count_with_cvss']:,}")
                col_n3.metric("CVE có cấu hình CPE", f"{nvd_rep['count_with_cpe']:,}")

                st.markdown(f"""
                - **File gốc**: `{nvd_rep['file']}` ({nvd_rep['file_size_bytes'] / (1024*1024):.2f} MB)
                - **SHA256**: `{nvd_rep['sha256']}` ({'✅ **Khớp**' if nvd_rep.get('sha256_match') else '❌ **KHÔNG khớp**'})
                - **Nguồn / Ngày tải**: `{nvd_rep['source']}` (Tải thủ công: `{nvd_rep['download_date']}`)
                - **Phạm vi Published**: `{nvd_rep['published_min']}` đến `{nvd_rep['published_max']}`
                - **Phạm vi LastModified**: `{nvd_rep['modified_min']}` đến `{nvd_rep['modified_max']}`
                - **Ứng viên có ngữ cảnh Python (tự động, chưa xác minh)**: **{nvd_rep['confident_matches_count']} CVE** (CPE vendor/product hoặc mô tả có từ khóa Python rõ ràng)
                - **Ứng viên mơ hồ (Uncertain)**: **{nvd_rep['uncertain_matches_count']} CVE** (trùng từ tiếng Anh trong mô tả nhưng thiếu ngữ cảnh Python - đã lưu riêng tại `data/labels/real/cve_mapping_uncertain.csv`)
                """)

        st.subheader("Thông tin bộ dữ liệu hiện tại")
        st.json({
            "dataset_name": ds.name,
            "evidence_level": ds.evidence_level,
            "data_cutoff": ds.data_cutoff.isoformat(),
            "raw_directory": str(ds.raw_dir),
            "database_path": str(ds.db_path),
            "graph_json_path": str(ds.graph_path),
        })

        if (ds.processed_dir / "missingness_report.json").is_file():
            st.subheader("Báo cáo dữ liệu bị thiếu (Missingness Report)")
            miss = json.loads((ds.processed_dir / "missingness_report.json").read_text(encoding="utf-8"))
            st.json(miss)


# ---------------- TRANG 2: TRA CỨU PACKAGE ----------------
elif page == "2. Tra cứu package":
    page_heading("Dữ liệu & Tiền xử lý", "Tra cứu metadata, phiên bản và điểm rủi ro của package.", "database")

    if not ds.db_path.is_file():
        st.error("Cơ sở dữ liệu chưa sẵn sàng.")
    else:
        conn = storage.connect(ds.db_path)
        try:
            items, _ = storage.list_projects(conn, limit=500)
            all_names = [it["normalized_name"] for it in items]
        finally:
            conn.close()

        query_input = st.selectbox("Chọn hoặc tìm kiếm package:", options=all_names)

        if query_input:
            c_name = canonical(query_input)
            conn = storage.connect(ds.db_path)
            try:
                p = storage.get_project(conn, c_name)
                releases = storage.releases_of(conn, p["id"]) if p else []
                cve_rows = conn.execute(
                    "SELECT * FROM cve_mappings WHERE project_id=?", (p["id"],)
                ).fetchall() if p else []
                g = build_graph(conn)
                refs = read_name_list(ds.references)
                ref_rows = {r["normalized_name"]: r for r in conn.execute("SELECT * FROM projects WHERE is_reference=1")}
                risk = combined.score_project(conn, g, p, refs, ref_rows, cfg, ds.data_cutoff) if p else None
            finally:
                conn.close()

            if not p or not risk:
                st.error("Không tìm thấy thông tin package.")
            else:
                col1, col2 = st.columns([2, 1])
                with col1:
                    st.subheader(f"Package: `{p['original_name']}` ({c_name})")
                    st.markdown(f"**Tóm tắt**: {p['summary'] or '*(Không có tóm tắt)*'}")
                    st.markdown(f"**Tác giả**: {p['author'] or '*(Không có)*'} | **Email**: {p['author_email'] or '*(Không có)*'}")
                    st.markdown(f"**Giấy phép**: `{p['license'] or 'UNKNOWN'}`")
                    st.markdown(f"**Trang chủ / Nguồn**: [PyPI Link](https://pypi.org/project/{c_name}/)")

                with col2:
                    st.metric("Typosquatting Suspicion (C)", f"{risk['typosquatting_suspicion']:.4f}")
                    st.metric("Triage Priority (D)", f"{risk['triage_priority']:.4f}")
                    if risk["known_vulnerability_exposure"] is not None:
                        st.metric("CVE Exposure", f"{risk['known_vulnerability_exposure']:.2f}")
                    else:
                        st.info(f"CVE Status: `{risk['known_vulnerability_status']}`")

                st.divider()
                st.subheader("Giải trình điểm số (Score Explanation)")
                st.json(risk["explanation"])

                st.subheader("Lịch sử phiên bản trong Snapshot")
                if releases:
                    df_rel = pd.DataFrame(releases)[["version_raw", "released_at", "yanked", "deps_metadata_status"]]
                    st.dataframe(df_rel, use_container_width=True)
                else:
                    st.write("Không có phiên bản nào trước mốc snapshot.")


# ---------------- TRANG 3: ĐỒ THỊ PHỤ THUỘC (GRAPH) ----------------
elif page == "3. Đồ thị phụ thuộc (Graph)":
    page_heading("Xây dựng đồ thị", "Khám phá quan hệ phụ thuộc và liên kết lỗ hổng trong snapshot.", "network")

    # YÊU CẦU 1: Chú thích màu (Legend) hiển thị ngay dưới tiêu đề đồ thị
    st.markdown(
        f"""
        <div style="background-color: #f8f9fa; border: 1px solid #dee2e6; border-radius: 8px; padding: 12px 18px; margin-bottom: 15px;">
          <div style="display: flex; gap: 20px; flex-wrap: wrap; align-items: center; font-size: 0.95em;">
            <span><span style="color: {COLOR_CENTER}; font-size: 1.3em;">●</span> <b>Xanh dương</b>: Package trung tâm đang chọn</span>
            <span><span style="color: {COLOR_RELEASE}; font-size: 1.3em;">●</span> <b>Cam</b>: Phiên bản dependency (<code>package==version</code>)</span>
            <span><span style="color: {COLOR_VERIFIED}; font-size: 1.3em;">●</span> <b>Đỏ</b>: Nút có CVE xác minh (<code>VERIFIED</code>)</span>
            <span><span style="color: {COLOR_UNCERTAIN}; font-size: 1.3em;">●</span> <b>Vàng</b>: Nút có CVE chưa chắc chắn (<code>UNCERTAIN</code>)</span>
            <span><span style="color: {COLOR_NO_MAPPING}; font-size: 1.3em;">●</span> <b>Xám</b>: Chưa ghép được CVE (<code>NO_VERIFIED_MAPPING</code>)</span>
            <span><span style="color: {COLOR_REFERENCE}; font-size: 1.3em;">●</span> <b>Xanh lá</b>: Package tham chiếu có tên gần giống (đường nét đứt)</span>
          </div>
          <div style="margin-top: 8px; font-size: 0.9em; color: #495057;">
            ⚠️ <b>Quy tắc an toàn</b>: <i>{GRAY_DISCLAIMER}</i> Viền đỏ đậm (⭕) biểu thị nút chịu <b>rủi ro lan truyền</b> từ dependency chứa CVE đã xác minh.
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not ds.db_path.is_file():
        st.error("Cơ sở dữ liệu chưa sẵn sàng.")
    else:
        conn = storage.connect(ds.db_path)
        try:
            g = build_graph(conn)
            # Load CVE lookup & Typosquatting lookup
            cve_lookup = load_cve_lookup(conn, label_file(ds, "cve_mapping_uncertain.csv"))
            typo_lookup = load_typosquatting_candidates(label_file(ds, "candidates.csv"))
        finally:
            conn.close()

        all_projs = sorted([d["name"] for _, d in g.nodes(data=True) if d.get("type") == "project"])

        col1, col2 = st.columns([1, 1])
        with col1:
            # Default to aiohttp (has CVE candidates) if available, else first item
            default_idx = all_projs.index("aiohttp") if "aiohttp" in all_projs else 0
            selected_node = st.selectbox("Chọn package trung tâm:", options=all_projs, index=default_idx)
        with col2:
            depth = st.slider("Độ sâu lân cận (Depth)", min_value=1, max_value=3, value=1)

        if selected_node:
            center_pid = pid(selected_node)
            c_norm = selected_node.lower().replace("_", "-")

            # YÊU CẦU 4: Cảnh báo tên giống nhau (Typosquatting Candidate)
            if c_norm in typo_lookup:
                t_info = typo_lookup[c_norm]
                st.warning(
                    f"🏷️ **Ứng viên cần xem xét**: Tên gần giống `{t_info['reference']}` "
                    f"(độ tương đồng: `{t_info['similarity'] * 100:.2f}%`, dạng biến thể: `{t_info.get('edit_types', 'N/A')}`) — "
                    f"*Ghi chú: Đây là ứng viên cần xem xét dựa trên khoảng cách chỉnh sửa tên, không khẳng định độc hại hay giả mạo.*"
                )

            # YÊU CẦU 5: Giới hạn tối đa khoảng 150 nút
            subg, truncated = neighbourhood(g, center_pid, depth=depth, max_nodes=150)
            if truncated:
                st.warning("⚠️ Đồ thị vượt quá giới hạn 150 nút; đã cắt bớt các nhánh xa và chỉ hiển thị 150 nút gần trung tâm nhất.")

            # YÊU CẦU 5: Bố cục đồ thị Plotly với seed cố định = 42
            fig = create_network_plot(subg, center_pid, cve_lookup, typo_lookup, seed=42)
            st.plotly_chart(fig, use_container_width=True)

            # YÊU CẦU 3: Bảng in số liệu rủi ro lan truyền & thống kê dependency
            metrics = compute_neighbourhood_metrics(g, selected_node, subg, cve_lookup)
            st.subheader(f"📊 Thống kê phụ thuộc & Rủi ro lan truyền của '{selected_node}'")

            col_m1, col_m2, col_m3, col_m4 = st.columns(4)
            col_m1.metric("Dependency Trực tiếp", metrics["direct_dependencies"])
            col_m2.metric("Dependency Gián tiếp", metrics["transitive_dependencies"])
            col_m3.metric("Số Dependents (Phụ thuộc vào nó)", metrics["dependents"])
            col_m4.metric("Nút có CVE trong Lân cận", metrics["cve_nodes_in_neighbourhood"])

            # Chi tiết các nút có CVE và rủi ro lan truyền
            transitive_nodes = find_transitive_risk_nodes(subg, cve_lookup)
            col_t1, col_t2 = st.columns(2)

            with col_t1:
                st.markdown("**🛡️ Các Package chứa CVE trong Lân cận:**")
                cve_table_rows = []
                for _, d in subg.nodes(data=True):
                    if d.get("type") == "project":
                        p_name = d.get("name", "").lower().replace("_", "-")
                        c_info = cve_lookup.get(p_name)
                        if c_info and c_info.get("status") in ("VERIFIED", "UNCERTAIN"):
                            cve_table_rows.append({
                                "Package": p_name,
                                "Trạng thái": c_info["status"],
                                "Số CVE": c_info["total_cves"],
                                "CVSS Max": f"{c_info['max_cvss']:.1f}" if c_info["max_cvss"] else "N/A",
                                "Mã CVE mẫu": ", ".join(x["cve_id"] for x in c_info.get("cves", [])[:3]),
                            })
                if cve_table_rows:
                    st.dataframe(pd.DataFrame(cve_table_rows), use_container_width=True)
                else:
                    st.info("Không có package nào có CVE đã lập ánh xạ trong vùng lân cận này.")

            with col_t2:
                st.markdown("**⚠️ Các Nút chịu Rủi ro Lan truyền (Viền đỏ ⭕):**")
                trans_rows = []
                for n in sorted(transitive_nodes):
                    d = subg.nodes[n]
                    trans_rows.append({
                        "Node": d.get("label", n),
                        "Loại": d.get("type", "unknown"),
                        "Ảnh hưởng": "Phụ thuộc vào component có lỗ hổng CVE",
                    })
                if trans_rows:
                    st.dataframe(pd.DataFrame(trans_rows), use_container_width=True)
                else:
                    st.info("Chưa ghi nhận rủi ro lan truyền từ CVE đã xác minh (không đồng nghĩa là an toàn).")


# ---------------- TRANG 4: CẢNH BÁO & TRIAGE ----------------
elif page == "4. Cảnh báo & Triage":
    page_heading("Phát hiện & Phân tích", "Xếp hạng ứng viên đáng ngờ và hỗ trợ chuyên viên thẩm định.", "scan-search")
    st.markdown("Xếp hạng các ứng viên cần chuyên viên an toàn thông tin rà soát và ghi nhận nhãn.")

    if not ds.db_path.is_file():
        st.error("Cơ sở dữ liệu chưa sẵn sàng.")
    else:
        conn = storage.connect(ds.db_path)
        try:
            g = build_graph(conn)
            refs = read_name_list(ds.references)
            ref_rows = {r["normalized_name"]: r for r in conn.execute("SELECT * FROM projects WHERE is_reference=1")}
            scores = combined.score_dataset(conn, g, refs, cfg, ds.data_cutoff, persist=False)
        finally:
            conn.close()

        # Filter candidate packages only
        candidates = [p for p in scores if not p["is_reference"]]
        candidates_sorted = sorted(candidates, key=lambda x: x["triage_priority"], reverse=True)

        table_data = []
        for c in candidates_sorted:
            table_data.append({
                "Package": c["project"],
                "Giống với (Ref)": c["reference"],
                "Typo Score": round(c["typo_score"], 4),
                "Suspicion (C)": round(c["typosquatting_suspicion"], 4),
                "Triage Priority (D)": round(c["triage_priority"], 4),
                "CVE Status": c["known_vulnerability_status"],
                "Edit Types": ", ".join(c["typo"]["edit_types"]),
            })

        df_cands = pd.DataFrame(table_data)
        st.dataframe(df_cands, use_container_width=True)

        st.divider()
        st.subheader("📝 Biểu mẫu thẩm định của Analyst (Human-in-the-loop)")

        col_form1, col_form2 = st.columns(2)
        with col_form1:
            target_candidate = st.selectbox("Chọn package để ghi nhận review:", options=[c["project"] for c in candidates_sorted])
            review_label = st.selectbox("Phán đoán nhãn (Label):", options=["positive", "negative", "unknown"])
            reviewer_name = st.text_input("Tên / Mã định danh Analyst:", value="analyst_1")

        with col_form2:
            evidence_link = st.text_input("Đường dẫn bằng chứng (Evidence URL):", placeholder="https://...")
            review_notes = st.text_area("Ghi chú đánh giá:", placeholder="Lý do và bằng chứng cho nhãn đã chọn")

        if st.button("Lưu kết quả thẩm định vào Database"):
            if not reviewer_name.strip():
                st.error("Vui lòng nhập định danh người đánh giá.")
            else:
                conn = storage.connect(ds.db_path)
                try:
                    rid = submit_review(
                        conn=conn,
                        candidate_id=target_candidate,
                        label=review_label,
                        reviewer=reviewer_name,
                        evidence_url=evidence_link,
                        notes=review_notes,
                    )
                    st.success(f"Đã lưu đánh giá thành công! ID: {rid}")
                finally:
                    conn.close()

        # Hiển thị các đánh giá gần nhất
        conn = storage.connect(ds.db_path)
        try:
            recent_reviews = list_reviews(conn, limit=10)
        finally:
            conn.close()

        if recent_reviews:
            st.subheader("Các thẩm định gần đây trong hệ thống")
            st.dataframe(pd.DataFrame(recent_reviews), use_container_width=True)


# ---------------- TRANG 5: KẾT QUẢ THỰC NGHIỆM ----------------
elif page == "5. Kết quả thực nghiệm":
    page_heading("Đánh giá & Kết quả", "Theo dõi chỉ số thực nghiệm và so sánh các biến thể mô hình.", "chart-no-axes-combined")
    st.markdown("Xem lại các đợt chạy thực nghiệm (3 seeds x 3 grouped folds), so sánh Precision@K và benchmark tài nguyên.")

    exp_dir = ds.root / "experiments" / "results"
    runs = sorted([d.name for d in exp_dir.glob("run_*")], reverse=True) if exp_dir.is_dir() else []

    if not runs:
        st.info("Chưa có lần chạy thực nghiệm nào. Vui lòng thực thi `python scripts/run_experiments.py`.")
    else:
        selected_run = st.selectbox("Chọn đợt chạy thực nghiệm (Run ID):", options=runs)
        run_path = exp_dir / selected_run

        metrics_file = run_path / "metrics.json"
        if metrics_file.is_file():
            metrics = json.loads(metrics_file.read_text(encoding="utf-8"))

            st.markdown(f"**Dataset**: `{metrics['dataset']}` (`{metrics['evidence_level']}`) | **Thời gian**: `{metrics['timestamp_utc']}`")
            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Candidates Đánh giá", metrics["eligible_candidates"])
            col2.metric("Thời gian chạy (Wall)", f"{metrics['benchmarks']['wall_time_s']}s")
            col3.metric("Bộ nhớ RAM (Peak)", f"{metrics['benchmarks']['tracemalloc_peak_mb']} MB")
            col4.metric("Update Tăng dần", f"{metrics['update_time_incremental_s']}s")

            st.subheader("Độ bao phủ (Coverage Dimensions)")
            st.json(metrics["coverage"])

            st.subheader("So sánh các biến thể mô hình (Ablation: Precision@K)")
            variants_data = []
            for var, v_dict in metrics["overall_by_variant"].items():
                variants_data.append({
                    "Variant": var,
                    "P@5": str(v_dict.get("P@5")),
                    "P@5 95% CI": str(v_dict.get("P@5_ci_95")),
                    "P@5 chênh lệch so với A (95% CI)": str(v_dict.get("P@5_diff_vs_A_ci_95", "-")),
                    "P@10": str(v_dict.get("P@10")),
                    "P@10 95% CI": str(v_dict.get("P@10_ci_95")),
                    "P@20": str(v_dict.get("P@20")),
                    "P@20 95% CI": str(v_dict.get("P@20_ci_95")),
                })
            st.dataframe(pd.DataFrame(variants_data), use_container_width=True)

            # Biểu đồ thanh Precision@K nếu có nhãn
            if metrics.get("labeled_ground_truth_count", 0) > 0 and metrics["overall_by_variant"]["A"]["P@5"] != "NO_GROUND_TRUTH":
                chart_data = []
                for var, v_dict in metrics["overall_by_variant"].items():
                    for k in (5, 10, 20):
                        val = v_dict.get(f"P@{k}")
                        if isinstance(val, (int, float)):
                            chart_data.append({"Variant": var, "K": f"P@{k}", "Precision": val})
                if chart_data:
                    df_chart = pd.DataFrame(chart_data)
                    fig_p = go.Figure()
                    for k_name in ["P@5", "P@10", "P@20"]:
                        sub = df_chart[df_chart["K"] == k_name]
                        fig_p.add_trace(go.Bar(x=sub["Variant"], y=sub["Precision"], name=k_name))
                    fig_p.update_layout(barmode="group", title="So sánh Precision@K giữa Baseline A và các biến thể")
                    st.plotly_chart(fig_p, use_container_width=True)
            else:
                st.info("⚠️ Đợt chạy này không có Ground Truth Labels (`NO_GROUND_TRUTH`). Báo cáo hiển thị xếp hạng và độ bao phủ.")

            results_csv = run_path / "results.csv"
            if results_csv.is_file():
                st.subheader("Chi tiết kết quả các Folds (results.csv)")
                st.dataframe(pd.read_csv(results_csv), use_container_width=True)
