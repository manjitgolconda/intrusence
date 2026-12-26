"""
Security Report Generator — Intelligent Narrative PDF (ReportLab), CSV, and JSON reports.

Supports report types:
  - daily_summary / weekly_summary / monthly_summary
  - network_traffic
  - threat_detection
  - incident_report
  - threat_intelligence
  - threat_distribution
  - risk_assessment
  - ml_evaluation
  - system_performance
  - custom_report

Supports report styles:
  - executive (concise posture, key findings, top recommendations)
  - detailed  (default — full Sections 2–12 narrative & assessments)
  - technical (detailed + Technical Telemetry Appendix)

Applies centralized Intrusence branding, cover-page developer credits,
low-opacity diagonal watermark behind content, and wrapped per-page footers.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any
from xml.sax.saxutils import escape

from sqlalchemy.orm import Session

from backend.config.branding import (
    BRAND_COLORS,
    DEVELOPERS,
    LOGO_PATH,
    PDF_FOOTER_CONFIG,
    PDF_WATERMARK_CONFIG,
    PLATFORM_NAME,
    PLATFORM_SUBTITLE,
    POWERED_BY_PREFIX,
    WATERMARK_TEXT,
    get_branding_metadata,
)
from backend.services.reporting import (
    PERIOD_DAYS,
    VALID_REPORT_STYLES,
    build_intelligent_report,
)
from backend.utils.datetime_utils import DEFAULT_DISPLAY_TIMEZONE, format_display

__all__ = [
    "PERIOD_DAYS",
    "VALID_REPORT_STYLES",
    "build_report_data",
    "render_report_json",
    "render_report_csv",
    "render_report_pdf",
]


def _esc(val: Any) -> str:
    if val is None:
        return "unavailable"
    return escape(str(val))


def _fmt_bytes(num: int | float | None) -> str:
    if num is None:
        return "unavailable"
    n = float(num)
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.2f} GB"
    if n >= 1024 ** 2:
        return f"{n / (1024 ** 2):.2f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{int(n)} B"


def _fmt_opt(val: Any, suffix: str = "") -> str:
    if val is None:
        return "unavailable"
    return f"{val}{suffix}"


def _compute_watermark_layout(canvas, pagesize: tuple[float, float]) -> dict[str, float | str]:
    """Compute page-size-scaled font sizes and vertical offsets for the diagonal watermark."""
    import math

    page_w, page_h = float(pagesize[0]), float(pagesize[1])
    # Reference baseline is A4 (595.27 x 841.89 pt)
    scale = min(page_w / 595.27, page_h / 841.89)
    angle_deg = float(PDF_WATERMARK_CONFIG["angle"])
    rad = math.radians(angle_deg)

    # Safe diagonal width that keeps the rotated composition inside page margins.
    cos_a = max(abs(math.cos(rad)), 0.01)
    sin_a = max(abs(math.sin(rad)), 0.01)
    max_diag_w = min(page_w / cos_a, page_h / sin_a) * 0.80
    max_diag_w = min(max_diag_w, page_w * 0.90)

    title = str(PDF_WATERMARK_CONFIG["title"])
    subtitle = str(PDF_WATERMARK_CONFIG["subtitle"])
    primary_font = str(PDF_WATERMARK_CONFIG["primary_font"])
    secondary_font = str(PDF_WATERMARK_CONFIG["secondary_font"])

    primary_size = float(PDF_WATERMARK_CONFIG["primary_font_size"]) * scale
    title_w = canvas.stringWidth(title, primary_font, primary_size)
    if title_w > max_diag_w and title_w > 0:
        primary_size *= max_diag_w / title_w

    secondary_size = float(PDF_WATERMARK_CONFIG["secondary_font_size"]) * scale
    sub_w = canvas.stringWidth(subtitle, secondary_font, secondary_size)
    if sub_w > max_diag_w and sub_w > 0:
        secondary_size *= max_diag_w / sub_w

    return {
        "page_w": page_w,
        "page_h": page_h,
        "scale": scale,
        "angle": angle_deg,
        "title": title,
        "subtitle": subtitle,
        "primary_font": primary_font,
        "primary_size": primary_size,
        "primary_width": canvas.stringWidth(title, primary_font, primary_size),
        "secondary_font": secondary_font,
        "secondary_size": secondary_size,
        "secondary_width": canvas.stringWidth(subtitle, secondary_font, secondary_size),
        "max_diag_w": max_diag_w,
        "stroke_width": float(PDF_WATERMARK_CONFIG["primary_stroke_width"]) * scale,
        "primary_y": 6.0 * scale,
        "secondary_y": -15.5 * scale,
    }


def _draw_diagonal_watermark(canvas, doc_or_pagesize=None) -> None:
    """Draw the premium typographic diagonal watermark (INTRUSENCE + single-line credit)."""
    from reportlab.lib import colors

    if doc_or_pagesize is None:
        pagesize = canvas._pagesize
    elif hasattr(doc_or_pagesize, "pagesize"):
        pagesize = doc_or_pagesize.pagesize
    else:
        pagesize = doc_or_pagesize

    layout = _compute_watermark_layout(canvas, pagesize)
    wine_color = colors.HexColor(str(PDF_WATERMARK_CONFIG["color"]))
    primary_alpha = float(PDF_WATERMARK_CONFIG["primary_opacity"])
    secondary_alpha = float(PDF_WATERMARK_CONFIG["secondary_opacity"])

    canvas.saveState()
    canvas.translate(float(layout["page_w"]) / 2.0, float(layout["page_h"]) / 2.0)
    canvas.rotate(float(layout["angle"]))

    # Primary text: large extra-bold uppercase INTRUSENCE (isolated state so 2 Tr / stroke never leaks)
    canvas.saveState()
    canvas.setFillColor(wine_color)
    canvas.setStrokeColor(wine_color)
    if hasattr(canvas, "setFillAlpha"):
        canvas.setFillAlpha(primary_alpha)
    if hasattr(canvas, "setStrokeAlpha"):
        canvas.setStrokeAlpha(primary_alpha)
    canvas.setLineWidth(float(layout["stroke_width"]))
    primary_w = float(layout["primary_width"])
    text_obj = canvas.beginText(-primary_w / 2.0, float(layout["primary_y"]))
    text_obj.setFont(str(layout["primary_font"]), float(layout["primary_size"]))
    text_obj.setTextRenderMode(2)  # fill + stroke for extra-bold appearance
    text_obj.textOut(str(layout["title"]))
    canvas.drawText(text_obj)
    canvas.restoreState()

    # Secondary text: crisp, unstroked small single-line developer credit directly beneath INTRUSENCE
    canvas.saveState()
    canvas.setFillColor(wine_color)
    if hasattr(canvas, "setFillAlpha"):
        canvas.setFillAlpha(secondary_alpha)
    if hasattr(canvas, "setStrokeAlpha"):
        canvas.setStrokeAlpha(secondary_alpha)
    canvas.setLineWidth(0.0)
    secondary_w = float(layout["secondary_width"])
    sub_obj = canvas.beginText(-secondary_w / 2.0, float(layout["secondary_y"]))
    sub_obj.setFont(str(layout["secondary_font"]), float(layout["secondary_size"]))
    sub_obj.setTextRenderMode(0)  # fill only — razor sharp at 7.5 pt
    sub_obj.textOut(str(layout["subtitle"]))
    canvas.drawText(sub_obj)
    canvas.restoreState()

    canvas.restoreState()


def _make_numbered_canvas_class(report_id: str, generated_disp: str):
    """Two-pass ReportLab canvas drawing transparent watermark + wrapped footer + Page X of Y on every page."""
    from reportlab.lib import colors
    from reportlab.lib.utils import simpleSplit
    from reportlab.pdfgen import canvas as rl_canvas

    class BrandedNumberedCanvas(rl_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states: list[dict[str, Any]] = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                # Draw transparent watermark above opaque table cells so it stays visible on every page.
                _draw_diagonal_watermark(self, self._pagesize)
                self._draw_footer(total_pages)
                super().showPage()
            super().save()

        def _draw_footer(self, total_pages: int):
            page_w, _page_h = self._pagesize
            left_x = 36
            right_x = page_w - 36
            usable_w = right_x - left_x
            rule_y = float(PDF_FOOTER_CONFIG["rule_y"])

            self.saveState()
            if hasattr(self, "setFillAlpha"):
                self.setFillAlpha(1.0)
            if hasattr(self, "setStrokeAlpha"):
                self.setStrokeAlpha(1.0)

            self.setStrokeColor(colors.HexColor(PDF_FOOTER_CONFIG["border_color"]))
            self.setLineWidth(0.5)
            self.line(left_x, rule_y, right_x, rule_y)

            footer_font = "Helvetica"
            footer_size = float(PDF_FOOTER_CONFIG["font_size"])
            self.setFont(footer_font, footer_size)
            self.setFillColor(colors.HexColor(PDF_FOOTER_CONFIG["color"]))
            wrapped = simpleSplit(str(PDF_FOOTER_CONFIG["text"]), footer_font, footer_size, usable_w)
            y = rule_y - 10
            for line in wrapped:
                self.drawCentredString(page_w / 2.0, y, line)
                y -= 8.5

            meta_size = float(PDF_FOOTER_CONFIG["meta_font_size"])
            self.setFont("Helvetica", meta_size)
            self.setFillColor(colors.HexColor(PDF_FOOTER_CONFIG["meta_color"]))
            meta_y = float(PDF_FOOTER_CONFIG["meta_y"])
            self.drawString(left_x, meta_y, f"Report ID: {report_id} | Generated: {generated_disp}")
            self.drawRightString(right_x, meta_y, f"Page {self._pageNumber} of {total_pages}")
            self.restoreState()

    return BrandedNumberedCanvas


def build_report_data(
    db: Session,
    report_type: str = "daily_summary",
    data_source: str | None = None,
    tz_name: str = DEFAULT_DISPLAY_TIMEZONE,
    report_style: str = "detailed",
    session_id: str | None = None,
    time_range: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    incident_ids: list[int] | None = None,
) -> dict[str, Any]:
    """Build a single validated, style-aware intelligent report dict."""
    return build_intelligent_report(
        db=db,
        report_type=report_type,
        report_style=report_style,
        data_source=data_source,
        session_id=session_id,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        tz_name=tz_name,
        incident_ids=incident_ids,
    )


def render_report_json(data: dict[str, Any]) -> bytes:
    payload = dict(data)
    if "powered_by" not in payload:
        payload["powered_by"] = list(DEVELOPERS)
    if "branding" not in payload:
        payload["branding"] = get_branding_metadata()
    return json.dumps(payload, indent=2, default=str).encode("utf-8")


def render_report_csv(data: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["section", "metric", "value"])
    w.writerow(["meta", "report_id", data.get("report_id", "")])
    w.writerow(["meta", "report_type", data.get("report_type", "")])
    w.writerow(["meta", "report_style", data.get("report_style", "detailed")])
    w.writerow(["meta", "generated_at", data.get("generated_at", "")])
    w.writerow(["meta", "period_start", data.get("period_start", "")])
    w.writerow(["meta", "period_end", data.get("period_end", "")])
    w.writerow(["meta", "data_source", data.get("data_source_filter", "all")])
    scope = data.get("session_scope") or {}
    w.writerow(["meta", "resolved_session_id", scope.get("resolved_session_id") if scope.get("resolved_session_id") is not None else "all"])
    w.writerow(["meta", "powered_by", WATERMARK_TEXT])

    ex = data.get("executive_summary") or {}
    if ex:
        w.writerow(["executive_summary", "overall_security_assessment", ex.get("overall_security_assessment", "")])
        w.writerow(["executive_summary", "overview", ex.get("overview_paragraph", "")])

    for k, v in (data.get("summary") or {}).items():
        w.writerow(["summary", k, v])
    for b in data.get("all_traffic_buckets") or []:
        w.writerow(["all_traffic_buckets", b["key"], f"{b['count']} ({b['pct_of_all_flows']}%)"])
    for k, v in (data.get("severity_distribution") or {}).items():
        w.writerow(["severity", k, v])

    net = data.get("network_activity") or {}
    for k in (
        "captured_packets",
        "processed_packets",
        "dropped_packets",
        "drop_rate_pct",
        "completed_flows",
        "active_flows",
        "inbound_bytes",
        "outbound_bytes",
        "internal_hosts_count",
        "external_endpoints_count",
    ):
        if k in net:
            w.writerow(["network_activity", k, "unavailable" if net[k] is None else net[k]])

    for ta in data.get("threat_assessments") or []:
        w.writerow([
            "threat_assessment",
            ta["category"],
            f"count={ta['event_count']} pct_all={ta['pct_of_all_flows']}% pct_threat={ta['pct_of_threat_events']}% max_risk={ta['max_risk_score']} status={ta['investigation_status']}",
        ])
    for item in data.get("threat_distribution") or []:
        w.writerow(["threat", item["attack_type"], item["count"]])

    anom = data.get("anomaly_assessment") or {}
    for k in (
        "if_anomalies",
        "if_anomaly_pct",
        "rf_benign_predictions",
        "rf_attack_predictions",
        "model_disagreement_count",
        "corroborated_benign_anomalies",
        "unclassified_anomalies",
        "analyst_reviewed_false_positives",
    ):
        if k in anom:
            w.writerow(["anomaly_assessment", k, anom[k]])

    ti = data.get("threat_intelligence_summary") or {}
    if ti:
        for k in ("eligible_indicators", "successfully_enriched", "pending_enrichment", "unavailable_enrichment", "matched_indicators_count", "conflicting_evidence_count", "expired_or_stale_count"):
            w.writerow(["threat_intelligence", k, ti.get(k, 0)])

    risk = data.get("risk_assessment") or {}
    if risk:
        w.writerow(["risk_assessment", "formula_version", risk.get("formula_version", "")])
        w.writerow(["risk_assessment", "overall_security_assessment", risk.get("overall_security_assessment", "")])
        dist = risk.get("distribution") or {}
        for k in ("min", "median", "avg", "p95", "max"):
            w.writerow(["risk_assessment", f"score_{k}", "unavailable" if dist.get(k) is None else dist.get(k)])

    for inc in data.get("top_incidents") or []:
        w.writerow([
            "incident",
            f"#{inc['id']} {inc['title']}",
            f"{inc['severity']} risk={inc['highest_risk_score']} status={inc['status']} events={inc['event_count']}",
        ])

    for rec in data.get("recommendations") or []:
        w.writerow([
            "recommendation",
            f"{rec['id']} [{rec['priority']}] {rec['title']}",
            f"horizon={rec['horizon']} role={rec['responsible_role']} timeframe={rec['timeframe']} finding={rec['related_finding']}",
        ])

    plan = data.get("action_plan") or {}
    for horizon_key in ("immediate_actions", "short_term_improvements", "long_term_improvements"):
        for item in plan.get(horizon_key) or []:
            w.writerow(["action_plan", f"{horizon_key}:{item['id']}", f"[{item['priority']}] {item['title']} ({item['timeframe']})"])

    val = data.get("validation") or {}
    if val:
        w.writerow(["validation", "passed", val.get("passed")])
        w.writerow(["validation", "checks", f"{val.get('checks_passed')}/{val.get('checks_run')}"])
        if val.get("issues"):
            w.writerow(["validation", "issues", "; ".join(val["issues"])])

    return buf.getvalue().encode("utf-8")


def _build_horizontal_bar_drawing(items: list[tuple[str, int, str]], bar_color_hex: str = BRAND_COLORS["wine"], width: int = 460):
    """Render a crisp vector horizontal bar chart in ReportLab."""
    from reportlab.graphics.shapes import Drawing, Rect, String
    from reportlab.lib import colors

    row_h = 18
    height = max(28, len(items) * row_h + 12)
    d = Drawing(width, height)
    max_val = max((v for _, v, _ in items), default=1) or 1
    label_w = 175
    chart_w = 195
    bar_c = colors.HexColor(bar_color_hex)
    track_c = colors.HexColor("#F3E8E6")
    text_c = colors.HexColor("#1F1416")
    muted_c = colors.HexColor("#5C484C")

    y = height - row_h - 2
    for label, val, right_text in items:
        short_lbl = label if len(label) <= 30 else label[:27] + "..."
        d.add(String(0, y + 4, short_lbl, fontSize=7.5, fillColor=text_c))
        d.add(Rect(label_w, y + 2, chart_w, 10, fillColor=track_c, strokeColor=None))
        bw = (val / max_val) * chart_w if val > 0 else 0
        if bw > 0:
            d.add(Rect(label_w, y + 2, max(2.0, bw), 10, fillColor=bar_c, strokeColor=None))
        d.add(String(label_w + chart_w + 8, y + 4, right_text, fontSize=7.5, fillColor=muted_c))
        y -= row_h
    return d


def render_report_pdf(data: dict[str, Any], tz_name: str = DEFAULT_DISPLAY_TIMEZONE) -> bytes:
    """Render a branded, watermarked, multi-page SOC report PDF using ReportLab."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import (
        BaseDocTemplate,
        Frame,
        Image as RLImage,
        PageBreak,
        PageTemplate,
        Paragraph,
        Spacer,
        Table,
        TableStyle,
    )

    style_mode = str(data.get("report_style") or "detailed").lower()
    report_id = str(data.get("report_id") or "INT-LEGACY")
    report_title = data.get("report_type", "security_report").replace("_", " ").title()
    gen_disp = format_display(data["generated_at"], tz_name=tz_name)
    start_disp = format_display(data["period_start"], tz_name=tz_name)
    end_disp = format_display(data["period_end"], tz_name=tz_name)

    page_w, page_h = A4
    left_margin = 36
    right_margin = 36
    top_margin = 32
    bottom_margin = 58  # reserves room for divider, wrapped credit footer & metadata row

    buf = io.BytesIO()
    doc = BaseDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=left_margin,
        rightMargin=right_margin,
        topMargin=top_margin,
        bottomMargin=bottom_margin,
        title=f"{PLATFORM_NAME} {report_title} ({style_mode})",
    )
    frame = Frame(
        left_margin,
        bottom_margin,
        page_w - left_margin - right_margin,
        page_h - top_margin - bottom_margin,
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
        id="main_frame",
    )
    doc.addPageTemplates([
        PageTemplate(
            id="branded",
            frames=[frame],
        )
    ])

    styles = getSampleStyleSheet()
    burgundy = colors.HexColor(BRAND_COLORS["burgundy"])
    wine = colors.HexColor(BRAND_COLORS["wine"])
    coral = colors.HexColor(BRAND_COLORS["coral"])
    blush = colors.HexColor("#FFF4F1")
    grid_c = colors.HexColor("#D8C7C4")

    cover_brand_style = ParagraphStyle(
        "CoverBrand", parent=styles["Title"], fontSize=24, leading=28,
        alignment=TA_CENTER, textColor=burgundy, spaceAfter=4,
    )
    cover_sub_style = ParagraphStyle(
        "CoverSub", parent=styles["Normal"], fontSize=11, leading=15,
        alignment=TA_CENTER, textColor=wine, spaceAfter=18,
    )
    cover_title_style = ParagraphStyle(
        "CoverTitle", parent=styles["Heading1"], fontSize=16, leading=20,
        alignment=TA_CENTER, textColor=colors.HexColor("#1F1416"), spaceAfter=4,
    )
    cover_meta_style = ParagraphStyle(
        "CoverMeta", parent=styles["Normal"], fontSize=9.5, leading=13,
        alignment=TA_CENTER, textColor=colors.HexColor("#5C484C"), spaceAfter=2,
    )
    cover_powered_style = ParagraphStyle(
        "CoverPowered", parent=styles["Normal"], fontSize=9, leading=12,
        alignment=TA_CENTER, textColor=wine, spaceAfter=8,
    )
    cover_dev_style = ParagraphStyle(
        "CoverDev", parent=styles["Normal"], fontSize=11.5, leading=16,
        alignment=TA_CENTER, textColor=burgundy,
    )
    body_style = ParagraphStyle("BodySmall", parent=styles["Normal"], fontSize=8.5, leading=11.5, textColor=colors.HexColor("#1F1416"))
    muted_style = ParagraphStyle("MutedSmall", parent=styles["Normal"], fontSize=7.5, leading=10, textColor=colors.HexColor("#5C484C"))
    h2_style = ParagraphStyle("H2Brand", parent=styles["Heading2"], fontSize=11.5, leading=14, textColor=burgundy, spaceBefore=10, spaceAfter=4)
    h3_style = ParagraphStyle("H3Brand", parent=styles["Heading3"], fontSize=9.5, leading=12, textColor=wine, spaceBefore=6, spaceAfter=2)
    cell_style = ParagraphStyle("CellSmall", parent=styles["Normal"], fontSize=7.5, leading=9.5, textColor=colors.HexColor("#1F1416"))

    def make_table(rows: list[list[Any]], col_widths: list[int], header_color=burgundy, font_size: int = 8):
        t = Table(rows, colWidths=col_widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), header_color),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, grid_c),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [blush, colors.white]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), font_size),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        return t

    scope = data.get("session_scope") or {}
    sid_txt = f"Session #{scope['resolved_session_id']}" if scope.get("resolved_session_id") is not None else "All Matching Sessions"
    risk = data.get("risk_assessment") or {}
    overall = risk.get("overall_security_assessment") or "Insufficient evidence for assessment"

    story: list[Any] = []

    # ── Page 1: Premium Branded Cover Page ──
    accent_bar = Table([[""]], colWidths=[523], rowHeights=[8])
    accent_bar.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), burgundy),
        ("LINEBELOW", (0, 0), (-1, -1), 3, coral),
    ]))
    story.append(accent_bar)
    story.append(Spacer(1, 56))

    if LOGO_PATH.exists():
        logo_tbl = Table([[RLImage(str(LOGO_PATH), width=96, height=96)]], colWidths=[523])
        logo_tbl.setStyle(TableStyle([
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(logo_tbl)
        story.append(Spacer(1, 18))

    story.append(Paragraph(f"<b>{_esc(PLATFORM_NAME)}</b>", cover_brand_style))
    story.append(Paragraph(_esc(PLATFORM_SUBTITLE), cover_sub_style))

    divider = Table([[""]], colWidths=[160], rowHeights=[2])
    divider.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), wine)]))
    divider_wrap = Table([[divider]], colWidths=[523])
    divider_wrap.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    story.append(divider_wrap)
    story.append(Spacer(1, 26))

    story.append(Paragraph(f"<b>{_esc(report_title)}</b>", cover_title_style))
    story.append(Paragraph(f"{_esc(style_mode.title())} Security Assessment Report", cover_meta_style))
    story.append(Spacer(1, 16))

    cover_meta_rows = [
        ["Reporting Period", f"{start_disp}  to  {end_disp}"],
        ["Report ID", report_id],
        ["Generated At", f"{gen_disp} ({data['generated_at']})"],
        ["Capture Scope", sid_txt],
        ["Data Source", str(data.get("data_source_filter", "all"))],
        ["Overall Assessment", overall],
    ]
    cover_meta_tbl = Table(cover_meta_rows, colWidths=[150, 320])
    cover_meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F8ECEA")),
        ("BACKGROUND", (1, 0), (1, -1), colors.white),
        ("TEXTCOLOR", (0, 0), (0, -1), burgundy),
        ("TEXTCOLOR", (1, 0), (1, -1), colors.HexColor("#1F1416")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.5, grid_c),
        ("BOX", (0, 0), (-1, -1), 1.0, wine),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    cover_meta_wrap = Table([[cover_meta_tbl]], colWidths=[523])
    cover_meta_wrap.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    story.append(cover_meta_wrap)
    story.append(Spacer(1, 54))

    # Dedicated Developer Credit Block on Cover Page
    dev_lines_html = "<br/>".join(f"<b>{_esc(name)}</b>" for name in DEVELOPERS)
    credit_inner = [
        [Paragraph(f"<b>{_esc(POWERED_BY_PREFIX.upper())}</b>", cover_powered_style)],
        [Paragraph(dev_lines_html, cover_dev_style)],
    ]
    credit_card = Table(credit_inner, colWidths=[340])
    credit_card.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), blush),
        ("BOX", (0, 0), (-1, -1), 1.0, wine),
        ("LINEABOVE", (0, 0), (-1, 0), 3.0, burgundy),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, 0), 12),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
        ("TOPPADDING", (0, 1), (-1, 1), 2),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 14),
    ]))
    credit_wrap = Table([[credit_card]], colWidths=[523])
    credit_wrap.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    story.append(credit_wrap)

    story.append(PageBreak())

    # ── Page 2+: Report Body ──
    title_para = Paragraph(
        f"<b>{_esc(PLATFORM_NAME)} — {_esc(report_title)}</b>"
        f"<br/><font size='9' color='{BRAND_COLORS['wine']}'>{_esc(style_mode.title())} Security Assessment Report</font>",
        styles["Title"],
    )
    if LOGO_PATH.exists():
        hdr_tbl = Table([[RLImage(str(LOGO_PATH), width=40, height=40), title_para]], colWidths=[50, 473])
        hdr_tbl.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(hdr_tbl)
    else:
        story.append(title_para)

    story.append(Paragraph(
        f"Report ID: {_esc(report_id)} | Generated: {_esc(gen_disp)} | Source: {_esc(data.get('data_source_filter', 'all'))} | Scope: {_esc(sid_txt)}",
        muted_style,
    ))
    story.append(Paragraph(f"Period: {_esc(start_disp)} to {_esc(end_disp)}", muted_style))
    story.append(Spacer(1, 8))

    # Overall Security Assessment Banner
    banner_color = burgundy
    if "Critical" in overall:
        banner_color = colors.HexColor("#991B1B")
    elif "High-priority" in overall:
        banner_color = wine
    elif "Elevated" in overall:
        banner_color = colors.HexColor("#92400E")
    elif "Low observed" in overall:
        banner_color = colors.HexColor("#166534")
    banner = Table([[Paragraph(
        f"<font color='white'><b>Overall Security Assessment: {_esc(overall)}</b></font><br/>"
        f"<font size='7.5' color='#FFF4F1'>{_esc(risk.get('assessment_rationale', ''))}</font>",
        body_style,
    )]], colWidths=[523])
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), banner_color),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(banner)
    story.append(Spacer(1, 10))

    # Section 2: Executive Summary
    ex = data.get("executive_summary") or {}
    story.append(Paragraph("Executive Summary", h2_style))
    if ex.get("overview_paragraph"):
        story.append(Paragraph(_esc(ex["overview_paragraph"]), body_style))
        story.append(Spacer(1, 4))
    if ex.get("detection_significance_paragraph"):
        story.append(Paragraph(_esc(ex["detection_significance_paragraph"]), body_style))
        story.append(Spacer(1, 4))
    if ex.get("risk_posture_paragraph"):
        story.append(Paragraph(_esc(ex["risk_posture_paragraph"]), body_style))
        story.append(Spacer(1, 6))

    s = data["summary"]
    story.append(make_table([
        ["Metric", "Value", "Metric", "Value"],
        ["Total Eligible Flow Events", str(s["total_events"]), "Effective Threat Events", str(s.get("effective_threat_events", 0))],
        ["Normal Traffic (Effective)", str(s.get("effective_normal_traffic", s["benign_events"])), "Benign Anomalies", str(s.get("effective_benign_anomalies", 0))],
        ["Unclassified Anomalies", str(s.get("effective_unclassified_anomalies", s["unclassified_anomalies"])), "Alerts / Incidents", f"{s['total_alerts']} / {s['total_incidents']}"],
    ], [150, 111, 150, 112]))
    story.append(Spacer(1, 6))

    # All-Traffic Distribution Chart
    buckets = data.get("all_traffic_buckets") or []
    nonzero_buckets = [(b["label"], int(b["count"]), f"{b['count']} ({b['pct_of_all_flows']}%)") for b in buckets if b["count"] > 0]
    if nonzero_buckets:
        story.append(Paragraph("All-Traffic Classification Distribution", h3_style))
        story.append(_build_horizontal_bar_drawing(nonzero_buckets, BRAND_COLORS["burgundy"]))
        story.append(Spacer(1, 6))

    if ex.get("major_observations"):
        story.append(Paragraph("<b>Major Observations</b>", body_style))
        for obs in ex["major_observations"][:6]:
            story.append(Paragraph(f"• {_esc(obs)}", body_style))
    if ex.get("unresolved_concerns"):
        story.append(Spacer(1, 3))
        story.append(Paragraph("<b>Unresolved Concerns</b>", body_style))
        for unc in ex["unresolved_concerns"][:6]:
            story.append(Paragraph(f"• {_esc(unc)}", body_style))

    # Detailed + Technical sections
    if style_mode in ("detailed", "technical"):
        net = data.get("network_activity") or {}
        if net:
            story.append(Paragraph("Network Activity Summary", h2_style))
            story.append(make_table([
                ["Metric", "Observed Value", "Metric", "Observed Value"],
                ["Captured Packets", _fmt_opt(net.get("captured_packets")), "Processed Packets", _fmt_opt(net.get("processed_packets"))],
                ["Dropped Packets", _fmt_opt(net.get("dropped_packets")), "Drop Rate", _fmt_opt(net.get("drop_rate_pct"), "%")],
                ["Completed / Partial Flows", f"{net.get('completed_flows', 0)} / {net.get('partial_flows', 0)}", "Active Flows (live)", _fmt_opt(net.get("active_flows"))],
                ["Inbound Volume", _fmt_bytes(net.get("inbound_bytes")), "Outbound Volume", _fmt_bytes(net.get("outbound_bytes"))],
                ["Internal Hosts", str(net.get("internal_hosts_count", 0)), "External Endpoints", str(net.get("external_endpoints_count", 0))],
                ["Avg / Peak Packet Rate", f"{_fmt_opt(net.get('avg_packet_rate_pps'), ' pps')} / {_fmt_opt(net.get('peak_packet_rate_pps'), ' pps')}", "Avg / Peak Throughput", f"{_fmt_bytes(net.get('avg_throughput_bps'))}/s / {_fmt_bytes(net.get('peak_throughput_bps'))}/s"],
            ], [130, 131, 130, 132], header_color=burgundy, font_size=7))
            story.append(Spacer(1, 4))
            for pt in net.get("narrative_points") or []:
                story.append(Paragraph(f"• {_esc(pt)}", body_style))

        tas = data.get("threat_assessments") or []
        story.append(Paragraph("Detailed Threat Assessment", h2_style))
        if not tas:
            story.append(Paragraph(
                "No threat or suspicious-behaviour categories were observed within the monitored scope and timeframe. "
                "This does not prove the network is free of compromise.",
                body_style,
            ))
        else:
            chart_items = [(t["category"], int(t["event_count"]), f"{t['event_count']} ({t['pct_of_all_flows']}% all)") for t in tas[:10]]
            story.append(_build_horizontal_bar_drawing(chart_items, BRAND_COLORS["wine"]))
            story.append(Spacer(1, 4))
            for ta in tas[:10]:
                story.append(Paragraph(f"{_esc(ta['category'])} — {ta['event_count']} event(s) ({ta['pct_of_all_flows']}% of all flows, max risk {ta['max_risk_score']}/100)", h3_style))
                story.append(Paragraph(_esc(ta["plain_english_explanation"]), body_style))
                meta_line = (
                    f"Sources: {', '.join(ta['detection_sources'])} | Status: {ta['investigation_status']} | "
                    f"Event IDs: {', '.join('#' + str(eid) for eid in ta['supporting_event_ids'][:8]) or 'none'}"
                )
                story.append(Paragraph(_esc(meta_line), muted_style))

        anom = data.get("anomaly_assessment") or {}
        if anom:
            story.append(Paragraph("Anomaly & False-Positive Assessment", h2_style))
            story.append(make_table([
                ["Metric", "Value", "Metric", "Value"],
                ["IF Anomalies", f"{anom['if_anomalies']} ({anom['if_anomaly_pct']}%)", "RF Benign / Attack", f"{anom['rf_benign_predictions']} / {anom['rf_attack_predictions']}"],
                ["Model Disagreement", f"{anom['model_disagreement_count']} ({anom['model_disagreement_pct']}%)", "Benign Anomalies", str(anom["corroborated_benign_anomalies"])],
                ["Unclassified Anomalies", str(anom["unclassified_anomalies"]), "Reviewed FPs / Total", f"{anom['analyst_reviewed_false_positives']} / {anom['analyst_reviewed_total']}"],
            ], [130, 131, 130, 132], header_color=wine, font_size=7))
            story.append(Spacer(1, 3))
            story.append(Paragraph(_esc(anom.get("fpr_note", "")), muted_style))
            for exp in anom.get("evidence_backed_explanations") or []:
                story.append(Paragraph(f"• <b>{_esc(exp['factor'])}:</b> {_esc(exp['evidence'])}", body_style))

        ti = data.get("threat_intelligence_summary") or {}
        if ti:
            story.append(Paragraph("Threat Intelligence Summary", h2_style))
            prov_rows = [["Provider / Sensor", "Status", "Configured", "Notes"]]
            for p in ti.get("providers_status") or []:
                prov_rows.append([
                    _esc(p.get("display_name") or p.get("name")),
                    _esc(p.get("status")),
                    "Yes" if p.get("configured") else "No",
                    _esc((p.get("last_error") or ("Optional" if p.get("optional") else "Core"))[:45]),
                ])
            story.append(make_table(prov_rows, [145, 115, 70, 193], header_color=burgundy, font_size=7))
            story.append(Spacer(1, 3))
            story.append(Paragraph(
                f"Enriched: {ti.get('successfully_enriched', 0)} | Pending: {ti.get('pending_enrichment', 0)} | "
                f"Unavailable: {ti.get('unavailable_enrichment', 0)} | Matched IOCs: {ti.get('matched_indicators_count', 0)} | "
                f"Conflicts: {ti.get('conflicting_evidence_count', 0)} | Expired/Stale: {ti.get('expired_or_stale_count', 0)}",
                body_style,
            ))
            story.append(Paragraph(_esc(ti.get("absence_disclaimer", "")), muted_style))
            for ioc in (ti.get("matched_iocs") or [])[:8]:
                story.append(Paragraph(
                    f"• <b>{_esc(ioc['indicator_value'])}</b> ({_esc(ioc['provider'])}, {_esc(ioc['proposed_category'])}, "
                    f"events: {', '.join('#' + str(x) for x in ioc['related_event_ids'][:6])})"
                    + (" [EXPIRED]" if ioc.get("is_expired") else ""),
                    body_style,
                ))

        if risk:
            story.append(Paragraph(f"Risk Assessment ({_esc(risk.get('formula_version', ''))})", h2_style))
            dist = risk.get("distribution") or {}
            story.append(Paragraph(
                f"Risk score distribution — Min: {_fmt_opt(dist.get('min'))} | Median: {_fmt_opt(dist.get('median'))} | "
                f"Avg: {_fmt_opt(dist.get('avg'))} | P95: {_fmt_opt(dist.get('p95'))} | Max: {_fmt_opt(dist.get('max'))}",
                body_style,
            ))
            top_ev = risk.get("top_risk_events") or []
            if top_ev:
                rows = [["Event", "Source → Dest", "Category", "Risk", "Severity", "Dominant Factor"]]
                for te in top_ev[:8]:
                    rows.append([
                        f"#{te['event_id']}",
                        _esc(f"{te.get('source_ip') or '?'} → {te.get('destination_ip') or '?'}")[:30],
                        _esc(te.get("category") or te.get("effective_bucket"))[:22],
                        str(te.get("risk_score", 0)),
                        _esc(te.get("severity")),
                        _esc(te.get("dominant_component") or "—"),
                    ])
                story.append(make_table(rows, [45, 130, 120, 40, 63, 125], header_color=burgundy, font_size=6.8))

        ab = data.get("asset_behaviour_summary") or {}
        if ab:
            story.append(Paragraph("Asset Behaviour & Baseline Intelligence", h2_style))
            story.append(make_table([
                ["Metric", "Value", "Metric", "Value"],
                ["Profiled Assets", str(ab.get("profiled_assets", 0)), "Established Baselines", str(ab.get("established_baselines", 0))],
                ["Learning / Insufficient", f"{ab.get('learning_baselines', 0)} / {ab.get('insufficient_history', 0)}", "Drift / Stale / Disabled", f"{ab.get('drift_detected', 0)} / {ab.get('stale_baselines', 0)} / {ab.get('disabled_baselines', 0)}"],
                ["Significant Deviations", str(ab.get("total_deviations", 0)), "Quarantined (Anti-Poison)", str(ab.get("quarantined_observations", 0))],
            ], [130, 131, 130, 132], header_color=wine, font_size=7))
            story.append(Spacer(1, 3))
            story.append(Paragraph(_esc(ab.get("limitations", "")), muted_style))
            sig_devs = ab.get("significant_deviations") or []
            if sig_devs:
                d_rows = [["Asset", "Deviation", "Observed", "Expected", "Mag", "Conf"]]
                for sd in sig_devs[:6]:
                    d_rows.append([
                        _esc(sd.get("asset_ip"))[:18],
                        _esc(sd.get("deviation_type"))[:26],
                        _esc(sd.get("observed_value"))[:22],
                        _esc(sd.get("expected_range"))[:28],
                        str(sd.get("deviation_magnitude", 0)),
                        _esc(sd.get("evidence_confidence")),
                    ])
                story.append(Spacer(1, 2))
                story.append(make_table(d_rows, [75, 118, 92, 128, 42, 68], header_color=burgundy, font_size=6.5))
            for rec_txt in (ab.get("recommendations") or [])[:4]:
                story.append(Paragraph(f"• {_esc(rec_txt)}", body_style))

        am = data.get("alert_management_summary") or {}
        if am:
            story.append(Paragraph("Alert Management &amp; Response Summary", h2_style))
            am_sev = am.get("by_severity") or {}
            am_st = am.get("by_status") or {}
            ack_str = f"{am['avg_acknowledgement_minutes']} min" if am.get("avg_acknowledgement_minutes") is not None else "unavailable"
            res_str = f"{am['avg_resolution_minutes']} min" if am.get("avg_resolution_minutes") is not None else "unavailable"
            story.append(make_table([
                ["Metric", "Value", "Metric", "Value"],
                ["Total Alerts", str(am.get("total_alerts", 0)), "Unresolved Critical", str(am.get("unresolved_critical_alerts", 0))],
                ["Critical / High", f"{am_sev.get('CRITICAL', 0)} / {am_sev.get('HIGH', 0)}", "Medium / Low", f"{am_sev.get('MEDIUM', 0)} / {am_sev.get('LOW', 0)}"],
                ["New / Acknowledged", f"{am_st.get('NEW', 0)} / {am_st.get('ACKNOWLEDGED', 0)}", "Investigating / Resolved / FP", f"{am_st.get('INVESTIGATING', 0)} / {am_st.get('RESOLVED', 0)} / {am_st.get('FALSE_POSITIVE', 0)}"],
                ["Avg Ack Time", ack_str, "Avg Resolution Time", res_str],
            ], [130, 131, 130, 132], header_color=wine, font_size=7))
            story.append(Spacer(1, 2))
            story.append(Paragraph(_esc(am.get("supporting_evidence_summary", "")), muted_style))
            top_assets = am.get("most_affected_assets") or []
            if top_assets:
                story.append(Paragraph("<b>Most Affected Assets:</b> " + ", ".join(f"{_esc(x['ip_address'])} ({x['alert_count']})" for x in top_assets[:6]), body_style))
            for rec_txt in (am.get("recommendations") or [])[:4]:
                story.append(Paragraph(f"• {_esc(rec_txt)}", body_style))

        narratives = data.get("incident_narratives") or []
        if narratives:
            story.append(Paragraph("Incident Investigation Narratives", h2_style))
            for inc in narratives[:8]:
                story.append(Paragraph(f"Incident #{inc['incident_id']}: {_esc(inc['title'])} [{_esc(inc['severity'])} | Risk {inc['highest_risk_score']} | {_esc(inc['current_status'])}]", h3_style))
                story.append(Paragraph(
                    f"Events: {inc['event_count']} (repeated: {'Yes' if inc['repeated'] else 'No'}) | "
                    f"Sources: {_esc(', '.join(inc['source_ips'][:5]) or 'none')} | "
                    f"Assets: {_esc(', '.join(inc['affected_assets'][:5]) or 'none')}",
                    muted_style,
                ))
                story.append(Paragraph(f"ML Summary: {_esc(inc['ml_predictions_summary'])} | Analyst Actions: {_esc(inc['analyst_actions_note'])}", body_style))
                for tl in (inc.get("chronological_timeline") or [])[:6]:
                    story.append(Paragraph(f"  - {_esc(format_display(tl['timestamp'], tz_name=tz_name))} [{_esc(tl['stage'])}]: {_esc(tl['summary'])}", muted_style))

    # Recommendations (ALL styles; executive caps to top 6)
    recs = data.get("recommendations") or []
    story.append(Paragraph("Prioritized Defensive Recommendations", h2_style))
    if recs:
        shown_recs = recs[:6] if style_mode == "executive" else recs
        rec_rows = [["ID", "Priority", "Recommendation & Action", "Owner / Timeframe"]]
        for r in shown_recs:
            rec_rows.append([
                _esc(r["id"]),
                _esc(r["priority"]),
                Paragraph(
                    f"<b>{_esc(r['title'])}</b><br/>"
                    f"<font size='6.8' color='#5C484C'>Finding: {_esc(r['related_finding'])}</font><br/>"
                    f"{_esc(r['recommended_action'])}",
                    cell_style,
                ),
                Paragraph(f"{_esc(r['responsible_role'])}<br/><font size='6.8' color='#5C484C'>{_esc(r['timeframe'])}</font>", cell_style),
            ])
        story.append(make_table(rec_rows, [48, 42, 323, 110], header_color=wine, font_size=7))
    else:
        story.append(Paragraph("No specific remediation actions were triggered by the observed data.", body_style))

    # Action Plan
    plan = data.get("action_plan") or {}
    if any(plan.get(k) for k in ("immediate_actions", "short_term_improvements", "long_term_improvements")):
        story.append(Paragraph("Action Plan", h2_style))
        for label, key in (
            ("Immediate Actions", "immediate_actions"),
            ("Short-Term Improvements", "short_term_improvements"),
            ("Long-Term Improvements", "long_term_improvements"),
        ):
            items = plan.get(key) or []
            if items:
                story.append(Paragraph(f"<b>{label}:</b> " + "; ".join(f"{_esc(i['id'])} [{_esc(i['priority'])}] {_esc(i['title'])}" for i in items), body_style))

    # Technical Appendix (technical style only)
    tech = data.get("technical_appendix")
    if style_mode == "technical" and tech:
        story.append(Paragraph("Technical Telemetry Appendix", h2_style))
        bs = tech.get("baselines_summary") or {}
        dr = tech.get("drift_snapshot")
        story.append(Paragraph(
            f"Host Baselines: total={bs.get('total', 0)}, established={bs.get('established', 0)}, learning={bs.get('learning', 0)}, expired={bs.get('expired', 0)}. "
            + (f"Latest Drift: max_psi={dr['max_psi']:.3f}, status={dr['status']}." if dr else "Latest Drift: unavailable."),
            body_style,
        ))
        samples = tech.get("raw_event_samples") or []
        if samples:
            t_rows = [["Event", "Proto", "IF Raw", "Anom%", "RF Benign", "Bucket", "Risk", "Model"]]
            for sp in samples[:15]:
                t_rows.append([
                    f"#{sp['event_id']}",
                    _esc(sp["protocol"]),
                    f"{sp['if_raw_score']:.4f}" if sp.get("if_raw_score") is not None else "—",
                    f"{sp['anomaly_score']:.1f}" if sp.get("anomaly_score") is not None else "—",
                    f"{sp['benign_probability']*100:.1f}%" if sp.get("benign_probability") is not None else "—",
                    _esc(str(sp["effective_bucket"])[:18]),
                    str(sp["risk_score"]),
                    _esc(str(sp["model_version"])[:14]),
                ])
            story.append(Spacer(1, 4))
            story.append(make_table(t_rows, [42, 42, 54, 46, 54, 118, 36, 131], header_color=burgundy, font_size=6.5))

    # Model Status, Limitations & Validation Footer
    story.append(Paragraph("Model Status & Monitoring Limitations", h2_style))
    ml = data["ml_model"]
    story.append(Paragraph(
        f"Model Version: {_esc(ml['model_version'])} | Dataset Type: {_esc(ml['dataset_type'])} | Loaded: {_esc(ml['loaded'])}",
        body_style,
    ))
    for lim in data.get("limitations") or []:
        story.append(Paragraph(f"• {_esc(lim)}", muted_style))

    val = data.get("validation") or {}
    if val:
        story.append(Spacer(1, 6))
        status_txt = "PASSED" if val.get("passed") else "WARNINGS FOUND"
        story.append(Paragraph(
            f"<b>Automated Consistency Validation:</b> {status_txt} ({val.get('checks_passed', 0)}/{val.get('checks_run', 0)} checks passed).",
            muted_style,
        ))
        for issue in val.get("issues") or []:
            story.append(Paragraph(f"  - {_esc(issue)}", muted_style))

    doc.build(story, canvasmaker=_make_numbered_canvas_class(report_id, gen_disp))
    return buf.getvalue()
