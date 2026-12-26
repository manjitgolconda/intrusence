"""
Centralized Intrusence Branding, Developer Credit & Watermark Configuration.

Single source of truth for developer names, exact ordering, official brand
colours, logo path, watermark text, and PDF cover/watermark/footer styling.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

PLATFORM_NAME = "INTRUSENCE"
PLATFORM_SUBTITLE = (
    "Intelligent Network Security Monitoring and Intrusion Detection Platform"
)

# Exact official spelling and order — never abbreviate, reorder, or omit.
DEVELOPERS: tuple[str, ...] = (
    "Manjit Golconda",
    "G. Andrew",
    "T. Vinod Kumar",
    "E. Manikanth Reddy",
)

DEVELOPER_SEPARATOR = " · "
POWERED_BY_PREFIX = "Powered by"
WATERMARK_TEXT = (
    f"{POWERED_BY_PREFIX} {DEVELOPER_SEPARATOR.join(DEVELOPERS)}"
)
# Pure ASCII variant for HTTP response headers (avoids Latin-1/UTF-8 mismatch).
HTTP_POWERED_BY_HEADER = f"{POWERED_BY_PREFIX} {' | '.join(DEVELOPERS)}"

# Exact official Intrusence brand colours.
BRAND_COLORS: dict[str, str] = {
    "burgundy": "#351016",
    "wine": "#A52E36",
    "crimson": "#E25454",
    "coral": "#FF806A",
    "peach": "#FFB29D",
    "blush": "#FFE5DE",
}

LOGO_PATH: Path = (
    Path(__file__).resolve().parent.parent.parent
    / "frontend"
    / "public"
    / "intrusence-logo.png"
)

PDF_WATERMARK_CONFIG: dict[str, Any] = {
    "angle": 30,
    "color": BRAND_COLORS["wine"],  # #A52E36
    "title": PLATFORM_NAME,         # INTRUSENCE
    "subtitle": WATERMARK_TEXT,     # Powered by Manjit Golconda · G. Andrew · T. Vinod Kumar · E. Manikanth Reddy
    "primary_font": "Helvetica-Bold",
    "primary_font_size": 66.0,      # 60–72 pt on A4
    "primary_opacity": 0.13,        # 10–15%
    "primary_stroke_width": 1.15,   # extra-bold weight enhancement
    "secondary_font": "Helvetica",
    "secondary_font_size": 7.5,     # 7–8 pt on A4
    "secondary_opacity": 0.22,      # 20–25%
    "opacity": 0.13,                # alias kept for backward compat
    "title_font_size": 66.0,        # alias kept for backward compat
    "subtitle_font_size": 7.5,      # alias kept for backward compat
}

PDF_FOOTER_CONFIG: dict[str, Any] = {
    "text": WATERMARK_TEXT,
    "font_size": 7.5,
    "meta_font_size": 7.0,
    "color": "#5C484C",
    "meta_color": "#6E5A5E",
    "border_color": "#D8C7C4",
    "rule_y": 44,
    "meta_y": 17,
}


def get_branding_metadata() -> dict[str, Any]:
    """Return serializable branding metadata for JSON reports and APIs."""
    return {
        "platform_name": PLATFORM_NAME,
        "platform_subtitle": PLATFORM_SUBTITLE,
        "powered_by": list(DEVELOPERS),
        "watermark_text": WATERMARK_TEXT,
        "colors": dict(BRAND_COLORS),
    }
