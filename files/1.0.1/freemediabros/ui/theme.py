"""Freemediabros visual identity for AppUI (native SwiftUI views from Python).

Original identity: an open speech bubble (social media) with a play sign
(media) and a signal leaving through the opening (free connectivity).
"""

import appui

INK = "#0F1115"
GRAPHITE = "#1A1E25"
SLATE = "#5B6B7F"
MIST = "#F4F1EC"
CORAL = "#FF5A3C"
TEAL = "#19C2A6"
AMBER = "#F5A524"
RED = "#E5484D"
SKY = "#4C8DFF"

STATE_STYLE = {
    "verified": (TEAL, "checkmark.shield.fill"),
    "probable": (AMBER, "shield.lefthalf.filled"),
    "unknown": (AMBER, "questionmark.diamond.fill"),
    "not_protected": (RED, "exclamationmark.shield.fill"),
    "direct": (SLATE, "globe"),
}

CHECK_STYLE = {
    "ok": (TEAL, "checkmark.circle.fill"),
    "warn": (AMBER, "exclamationmark.triangle.fill"),
    "fail": (RED, "xmark.octagon.fill"),
    "info": (SKY, "info.circle.fill"),
    "pending": (SLATE, "hourglass"),
}


def scheme_for(theme):
    return {"light": "light", "dark": "dark"}.get(theme)


def logo_mark(size=44):
    """The Freemediabros mark drawn with native shapes."""
    s = float(size)
    return appui.ZStack([
        appui.RoundedRectangle(corner_radius=s * 0.22).fill(INK).frame(width=s, height=s),
        appui.RoundedRectangle(corner_radius=s * 0.14).stroke(CORAL, line_width=max(2.0, s * 0.07))
        .frame(width=s * 0.56, height=s * 0.44).offset(x=-s * 0.03, y=s * 0.03),
        appui.Image(system_name="play.fill").font(size=s * 0.2).foreground_color(MIST).offset(x=-s * 0.02, y=s * 0.03),
        appui.Image(system_name="dot.radiowaves.right").font(size=s * 0.22, weight="bold")
        .foreground_color(TEAL).rotation_effect(-45).offset(x=s * 0.27, y=-s * 0.25),
    ]).frame(width=s, height=s).accessibility_label("Freemediabros")


def wordmark(size=28):
    return appui.HStack([
        appui.Text("free").font(size=size, weight="heavy", design="rounded"),
        appui.Text("media").font(size=size, weight="heavy", design="rounded").foreground_color(CORAL),
        appui.Text("bros").font(size=size, weight="heavy", design="rounded"),
    ], spacing=0)


def brand_header(subtitle=None, size=56):
    items = [logo_mark(size), appui.VStack([wordmark(size * 0.5)] + (
        [appui.Text(subtitle).font("subheadline").foreground_color("secondaryLabel")] if subtitle else []),
        alignment="leading", spacing=2)]
    return appui.HStack(items, spacing=14)


def tile(color, monogram, size=58, symbol=None):
    inner = appui.Text(monogram).font(size=size * 0.36, weight="bold", design="rounded").foreground_color("#FFFFFF")
    if symbol and not monogram:
        inner = appui.Image(system_name=symbol).font(size=size * 0.4).foreground_color("#FFFFFF")
    return appui.ZStack([
        appui.RoundedRectangle(corner_radius=size * 0.26).fill(color or SLATE).frame(width=size, height=size),
        inner,
    ]).frame(width=size, height=size)


def pill(text, color, symbol=None):
    content = [appui.Image(system_name=symbol).font("caption")] if symbol else []
    content.append(appui.Text(text).font("caption", weight="semibold").line_limit(1))
    return appui.HStack(content, spacing=4).padding(horizontal=10, vertical=5) \
        .foreground_color(color).background(color + "22", corner_radius=12)


def status_row(label, state, detail=None):
    color, symbol = STATE_STYLE.get(state, (SLATE, "circle"))
    rows = [appui.Image(system_name=symbol).font("title2").foreground_color(color),
            appui.VStack([appui.Text(label).font("headline")] +
                         ([appui.Text(detail).font("caption").foreground_color("secondaryLabel")] if detail else []),
                         alignment="leading", spacing=2), appui.Spacer()]
    return appui.HStack(rows, spacing=12)


def check_row(item):
    color, symbol = CHECK_STYLE.get(item["status"], (SLATE, "circle"))
    return appui.HStack([
        appui.Image(system_name=symbol).foreground_color(color),
        appui.VStack([appui.Text(item["label"]).font("subheadline", weight="semibold"),
                      appui.Text(item.get("detail") or "").font("caption").foreground_color("secondaryLabel")
                      .line_limit(3)], alignment="leading", spacing=2),
        appui.Spacer(),
    ], spacing=10)


def empty(title, symbol, description):
    return appui.ContentUnavailableView(title, system_image=symbol, description=description)


def primary(title, action, symbol=None):
    return appui.Button(title, action=action, system_image=symbol).button_style("bordered_prominent").tint(CORAL)


def secondary(title, action, symbol=None, role=None):
    return appui.Button(title, action=action, system_image=symbol, role=role).button_style("bordered")
