"""Freemediabros interface — native AppUI views (SwiftUI rendered by PythonIDE).

Layout for iPad: sidebar (Social Hub, tabs, library, tools) + browser detail
with a real WKWebView per live tab. Every other module opens as a sheet.
"""

import os

import appui

from ..browser import model as bmodel
from ..connect import catalog, clients, modes, verify
from ..core.version import APP_VERSION
from ..diagnostics import checks as diag
from ..licensing.manager import STATE_LABELS
from ..recovery import backup
from . import theme as T
from .controller import partial


# =================================================================== root

def body(c):
    st = c.state
    _ = st.rev  # dependency for rebuilds after model changes
    root = appui.NavigationSplitView(
        sidebar=sidebar(c),
        detail=detail(c),
        column_visibility=st.columns,
        on_change=c.set_columns,
    )
    root = root.sheet(is_presented=st.sheet is not None, content=lambda: sheet_content(c), on_dismiss=c.close_sheet)
    confirm = st.confirm or {}
    # always attached (shown or not): adding or removing a modifier on the root rebuilds the pages
    root = root.alert(confirm.get("title", ""), message=confirm.get("message", ""), is_presented=bool(st.confirm),
                      on_dismiss=partial(c.answer, False),
                      actions=[appui.Action("Cancelar", action=partial(c.answer, False), role="cancel"),
                               appui.Action("Aceptar", action=partial(c.answer, True), role="destructive")])
    scheme = T.scheme_for(c.ctx.settings.get("appearance.theme", "auto"))
    if scheme:
        root = root.preferred_color_scheme(scheme)
    return root.tint(T.CORAL).task(c.first_render)


# =================================================================== sidebar

def sidebar(c):
    ctx = c.ctx
    lic = c.license_status()
    conn = ctx.connect.status_line()
    sections = [appui.Section("Freemediabros", [
        _row(T.status_row("Conexión: " + conn["label"].split(" (")[0], conn["state"],
                          (conn["profile"] or conn["mode"]) + (" · " + conn["ip"] if conn.get("ip") else "")),
             partial(c.open_sheet, "connect")),
        _row(appui.Label("Licencia: " + lic.label, system_image="key.fill" if lic.usable else "key.slash"),
             partial(c.open_sheet, "license")),
    ])]
    if c.can("social_hub"):
        plats = ctx.social.platforms()
        pinned = [p for p in plats if p["pinned"]] or plats[:8]
        sections.append(appui.Section("Social Hub", [
            _row(appui.HStack([T.tile(p.get("color"), p.get("monogram"), 26), appui.Text(p["name"])], spacing=10),
                 partial(c.open_platform, p["id"])) for p in pinned
        ] + [_row(appui.Label("Ver todas y personalizar", system_image="square.grid.2x2"), partial(c.open_sheet, "hub"))]))
    tab_rows = []
    for group, tabs in ctx.tabs.by_group().items():
        for t in tabs:
            active = t["id"] == ctx.tabs.active
            label = (t.get("title") or t.get("url") or "Nueva pestaña")[:48]
            icon = "eyeglasses" if t.get("private") else ("circle.fill" if active else "circle")
            tab_rows.append(_row(appui.Label(label, system_image=icon).foreground_color(T.CORAL if active else "label"),
                                 partial(c.select_tab, t["id"]))
                            .swipe_actions(edge="trailing", actions=[
                                appui.Action("Cerrar", action=partial(c.close_tab, t["id"]), role="destructive",
                                             system_image="xmark")]))
    tab_rows.append(_row(appui.Label("Nueva pestaña", system_image="plus"), partial(c.new_tab, False)))
    tab_rows.append(_row(appui.Label("Nueva pestaña privada", system_image="eyeglasses"), partial(c.new_tab, True)))
    sections.append(appui.Section("Pestañas (%d)" % len(ctx.tabs.all()), tab_rows))
    sections.append(appui.Section("Biblioteca", [
        _row(appui.Label("Marcadores", system_image="book"), partial(c.open_sheet, "bookmarks")),
        _row(appui.Label("Historial", system_image="clock"), partial(c.open_sheet, "history")),
        _row(appui.Label("Descargas", system_image="arrow.down.circle"), partial(c.open_sheet, "downloads")),
    ]))
    sections.append(appui.Section("Herramientas", [
        _row(appui.Label("Freemediabros Connect", system_image="network.badge.shield.half.filled"), partial(c.open_sheet, "connect")),
        _row(appui.Label("Update Center", system_image="arrow.triangle.2.circlepath"), partial(c.open_sheet, "updates")),
        _row(appui.Label("Diagnostics", system_image="stethoscope"), partial(c.open_sheet, "diagnostics")),
        _row(appui.Label("Recovery", system_image="lifepreserver"), partial(c.open_sheet, "recovery")),
        _row(appui.Label("Ajustes", system_image="gearshape"), partial(c.open_sheet, "settings")),
        _row(appui.Label("Acerca de Freemediabros", system_image="info.circle"), partial(c.open_sheet, "about")),
    ]))
    return appui.List(sections).list_style("sidebar").navigation_title("Freemediabros")


def _row(content, action):
    return appui.Button(content=content, action=action).button_style("plain")


# =================================================================== detail

def _empty():
    """Invisible, zero-size placeholder that keeps a slot in place."""
    return appui.Color("clear").frame(width=0, height=0)


def detail(c):
    st = c.state
    lic = c.license_status()
    tab = c.current_tab()
    info = c.nav.get(tab["id"], {}) if tab else {}
    loading = bool(info.get("loading")) and info.get("progress", 0) < 1
    if not lic.usable or not c.can("browser"):
        content = gate_license(c, lic)
    elif not c.ctx.connect.browsing_allowed():
        content = gate_protection(c)
    else:
        content = web_area(c)
    # Fixed slots, always in the same order. Seen on a real iPad: inserting the
    # progress bar above the page moved the web view, AppUI rebuilt it and the page
    # reloaded on every search. Hidden parts become empty placeholders instead.
    parts = [
        _empty() if st.immersive else toolbar(c),
        appui.ProgressView(value=max(0.05, info.get("progress", 0)) if loading else 0.0).tint(T.CORAL)
        .frame(height=2).opacity(1.0 if loading else 0.0),
        find_bar(c) if st.find_open and not st.immersive else _empty(),
        error_banner(c, info["error"]) if info.get("error") else _empty(),
        content,
    ]
    view = appui.VStack(parts, spacing=0).overlay(overlay_layer(c))
    return view.navigation_bar_title_display_mode("inline")


def overlay_layer(c):
    """Toast and the exit-full-screen button. The overlay is always attached."""
    st = c.state
    if not st.toast and not st.immersive:
        return _empty()
    top = appui.HStack([appui.Spacer(), appui.Button(
        action=c.toggle_immersive, content=appui.Image(system_name="arrow.down.right.and.arrow.up.left")
        .padding(10).background("#00000066", corner_radius=18).foreground_color("#FFFFFF"))]).padding(12) \
        if st.immersive else _empty()
    return appui.VStack([top, appui.Spacer(), toast_view(c) if st.toast else _empty()])


def toolbar(c):
    tab = c.current_tab()
    info = c.nav.get(tab["id"], {}) if tab else {}
    url = (tab or {}).get("url", "")
    conn = c.ctx.connect.status_line()
    color, symbol = T.STATE_STYLE.get(conn["state"], (T.SLATE, "shield"))
    loading = info.get("loading")
    items = [
        _icon("sidebar.left", c.toggle_sidebar, "Barra lateral"),
        _icon("chevron.left", c.back, "Atrás", disabled=not info.get("can_back")),
        _icon("chevron.right", c.forward, "Adelante", disabled=not info.get("can_fwd")),
        _icon("xmark" if loading else "arrow.clockwise", c.reload, "Detener" if loading else "Recargar",
              disabled=not url),
        appui.TextField("Buscar o escribir dirección", text=c.state.address, on_change=c.set_address,
                        on_submit=c.submit_address, keyboard_type="url", autocapitalization="never",
                        autocorrection_disabled=True, submit_label="go")
        .text_field_style("rounded_border").frame(min_width=200, max_width=appui.infinity),
        appui.Button(action=partial(c.open_sheet, "connect"),
                     content=appui.Image(system_name=symbol).foreground_color(color))
        .accessibility_label("Freemediabros Connect: " + conn["label"]),
        _icon("star.fill" if url and c.ctx.bookmarks.is_bookmarked(url) else "star", c.bookmark_current,
              "Añadir a marcadores", disabled=not url),
    ]
    if url:
        items.append(appui.ShareLink(item=url, label=appui.Image(system_name="square.and.arrow.up")))
    items.append(appui.Menu("", system_image="plus.square.on.square", content=[
        appui.Action("Nueva pestaña", action=partial(c.new_tab, False), system_image="plus"),
        appui.Action("Nueva pestaña privada", action=partial(c.new_tab, True), system_image="eyeglasses"),
        appui.Action("Reabrir pestaña cerrada", action=c.reopen_closed, system_image="arrow.uturn.backward"),
        appui.Action("Ver todas las pestañas", action=partial(c.open_sheet, "tabs"), system_image="square.on.square"),
    ]))
    desktop = bool((tab or {}).get("desktop"))
    items.append(appui.Menu("", system_image="ellipsis.circle", content=[
        appui.Action("Buscar en la página", action=c.toggle_find, system_image="magnifyingglass", disabled=not url),
        appui.Action("Aumentar zoom", action=partial(c.zoom, 0.1), system_image="plus.magnifyingglass", disabled=not url),
        appui.Action("Reducir zoom", action=partial(c.zoom, -0.1), system_image="minus.magnifyingglass", disabled=not url),
        appui.Action("Zoom 100 %", action=partial(c.zoom, 0), system_image="1.magnifyingglass", disabled=not url),
        appui.Action("Ver versión móvil" if desktop else "Ver versión de escritorio", action=c.toggle_desktop,
                     system_image="ipad" if desktop else "desktopcomputer", disabled=not url),
        appui.Action("Borrar cookies de este sitio", action=c.clear_site_cookies, system_image="trash", disabled=not url),
        appui.Action("Pantalla completa", action=c.toggle_immersive, system_image="arrow.up.left.and.arrow.down.right"),
        appui.Action("Social Hub", action=partial(c.open_sheet, "hub"), system_image="square.grid.2x2"),
        appui.Action("Ajustes", action=partial(c.open_sheet, "settings"), system_image="gearshape"),
    ]))
    return appui.HStack(items, spacing=10).padding(horizontal=12, vertical=8).background(material="thinMaterial")


def _icon(symbol, action, label, disabled=False):
    return appui.Button(action=action, content=appui.Image(system_name=symbol).font("title3")) \
        .accessibility_label(label).disabled(disabled)


def find_bar(c):
    return appui.HStack([
        appui.Image(system_name="magnifyingglass").foreground_color("secondaryLabel"),
        appui.TextField("Buscar en la página", text=c.state.find_text, on_change=c.set_find_text,
                        on_submit=lambda *_: c.find(False)).text_field_style("rounded_border"),
        _icon("chevron.up", partial(c.find, True), "Anterior"),
        _icon("chevron.down", partial(c.find, False), "Siguiente"),
        appui.Button("Cerrar", action=c.toggle_find),
    ], spacing=10).padding(horizontal=12, vertical=6).background(material="thinMaterial")


def error_banner(c, message):
    return appui.HStack([
        appui.Image(system_name="exclamationmark.triangle.fill").foreground_color(T.AMBER),
        appui.VStack([appui.Text("No se pudo cargar la página").font("subheadline", weight="semibold"),
                      appui.Text(message).font("caption").foreground_color("secondaryLabel").line_limit(2)],
                     alignment="leading", spacing=2),
        appui.Spacer(),
        appui.Button("Reintentar", action=c.reload).button_style("bordered"),
        appui.Button("Diagnóstico", action=partial(c.open_sheet, "diagnostics")).button_style("bordered"),
        _icon("xmark", c.dismiss_error, "Cerrar aviso"),
    ], spacing=10).padding(12).background(T.AMBER + "1F")


def toast_view(c):
    color = {"success": T.TEAL, "error": T.RED}.get(c.state.toast_kind, T.GRAPHITE)
    return appui.Text(c.state.toast).font("subheadline", weight="semibold") \
        .foreground_color("#FFFFFF").padding(horizontal=18, vertical=12) \
        .background(color, corner_radius=14).shadow(radius=8).padding(bottom=28).transition("opacity")


# =================================================================== web engine

def web_area(c):
    tab = c.current_tab()
    show_start = not tab or not tab.get("url")
    s = c.ctx.settings
    downloads = bool(s.get("browser.downloads_enabled", True))
    interval = float(s.get("performance.progress_interval", 0.25))
    layers = []
    # Every live tab keeps its own web view in a fixed slot, also while the start
    # page is shown, so going back to a tab never reloads it.
    for tid, t in c.web_slots():
        if t is None:
            layers.append(_empty())
            continue
        site = c.ctx.sites.get(c.origin.get(tid) or t.get("url", ""))  # stable per web view
        active = not show_start and tid == tab["id"]
        web = appui.WebView(
            url=c.origin.get(tid) or t["url"],
            custom_user_agent=bmodel.user_agent_for(t.get("desktop")),
            data_store="non_persistent" if t.get("private") else "default",
            allows_javascript=bool(site.get("javascript", s.get("browser.javascript", True))),
            allows_navigation_gestures=bool(s.get("browser.navigation_gestures", True)),
            allows_link_preview=bool(s.get("browser.link_preview", True)),
            on_navigation_change=partial(c.on_nav, tid),
            on_error=partial(c.on_web_error, tid),
            command=c.command_for(tid),  # AppUI wants the dict itself (verified on iPad)
            on_command_result=partial(c.on_command_result, tid),
            allows_downloads=downloads,
            on_download=partial(c.on_download, tid) if downloads else None,
            on_download_error=partial(c.on_download_error, tid),
            progress_minimum_interval=interval,
        ).id(c.web_key(tid)).opacity(1.0 if active else 0.0).disabled(not active).z_index(1 if active else 0)
        layers.append(web)
    layers.append(start_page(c).z_index(2) if show_start else _empty())
    return appui.ZStack(layers).frame(max_width=appui.infinity, max_height=appui.infinity)


# =================================================================== start page (Social Hub)

def start_page(c):
    ctx = c.ctx
    parts = [T.brand_header("Tu navegador privado para redes sociales", 64).padding(top=24)]
    parts.append(appui.TextField("Buscar o escribir dirección", text=c.state.address, on_change=c.set_address,
                                 on_submit=c.submit_address, keyboard_type="url", autocapitalization="never",
                                 autocorrection_disabled=True, submit_label="go")
                 .text_field_style("rounded_border").font("title3").frame(max_width=640))
    announcement = ctx.settings.get("announcement")
    if announcement:
        parts.append(T.pill(str(announcement)[:140], T.SKY, "megaphone"))
    conn = ctx.connect.status_line()
    color, symbol = T.STATE_STYLE.get(conn["state"], (T.SLATE, "shield"))
    parts.append(appui.Button(action=partial(c.open_sheet, "connect"),
                              content=T.pill(conn["label"], color, symbol)).button_style("plain"))
    if c.can("social_hub"):
        recent = ctx.social.recent(6)
        if recent:
            parts.append(_heading("Recientes"))
            parts.append(appui.HStack([_hub_tile(c, p, 52) for p in recent], spacing=18))
        for category, plats in ctx.social.by_category().items():
            parts.append(_heading(category))
            parts.append(appui.LazyVGrid(columns=[appui.adaptive(minimum=92, maximum=120)],
                                         content=[_hub_tile(c, p) for p in plats], spacing=20))
        parts.append(appui.Button("Personalizar Social Hub", action=partial(c.open_sheet, "hub"),
                                  system_image="slider.horizontal.3").button_style("bordered"))
    else:
        parts.append(T.empty("Social Hub no incluido", "lock", "Tu licencia no incluye Freemediabros Social Hub."))
    return appui.ScrollView(appui.VStack(parts, spacing=18).padding(24).frame(max_width=980)) \
        .frame(max_width=appui.infinity, max_height=appui.infinity)


def _heading(text):
    return appui.HStack([appui.Text(text).font("title3", weight="bold"), appui.Spacer()])


def _hub_tile(c, p, size=64):
    return appui.Button(action=partial(c.open_platform, p["id"]), content=appui.VStack([
        T.tile(p.get("color"), p.get("monogram"), size, p.get("symbol")),
        appui.Text(p["name"]).font("caption").line_limit(1),
    ], spacing=6)).button_style("plain").context_menu([
        appui.Action("Quitar de fijadas" if p["pinned"] else "Fijar", action=partial(c.hub_toggle, p["id"], "pinned"),
                     system_image="pin"),
        appui.Action("Abrir en pestaña privada", action=partial(c.open_url, p["url"], True, True), system_image="eyeglasses"),
        appui.Action("Ocultar", action=partial(c.hub_remove, p["id"]), system_image="eye.slash", role="destructive"),
    ]).accessibility_label("Abrir " + p["name"])


# =================================================================== gates

def gate_license(c, lic):
    if lic.state == "untrusted":
        text = "Esta instalación todavía no tiene la clave pública de tu Freemediabros Admin."
    else:
        text = lic.message
    return appui.VStack([
        appui.Spacer(),
        T.brand_header("Acceso privado", 72),
        T.pill(lic.label, T.AMBER if lic.state in ("missing", "grace", "check_required") else T.RED, "key"),
        appui.Text(text).multiline_text_alignment("center").foreground_color("secondaryLabel").frame(max_width=520),
        T.primary("Activar Freemediabros", partial(c.open_sheet, "license"), "key.fill"),
        appui.HStack([T.secondary("Diagnóstico", partial(c.open_sheet, "diagnostics"), "stethoscope"),
                      T.secondary("Recuperación", partial(c.open_sheet, "recovery"), "lifepreserver"),
                      T.secondary("Actualizaciones", partial(c.open_sheet, "updates"), "arrow.triangle.2.circlepath")],
                     spacing=10),
        appui.Spacer(),
    ], spacing=18).padding(32).frame(max_width=appui.infinity, max_height=appui.infinity)


def gate_protection(c):
    v = c.ctx.connect.verdict() or {}
    return appui.VStack([
        appui.Spacer(),
        appui.Image(system_name="lock.shield.fill").font(size=64).foreground_color(T.RED),
        appui.Text("Navegación detenida por Freemediabros").font("title2", weight="bold"),
        appui.Text("Has pedido navegar solo con conexión protegida y ahora no está verificada. "
                   "Este bloqueo es interno de Freemediabros: no es un kill switch del sistema.")
        .multiline_text_alignment("center").foreground_color("secondaryLabel").frame(max_width=560),
        T.pill(v.get("label", verify.LABELS[verify.UNKNOWN]), T.AMBER, "questionmark.diamond"),
        appui.HStack([T.primary("Verificar ahora", c.open_verify, "checkmark.shield"),
                      T.secondary("Conectar con atajo", partial(c.connect_shortcut, True), "bolt.horizontal")], spacing=10),
        appui.Button("Permitir navegar sin protección", action=partial(c.connect_require, False), role="destructive"),
        appui.Spacer(),
    ], spacing=16).padding(32).frame(max_width=appui.infinity, max_height=appui.infinity)


# =================================================================== sheets

def sheet_content(c):
    name = c.state.sheet
    builders = {
        "connect": sheet_connect, "license": sheet_license, "updates": sheet_updates,
        "diagnostics": sheet_diagnostics, "recovery": sheet_recovery, "settings": sheet_settings,
        "bookmarks": sheet_bookmarks, "history": sheet_history, "downloads": sheet_downloads,
        "tabs": sheet_tabs, "hub": sheet_hub, "about": sheet_about,
    }
    return builders.get(name, sheet_about)(c)


def _sheet(c, title, sections, back=None):
    items = [appui.ToolbarItem(placement="navigation_bar_trailing", content=appui.Button("Listo", action=c.close_sheet))]
    content = list(sections)
    if c.state.toast:  # the overlay toast is hidden behind sheets, so repeat it here
        color = {"success": T.TEAL, "error": T.RED}.get(c.state.toast_kind, T.SKY)
        content.insert(0, appui.Section("", [appui.Text(c.state.toast).font("callout", weight="semibold").foreground_color(color)]))
    if c.state.busy:
        content.insert(0, appui.Section("", [appui.HStack([appui.ProgressView(), appui.Text(c.state.busy)], spacing=10)]))
    if back is not None:
        content.insert(0, appui.Section("", [appui.Button("‹ Volver", action=partial(c.set_page, back))]))
    return appui.NavigationStack(appui.Form(content).navigation_title(title).toolbar(items))


def _share_files(paths_list, title="Compartir"):
    items = [appui.ShareItem.file(p) for p in paths_list if p and os.path.exists(p)]
    if not items:
        return appui.Text("")
    return appui.ShareLink(items=items, label=appui.Label(title, system_image="square.and.arrow.up"))


def _msg(text):
    return appui.Text(text).font("callout").foreground_color("secondaryLabel")


# ------------------------------------------------------------------- Connect

def sheet_connect(c):
    if not c.can("connect"):
        return _sheet(c, "Freemediabros Connect", [appui.Section("", [T.empty(
            "Connect no incluido", "lock", "Tu licencia no incluye Freemediabros Connect.")])])
    page = c.state.sheet_page or ""
    if page.startswith("profile:"):
        return sheet_profile(c, page.split(":", 1)[1])
    if page == "add":
        return sheet_add_profile(c)
    if page == "matrix":
        return sheet_matrix(c)
    svc = c.ctx.connect
    st = svc.state()
    line = svc.status_line()
    v = svc.verdict() or {}
    sections = [appui.Section("Estado", [
        T.status_row(line["label"], line["state"], v.get("reason") or "Pulsa «Verificar ahora» para comprobarlo."),
        appui.LabeledContent("Modo", value=line["mode"]),
        appui.LabeledContent("Perfil activo", value=line["profile"] or "—"),
        appui.LabeledContent("IP vista por el motor web", value=v.get("ip") or "—"),
        appui.LabeledContent("País de salida", value=v.get("country") or "—"),
        appui.HStack([T.primary("Verificar ahora", c.start_verification, "checkmark.shield"),
                      T.secondary("Registrar como IP directa", c.record_baseline, "house")], spacing=10),
        _msg(c.state.connect_msg or "La verificación usa el mismo motor web que tus pestañas."),
    ], footer="Freemediabros solo muestra «Protegido» cuando la IP que ve el motor web coincide con la IP de salida "
              "esperada del perfil. No es posible saberlo de otra forma desde PythonIDE.")]
    if c.state.verifying:
        sections.append(appui.Section("Comprobación en curso", [
            appui.WebView(url=verify.TRACE_URLS[0], data_store="default",
                          on_navigation_change=c.verifier_nav, command=c.command_for("__verifier__"),
                          on_command_result=c.verifier_result, on_error=lambda e: c.verifier_done(None),
                          allows_link_preview=False).id("verifier-%d" % c.state.verify_key).frame(height=90),
        ]))
    profiles = svc.profiles.all()
    opts = [appui.Option("none", "", "— Ninguno —")] + [appui.Option(p["id"], p["id"], p["name"]) for p in profiles]
    sections.append(appui.Section("Modo y perfil", [
        appui.Picker("Modo", selection=st["mode"],
                     options=[appui.Option(k, k, m["name"]) for k, m in modes.MODES.items()], on_change=c.connect_mode),
        _msg(modes.MODES[st["mode"]]["desc"]),
        appui.Picker("Perfil activo", selection=st.get("active_profile") or "", options=opts, on_change=c.connect_select),
        appui.HStack([T.secondary("Conectar (Atajo)", partial(c.connect_shortcut, True), "bolt.horizontal.fill"),
                      T.secondary("Desconectar (Atajo)", partial(c.connect_shortcut, False), "bolt.slash")], spacing=10),
        appui.HStack([T.secondary("Elegir el mejor", partial(c.auto_select, False), "wand.and.stars"),
                      T.secondary("Mejor para red restrictiva", partial(c.auto_select, True), "lock.trianglebadge.exclamationmark")],
                     spacing=10),
    ] + [appui.Text("%s · %s pts · %s" % (svc.profiles.get(pid)["name"] if svc.profiles.get(pid) else pid, score, why))
         .font("caption") for score, pid, why in c.auto_rank[:5]]))
    sections.append(appui.Section("Protección", [
        appui.Toggle("Bloquear la navegación si la protección no está verificada",
                     is_on=bool(st.get("require_protection")), on_change=c.connect_require),
        appui.Stepper("Volver a verificar cada %d min" % st.get("recheck_minutes", 5), value=st.get("recheck_minutes", 5),
                      minimum=1, maximum=240, on_change=lambda v: (svc.set_recheck_minutes(v), c.refresh())),
    ], footer="El modo automático nunca pasa a conexión directa si exiges protección."))
    for category, items in svc.profiles.by_category().items():
        sections.append(appui.Section(category, [
            _row(appui.HStack([
                appui.Image(system_name="star.fill" if p.get("favorite") else "network").foreground_color(
                    T.AMBER if p.get("favorite") else T.SLATE),
                appui.VStack([appui.Text(p["name"]).font("body", weight="semibold"),
                              appui.Text("%s · %s · %s:%s%s" % (catalog.PROTOCOLS[p["protocol"]]["name"], p["transport"],
                                                                  p["server"], p["port"], " · gestionado" if p.get("managed") else ""))
                              .font("caption").foreground_color("secondaryLabel")], alignment="leading", spacing=2),
                appui.Spacer(),
                appui.Image(system_name="chevron.right").foreground_color("tertiaryLabel"),
            ], spacing=10), partial(c.set_page, "profile:" + p["id"])) for p in items]))
    sections.append(appui.Section("Añadir perfiles", [
        _row(appui.Label("Importar, pegar, escanear o crear", system_image="plus.circle"), partial(c.set_page, "add")),
        _row(appui.Label("Matriz de protocolos y apps compatibles", system_image="tablecells"), partial(c.set_page, "matrix")),
    ]))
    return _sheet(c, "Freemediabros Connect", sections)


def sheet_profile(c, pid):
    store = c.ctx.connect.profiles
    p = store.get(pid)
    if not p:
        return _sheet(c, "Perfil", [appui.Section("", [_msg("El perfil ya no existe.")])], back="")
    proto = catalog.PROTOCOLS[p["protocol"]]
    managed = p.get("managed")
    sections = [appui.Section(p["name"], [
        appui.LabeledContent("Protocolo", value="%s (%s)" % (proto["name"], p["transport"])),
        appui.LabeledContent("Servidor", value="%s:%s" % (p["server"], p["port"])),
        appui.LabeledContent("Tipo", value="Gestionado por Freemediabros Admin" if managed else "Personal"),
        appui.LabeledContent("Secretos", value="en el llavero de iOS (%d)" % len(p.get("secrets") or {})),
    ] + [appui.Label(w, system_image="exclamationmark.triangle").foreground_color(T.AMBER) for w in p.get("warnings", [])])]
    sections.append(appui.Section("Uso", [
        T.primary("Usar este perfil", partial(c.profile_action, pid, "activate"), "checkmark.circle"),
        appui.TextField("Atajo para conectar (nombre exacto)", text=p.get("shortcut_connect") or "",
                        on_submit=lambda v=None: None, on_change=lambda v: c.profile_set(pid, "shortcut_connect", v)),
        appui.TextField("Atajo para desconectar", text=p.get("shortcut_disconnect") or "",
                        on_change=lambda v: c.profile_set(pid, "shortcut_disconnect", v)),
        appui.Picker("App VPN", selection=p.get("client") or "",
                     options=[appui.Option(cid, cid, clients.CLIENTS[cid]["name"]) for cid in clients.clients_for(p["protocol"])],
                     on_change=lambda v: c.profile_set(pid, "client", v)),
    ], footer="Crea en la app Atajos un atajo con la acción «Establecer VPN» (o la acción de tu app VPN) "
              "y escribe aquí su nombre exacto."))
    if not managed and p["protocol"] == "wireguard":
        carriers = [x for x in store.all() if x["protocol"] in catalog.TCP_CAPABLE_FOR_ENCAPSULATION]
        sections.append(appui.Section("Transporte", [
            appui.Picker("Transporte", selection=(p.get("options") or {}).get("via_profile") or "",
                         options=[appui.Option("udp", "", "UDP nativo")] +
                         [appui.Option(x["id"], x["id"], "Dentro de «%s» (TCP)" % x["name"]) for x in carriers],
                         on_change=partial(c.set_encapsulation, pid)),
        ], footer="WireGuard solo usa UDP. Si la red bloquea UDP, elige un perfil VLESS, Trojan, Shadowsocks o SOCKS5 "
                  "para encapsularlo y exporta para sing-box. El servidor también debe aceptarlo (ver la guía)."))
    if not managed:
        sections.append(appui.Section("Verificación", [
            appui.TextField("IP(s) de salida esperadas, separadas por comas", text=", ".join(p.get("expected_egress") or []),
                            on_change=lambda v: c.profile_set(pid, "expected_egress", v)),
            appui.TextField("Nombre", text=p["name"], on_change=lambda v: c.profile_set(pid, "name", v or p["name"])),
            appui.TextField("Categoría", text=p.get("category") or "", on_change=lambda v: c.profile_set(pid, "category", v)),
        ], footer="Con la IP de salida esperada, Freemediabros puede confirmar que el túnel está activo."))
    client_buttons = [T.secondary("Exportar para %s" % clients.CLIENTS[cid]["name"], partial(c.export_profile, pid, cid),
                                  "square.and.arrow.up") for cid in clients.clients_for(p["protocol"])
                      if clients.CLIENTS[cid]["formats"] or cid == "system_ikev2"]
    exp_rows = client_buttons + [T.secondary("Mostrar QR", partial(c.profile_qr, pid), "qrcode")]
    if c.state.export_path:
        exp_rows += [_share_files([c.state.export_path], "Compartir %s" % os.path.basename(c.state.export_path)),
                     appui.Button("Borrar el archivo exportado", action=c.delete_export, role="destructive")]
    if c.state.qr_html:
        exp_rows.append(appui.WebView(html=c.state.qr_html, allows_javascript=False, allows_link_preview=False)
                        .frame(height=360))
    sections.append(appui.Section("Llevar a la app VPN", exp_rows,
                                  footer="Los archivos exportados contienen tus claves: compártelos solo con tu app VPN "
                                         "y bórralos después. Se borran solos al cabo de una hora."))
    sections.append(appui.Section("Acciones", [
        T.secondary("Probar servidor (TCP)", partial(c.probe, pid), "stopwatch"),
        T.secondary("Quitar de favoritos" if p.get("favorite") else "Marcar como favorito",
                    partial(c.profile_action, pid, "favorite"), "star"),
    ] + ([] if managed else [
        T.secondary("Duplicar", partial(c.profile_action, pid, "duplicate"), "plus.square.on.square"),
        appui.Button("Eliminar perfil", action=partial(c.profile_action, pid, "delete"), role="destructive"),
    ])))
    return _sheet(c, p["name"], sections, back="")


def sheet_add_profile(c):
    sections = [
        appui.Section("Desde un archivo", [
            appui.FileImporter(allowed_types=["conf", "ovpn", "json", "txt", "fmbprofile", "public.data"],
                               on_picked=c.files_picked,
                               label=appui.Label("Elegir archivo (.conf, .ovpn, .json…)", system_image="folder"))
            .on_appear(partial(c.set_purpose, "profiles")),
        ], footer="WireGuard, AmneziaWG, OpenVPN, perfiles de sing-box o exportaciones de Freemediabros."),
        appui.Section("Pegar configuración o enlace", [
            appui.TextEditor(text=c.state.paste_text, on_change=c.set_paste).frame(height=140),
            T.primary("Importar texto", c.import_paste, "doc.on.clipboard"),
        ], footer="Admite ss://, vless://, trojan://, hysteria2://, tuic://, socks5://, puentes de Tor y suscripciones base64."),
        appui.Section("Crear a mano (IKEv2, SOCKS5 o proxy HTTPS)", [
            appui.Picker("Protocolo", selection=c.state.new_profile.get("protocol", "ikev2"),
                         options=[appui.Option("ikev2", "ikev2", "IKEv2/IPsec"), appui.Option("socks5", "socks5", "SOCKS5"),
                                  appui.Option("https_proxy", "https_proxy", "Proxy HTTPS")],
                         on_change=partial(c.set_new_profile, "protocol")),
            appui.TextField("Nombre", text=c.state.new_profile.get("name", ""), on_change=partial(c.set_new_profile, "name")),
            appui.TextField("Servidor (dominio o IP)", text=c.state.new_profile.get("server", ""), keyboard_type="url",
                            autocapitalization="never", on_change=partial(c.set_new_profile, "server")),
            appui.TextField("Puerto", text=str(c.state.new_profile.get("port", "")), keyboard_type="numberPad",
                            on_change=partial(c.set_new_profile, "port")),
            appui.TextField("Remote ID (IKEv2)", text=c.state.new_profile.get("remote_id", ""), autocapitalization="never",
                            on_change=partial(c.set_new_profile, "remote_id")),
            appui.TextField("Usuario", text=c.state.new_profile.get("username", ""), autocapitalization="never",
                            on_change=partial(c.set_new_profile, "username")),
            appui.SecureField("Contraseña", text=c.state.new_profile.get("password", ""),
                              on_change=partial(c.set_new_profile, "password")),
            T.primary("Crear perfil", c.create_manual, "plus.circle"),
        ], footer="Los demás protocolos se importan desde su archivo, enlace o QR."),
        appui.Section("Escanear un código QR", [
            appui.CameraPicker(on_captured=c.scanned_image,
                               label=appui.Label("Hacer foto al QR", system_image="qrcode.viewfinder")),
        ]),
        appui.Section("Exportación protegida de Freemediabros", [
            appui.SecureField("Contraseña de la exportación", text=c.state.passphrase,
                              on_change=lambda v: setattr(c.state, "passphrase", v)),
            appui.FileImporter(allowed_types=["fmbprofile", "json", "public.data"], on_picked=c.files_picked,
                               label=appui.Label("Elegir exportación protegida", system_image="lock.doc"))
            .on_appear(partial(c.set_purpose, "protected_profiles")),
        ]),
        appui.Section("Protocolos no incluidos", [_msg("%s: %s" % (k.upper(), v)) for k, v in catalog.EXCLUDED.items()]),
    ]
    return _sheet(c, "Añadir perfiles", sections, back="")


def sheet_matrix(c):
    rows = []
    for r in catalog.matrix_rows():
        rows.append(appui.Section(r["name"], [
            appui.LabeledContent("Dentro de Freemediabros", value=r["direct_in_freemediabros"]),
            appui.LabeledContent("Apps externas", value=", ".join(clients.CLIENTS[x]["name"] for x in r["external_app"].split(", "))),
            appui.LabeledContent("Servidor", value=r["needs_server"]),
            appui.LabeledContent("Basado en UDP", value=r["udp_based"]),
            appui.LabeledContent("Rendimiento / latencia", value="%s / %s" % (r["performance"], r["latency"])),
            appui.LabeledContent("Batería", value=r["battery"]),
            appui.LabeledContent("Resistencia a bloqueos", value=r["resistance"]),
            appui.LabeledContent("Complejidad / madurez", value="%s / %s" % (r["complexity"], r["maturity"])),
            _msg(r["notes"]),
        ]))
    return _sheet(c, "Matriz de protocolos", rows, back="")


# ------------------------------------------------------------------- licence

def sheet_license(c):
    lm = c.ctx.licenses
    st = lm.status()
    d = st.to_dict()
    sections = [appui.Section("Estado", [
        T.pill(st.label, T.TEAL if st.state == "active" else (T.AMBER if st.state in ("grace", "missing") else T.RED), "key.fill"),
        _msg(st.message),
        appui.LabeledContent("Titular", value=d.get("holder") or "—"),
        appui.LabeledContent("Tipo", value={"permanent": "Permanente", "temporary": "Temporal", "trial": "Prueba"}
                             .get(d.get("type"), "—")),
        appui.LabeledContent("Caduca", value=(d.get("expires_at") or "nunca")[:10] if d.get("type") else "—"),
    ] + [appui.Label(w, system_image="exclamationmark.triangle").foreground_color(T.AMBER) for w in st.warnings])]
    if st.permissions:
        names = {"browser": "Navegador", "social_hub": "Social Hub", "connect": "Connect",
                 "managed_profiles": "Perfiles gestionados", "advanced": "Funciones avanzadas", "beta": "Versiones beta"}
        sections.append(appui.Section("Permisos", [
            appui.LabeledContent(label, value="Sí" if st.permissions.get(k) else "No") for k, label in names.items()
        ] + [appui.LabeledContent("Canales", value=", ".join(st.permissions.get("channels") or []))]))
    if st.state == "untrusted":
        sections.append(appui.Section("Paso 1 · Clave pública de tu administrador", [
            appui.FileImporter(allowed_types=["json", "public.json", "public.data"], on_picked=c.files_picked,
                               label=appui.Label("Importar freemediabros-public-key.json", system_image="key"))
            .on_appear(partial(c.set_purpose, "trust")),
            appui.TextEditor(text=c.state.paste_text, on_change=c.set_paste).frame(height=90),
            T.secondary("Usar el texto pegado", c.trust_from_paste, "doc.on.clipboard"),
        ], footer="Solo se puede hacer una vez. Después, la clave solo cambia con un documento firmado."))
        return _sheet(c, "Freemediabros License Manager", sections)
    if c.state.license_msg:
        sections.insert(1, appui.Section("Último resultado", [
            appui.Text(c.state.license_msg).font("callout", weight="semibold")
            .foreground_color(T.TEAL if c.state.license_msg.startswith("Licencia") else T.RED)]))
    has_gateway = bool(c.ctx.settings.gateway_bases())
    sections.append(appui.Section("Activar con código", [
        appui.TextField("FMB-XXXX-XXXX-XXXX-XXXX-XXXX", text=c.state.code_input, on_change=c.set_code,
                        on_submit=lambda *_: c.activate_code(), autocapitalization="characters", autocorrection_disabled=True),
        appui.HStack([T.primary("Activar", c.activate_code, "key.fill"),
                      appui.CameraPicker(on_captured=c.scanned_image,
                                         label=appui.Label("Escanear QR", system_image="qrcode.viewfinder"))
                      .on_appear(partial(c.set_purpose, "license"))], spacing=10),
    ], footer=None if has_gateway else "Este Freemediabros no tiene Gateway: escribe aquí tu código y después usa "
                                      "«Activar con archivo» con el .fmbactivation."))
    sections.append(appui.Section("Activar con archivo", [
        appui.FileImporter(allowed_types=["fmblicense", "fmbactivation", "json", "public.data"], on_picked=c.files_picked,
                           label=appui.Label("Importar licencia o paquete de activación", system_image="doc.badge.plus"))
        .on_appear(partial(c.set_purpose, "license")),
    ], footer="Si el paquete está protegido, escribe antes tu código en el campo de arriba."))
    sections.append(appui.Section("Este dispositivo", [
        appui.LabeledContent("Identificador de instalación", value=lm.install_id()),
        appui.ShareLink(item=lm.activation_request(), subject="Solicitud de activación de Freemediabros",
                        label=appui.Label("Enviar solicitud al administrador", system_image="paperplane")),
    ], footer="El administrador puede vincular la licencia a este identificador."))
    sections.append(appui.Section("Comprobación", [
        T.secondary("Comprobar revocaciones ahora", c.license_check_online, "arrow.clockwise"),
        appui.Button("Quitar la licencia de este iPad", action=c.license_remove, role="destructive"),
    ], footer="La revocación inmediata solo llega cuando el iPad se conecta. Quien pueda editar el código "
              "podría saltarse las comprobaciones locales: ningún DRM es invulnerable."))
    return _sheet(c, "Freemediabros License Manager", sections)


# ------------------------------------------------------------------- updates

def sheet_updates(c):
    uc = c.ctx.updates
    s = uc.status()
    info = c.state.update_info or {}
    launcher = s["launcher"]
    chans = uc.allowed_channels()
    sections = [appui.Section("Versión", [
        appui.LabeledContent("En uso", value="v" + s["running"]),
        appui.LabeledContent("Versión de fábrica", value="v%s" % s["factory"] if s["factory"] else "—"),
        appui.LabeledContent("Instaladas", value=", ".join("v" + v for v in s["installed"]) or "solo la de fábrica"),
        appui.LabeledContent("Última comprobación", value=(s["last_check"] or "nunca").replace("T", " ")[:16]),
    ] + ([appui.Label("Esta versión fue retirada por el administrador. Actualiza.", system_image="exclamationmark.triangle")
          .foreground_color(T.RED)] if s["running_retired"] or s["below_minimum"] else []))]
    sections.append(appui.Section("Buscar e instalar", [
        appui.Picker("Canal", selection=s["channel"], options=[appui.Option(ch, ch, ch.capitalize()) for ch in chans],
                     on_change=c.set_channel),
        T.primary("Buscar actualizaciones", c.check_updates, "arrow.triangle.2.circlepath"),
        _msg(c.state.update_msg or s.get("last_error") or ""),
    ] + ([appui.Text(info.get("notes") or "").font("callout"),
          T.primary("Instalar v%s" % info.get("version"), c.install_update, "square.and.arrow.down")]
         if info.get("update_available") else []) +
        ([_msg(c.state.update_progress)] if c.state.update_progress else []) +
        [T.secondary("Cerrar Freemediabros para reiniciar", c.restart_app, "power")]))
    rb = [appui.LabeledContent("Activa", value=launcher.get("active") or "factory"),
          appui.LabeledContent("Anterior", value=launcher.get("previous") or "—")]
    if launcher.get("previous"):
        rb.append(T.secondary("Volver a la versión anterior", c.rollback, "arrow.uturn.backward"))
    rb.append(T.secondary("Volver a la versión de fábrica", partial(c.rollback, "factory"), "shippingbox"))
    sections.append(appui.Section("Restaurar versión", rb,
                                  footer="Freemediabros Launcher también vuelve atrás solo si una versión nueva no arranca dos veces."))
    return _sheet(c, "Freemediabros Update Center", sections)


# ------------------------------------------------------------------- diagnostics

def sheet_diagnostics(c):
    sections = [appui.Section("Freemediabros Diagnostics", [
        appui.HStack([T.primary("Diagnóstico completo", c.run_diagnostics, "stethoscope"),
                      T.secondary("Rápido", partial(c.run_diagnostics, True), "hare")], spacing=10),
        T.secondary("Crear informe para soporte", c.export_diagnostics, "doc.text"),
        _share_files(c.state.share_paths, "Compartir informe"),
    ], footer="El informe no incluye contraseñas, claves, cookies, códigos ni direcciones con parámetros.")]
    groups = {}
    for r in c.diag_results:
        groups.setdefault(r["group"], []).append(r)
    for g, items in groups.items():
        sections.append(appui.Section(g, [T.check_row(i) for i in items]))
    plats = c.ctx.social.platforms()
    pid = c.state.manual_platform
    results = diag.ManualChecks().all().get(pid, {})
    sections.append(appui.Section("Prueba guiada del Social Hub", [
        appui.Picker("Plataforma", selection=pid, options=[appui.Option(p["id"], p["id"], p["name"]) for p in plats],
                     on_change=lambda v: setattr(c.state, "manual_platform", v)),
        T.secondary("Abrir la plataforma para probar", partial(c.open_platform, pid), "safari"),
    ] + [appui.Picker(diag.FEATURE_LABELS[f], selection=(results.get(f) or {}).get("value", "untested"),
                      options=[appui.Option("u", "untested", "Sin probar"), appui.Option("o", "ok", "Funciona"),
                               appui.Option("f", "fail", "No funciona")],
                      on_change=partial(c.manual_check, pid, f)) for f in diag.SOCIAL_FEATURES],
        footer="Tus resultados completan la matriz de compatibilidad en este iPad."))
    return _sheet(c, "Freemediabros Diagnostics", sections)


# ------------------------------------------------------------------- recovery

def sheet_recovery(c):
    backups = backup.list_backups()
    sections = [appui.Section("Copias de seguridad", [
        T.primary("Crear copia ahora", c.make_backup, "externaldrive.badge.plus"),
        appui.SecureField("Contraseña (para copia cifrada con perfiles)", text=c.state.backup_pass,
                          on_change=lambda v: setattr(c.state, "backup_pass", v)),
        T.secondary("Crear copia cifrada (incluye claves de perfiles)", partial(c.make_backup, True), "lock.doc"),
        appui.FileImporter(allowed_types=["zip", "fmbbackup", "public.data"], on_picked=c.files_picked,
                           label=appui.Label("Importar una copia", system_image="folder")).on_appear(partial(c.set_purpose, "backup")),
        _msg(c.state.recovery_msg),
    ], footer="Las copias normales no incluyen secretos del llavero. Las de Freemediabros Admin van aparte.")]
    if backups:
        sections.append(appui.Section("Copias disponibles", [
            _row(appui.VStack([appui.Text(b["name"]).font("caption", weight="semibold"),
                               appui.Text("%s · %d KB%s" % (b["reason"], b["size"] // 1024, " · cifrada" if b["encrypted"] else ""))
                               .font("caption2").foreground_color("secondaryLabel")], alignment="leading"),
                 partial(c.choose_restore, b["path"])) for b in backups[:12]]))
    target = c.state.restore_target
    if target:
        rows = [_msg("Restaurar desde %s" % os.path.basename(target))]
        if target.endswith(".fmbbackup"):
            rows.append(appui.SecureField("Contraseña de la copia", text=c.state.restore_pass,
                                          on_change=lambda v: setattr(c.state, "restore_pass", v)))
        rows += [appui.Toggle(backup.PART_LABELS[p], is_on=p in c.state.restore_parts,
                              on_change=partial(c.toggle_restore_part, p)) for p in backup.PARTS]
        rows.append(T.primary("Restaurar lo seleccionado", c.do_restore, "arrow.counterclockwise"))
        sections.append(appui.Section("Restauración selectiva", rows))
    sections.append(appui.Section("Reparar", [
        T.secondary("Comprobar y reparar archivos dañados", c.repair, "wrench.and.screwdriver"),
        T.secondary("Restablecer preferencias (conserva tus datos)", c.reset_prefs, "arrow.uturn.left"),
        T.secondary("Volver a la versión anterior", c.rollback, "arrow.uturn.backward"),
        appui.Toggle("Iniciar en modo seguro la próxima vez", is_on=bool(c.ctx.updates.launcher.load().get("safe_mode")),
                     on_change=c.safe_mode),
    ], footer="Si Freemediabros no arranca, ejecuta recovery.py desde PythonIDE."))
    return _sheet(c, "Freemediabros Recovery", sections)


# ------------------------------------------------------------------- settings

def sheet_settings(c):
    s = c.ctx.settings
    engines = s.get("search_engines", {})
    eng_opts = [appui.Option(k, k, v["name"]) for k, v in engines.items()] + [appui.Option("custom", "custom", "Personalizado")]
    sections = [appui.Section("Navegación", [
        appui.Picker("Buscador", selection=s.get("browser.search_engine"), options=eng_opts,
                     on_change=partial(c.set_setting, "browser.search_engine")),
    ] + ([appui.TextField("https://buscador.example/?q=%s", text=s.get("browser.custom_search") or "",
                          on_change=partial(c.set_setting, "browser.custom_search"))]
         if s.get("browser.search_engine") == "custom" else []) + [
        appui.Toggle("Restaurar pestañas al abrir", is_on=bool(s.get("browser.restore_tabs")),
                     on_change=partial(c.set_setting, "browser.restore_tabs")),
        appui.Toggle("Usar HTTPS al escribir direcciones", is_on=bool(s.get("browser.prefer_https")),
                     on_change=partial(c.set_setting, "browser.prefer_https")),
        appui.Toggle("Permitir páginas http:// sin cifrar", is_on=bool(s.get("browser.allow_http")),
                     on_change=partial(c.set_setting, "browser.allow_http")),
        appui.Toggle("JavaScript", is_on=bool(s.get("browser.javascript")), on_change=partial(c.set_setting, "browser.javascript")),
        appui.Toggle("Gestos para atrás/adelante", is_on=bool(s.get("browser.navigation_gestures")),
                     on_change=partial(c.set_setting, "browser.navigation_gestures")),
        appui.Toggle("Vista previa de enlaces", is_on=bool(s.get("browser.link_preview")),
                     on_change=partial(c.set_setting, "browser.link_preview")),
        appui.Toggle("Permitir descargas", is_on=bool(s.get("browser.downloads_enabled")),
                     on_change=partial(c.set_setting, "browser.downloads_enabled")),
    ])]
    sections.append(appui.Section("Privacidad", [
        appui.Toggle("Guardar historial", is_on=bool(s.get("browser.history_enabled")),
                     on_change=partial(c.set_setting, "browser.history_enabled")),
        T.secondary("Borrar historial", c.clear_history, "clock.badge.xmark"),
        T.secondary("Borrar cookies", partial(c.clear_website_data, ["cookies"]), "trash"),
        T.secondary("Borrar caché", partial(c.clear_website_data, ["disk_cache", "memory_cache"]), "trash"),
        T.secondary("Borrar todos los datos de sitios web", c.clear_website_data, "trash.fill"),
    ], footer="Las pestañas privadas usan un almacén de datos no persistente. Freemediabros no envía telemetría."))
    sections.append(appui.Section("Apariencia y rendimiento", [
        appui.Picker("Tema", selection=s.get("appearance.theme"),
                     options=[appui.Option("auto", "auto", "Automático"), appui.Option("light", "light", "Claro"),
                              appui.Option("dark", "dark", "Oscuro")], on_change=partial(c.set_setting, "appearance.theme")),
        appui.Stepper("Pestañas activas en memoria: %d" % int(s.get("performance.live_tabs", 3)),
                      value=int(s.get("performance.live_tabs", 3)), minimum=1, maximum=8,
                      on_change=partial(c.set_setting, "performance.live_tabs")),
        appui.Toggle("Modo ahorro (1 pestaña activa)", is_on=bool(s.get("performance.low_power")),
                     on_change=partial(c.set_setting, "performance.low_power")),
    ], footer="Las pestañas que no están en memoria se recargan al volver a ellas."))
    sites = c.ctx.sites.all()
    if sites:
        sections.append(appui.Section("Preferencias por sitio", [
            appui.LabeledContent(host, value=", ".join("%s=%s" % kv for kv in prefs.items()))
            .swipe_actions(actions=[appui.Action("Borrar", action=partial(c._site_clear, host), role="destructive")])
            for host, prefs in list(sites.items())[:40]]))
    adv = [appui.Toggle("Buscar actualizaciones al abrir", is_on=bool(s.get("updates.auto_check")),
                        on_change=partial(c.set_setting, "updates.auto_check"))]
    if c.can("advanced"):
        adv.append(appui.TextField("Gateway alternativo (https://…)", text=s.get("network.gateway_override") or "",
                                   on_change=partial(c.set_setting, "network.gateway_override")))
    adv.append(appui.LabeledContent("Gateway", value=", ".join(s.gateway_bases()) or "sin configurar"))
    sections.append(appui.Section("Avanzado", adv))
    return _sheet(c, "Ajustes", sections)


# ------------------------------------------------------------------- library

def sheet_bookmarks(c):
    doc = c.ctx.bookmarks.doc()
    folders = {f["id"]: f for f in doc["folders"]}
    sections = []
    for fid, folder in folders.items():
        items = [b for b in doc["items"] if b["folder"] == fid]
        rows = [_row(appui.VStack([appui.Text(b["title"]).line_limit(1),
                                   appui.Text(b["url"]).font("caption").foreground_color("secondaryLabel").line_limit(1)],
                                  alignment="leading"), lambda b=b: (c.open_url(b["url"]), c.close_sheet()))
                .swipe_actions(actions=[appui.Action("Borrar", action=partial(c._bm_remove, b["id"]), role="destructive")])
                .context_menu([appui.Action("Mover a %s" % f["name"], action=partial(c._bm_move, b["id"], f["id"]))
                               for f in doc["folders"] if f["id"] != fid])
                for b in items]
        if fid != "root":
            rows.append(appui.Button("Eliminar carpeta", action=partial(c._bm_remove_folder, fid), role="destructive"))
        sections.append(appui.Section(folder["name"], rows or [_msg("Vacía")]))
    sections.append(appui.Section("Nueva carpeta", [
        appui.TextField("Nombre de la carpeta", text=c.state.paste_text, on_change=c.set_paste,
                        on_submit=c._bm_add_folder)]))
    return _sheet(c, "Marcadores", sections)


def sheet_history(c):
    q = c.state.history_query
    entries = c.ctx.history.entries(q, 150)
    rows = [_row(appui.VStack([appui.Text(e["title"] or e["url"]).line_limit(1),
                               appui.Text("%s · %s" % (e["ts"][:16].replace("T", " "), e["url"])).font("caption")
                               .foreground_color("secondaryLabel").line_limit(1)], alignment="leading"),
                 lambda e=e: (c.open_url(e["url"]), c.close_sheet()))
            .swipe_actions(actions=[appui.Action("Borrar", action=partial(c._hist_delete, e["url"], e["ts"]), role="destructive")])
            .context_menu([appui.Action("Borrar todo de este sitio", action=partial(c._hist_host, e["url"]), role="destructive")])
            for e in entries]
    return _sheet(c, "Historial", [
        appui.Section("", [appui.SearchField(text=q, placeholder="Buscar en el historial",
                                             on_change=lambda v: setattr(c.state, "history_query", v))]),
        appui.Section("Borrar", [appui.HStack([
            T.secondary("Última hora", partial(c._hist_since, 3600)), T.secondary("Hoy", partial(c._hist_since, 86400)),
            T.secondary("Todo", c.clear_history)], spacing=8)]),
        appui.Section("Visitas", rows or [_msg("Sin entradas")]),
    ])


def sheet_downloads(c):
    items = c.ctx.downloads.items()
    rows = [appui.HStack([appui.Image(system_name="doc"), appui.VStack([
        appui.Text(i["name"]).line_limit(1),
        appui.Text("%s · %d KB · %s" % (i["ts"][:16].replace("T", " "), i["size"] // 1024, i.get("source_host") or ""))
        .font("caption").foreground_color("secondaryLabel")], alignment="leading"), appui.Spacer(),
        appui.ShareLink(items=[appui.ShareItem.file(i["path"])], label=appui.Image(system_name="square.and.arrow.up"))])
        .swipe_actions(actions=[appui.Action("Borrar", action=partial(c._dl_delete, i["id"]), role="destructive")])
        for i in items]
    return _sheet(c, "Descargas", [appui.Section("Archivos", rows or [_msg("No hay descargas")],
                                                 footer="Las descargas se guardan en data/downloads de Freemediabros.")])


def sheet_tabs(c):
    sections = []
    for group, tabs in c.ctx.tabs.by_group().items():
        sections.append(appui.Section(group, [
            _row(appui.Label((t.get("title") or t.get("url") or "Nueva pestaña")[:60],
                             system_image="eyeglasses" if t.get("private") else "square"),
                 lambda t=t: (c.select_tab(t["id"]), c.close_sheet()))
            .swipe_actions(actions=[appui.Action("Cerrar", action=partial(c.close_tab, t["id"]), role="destructive")])
            .context_menu([appui.Action("Mover a %s" % g, action=partial(c._tab_group, t["id"], g))
                           for g in c.ctx.tabs.groups if g != group])
            for t in tabs] or [_msg("Sin pestañas")]))
    sections.append(appui.Section("Grupos", [
        appui.TextField("Nuevo grupo", text=c.state.paste_text, on_change=c.set_paste, on_submit=c._tab_add_group)]))
    return _sheet(c, "Pestañas", sections)


def sheet_hub(c):
    hub = c.ctx.social
    rows = []
    for p in hub.platforms(include_hidden=True):
        prefs = p.get("prefs", {})
        rows.append(appui.DisclosureGroup(p["name"] + ("  (oculta)" if p["hidden"] else ""), content=[
            appui.Toggle("Fijada", is_on=p["pinned"], on_change=lambda v, pid=p["id"]: c.hub_toggle(pid, "pinned")),
            appui.Toggle("Oculta", is_on=p["hidden"], on_change=lambda v, pid=p["id"]: c.hub_toggle(pid, "hidden")),
            appui.Picker("Vista", selection={True: "desktop", False: "mobile"}.get(prefs.get("desktop"), "auto"),
                         options=[appui.Option("a", "auto", "Recomendada"), appui.Option("d", "desktop", "Escritorio"),
                                  appui.Option("m", "mobile", "Móvil")],
                         on_change=lambda v, pid=p["id"]: c.hub_pref(pid, desktop={"desktop": True, "mobile": False}.get(v))),
            appui.Toggle("Pestaña dedicada", is_on=prefs.get("dedicated_tab", True),
                         on_change=lambda v, pid=p["id"]: c.hub_pref(pid, dedicated_tab=bool(v))),
            appui.Toggle("Abrir siempre en privado", is_on=prefs.get("private", False),
                         on_change=lambda v, pid=p["id"]: c.hub_pref(pid, private=bool(v))),
            appui.HStack([T.secondary("Subir", partial(c.hub_move, p["id"], -1), "arrow.up"),
                          T.secondary("Bajar", partial(c.hub_move, p["id"], 1), "arrow.down"),
                          appui.Button("Eliminar" if p.get("custom") else "Ocultar", action=partial(c.hub_remove, p["id"]),
                                       role="destructive")], spacing=8),
        ]))
    np = c.state.new_platform
    sections = [
        appui.Section("Plataformas", rows),
        appui.Section("Añadir plataforma", [
            appui.TextField("Nombre", text=np.get("name", ""), on_change=partial(c.set_new_platform, "name")),
            appui.TextField("https://…", text=np.get("url", ""), on_change=partial(c.set_new_platform, "url"),
                            keyboard_type="url", autocapitalization="never"),
            T.primary("Añadir", c.hub_add, "plus"),
        ]),
        appui.Section("", [appui.Button("Restaurar orden y visibilidad", action=c._hub_restore)]),
    ]
    return _sheet(c, "Freemediabros Social Hub", sections)


def sheet_about(c):
    return _sheet(c, "Acerca de Freemediabros", [
        appui.Section("", [T.brand_header("v%s · navegador privado para iPadOS" % APP_VERSION, 72).padding(vertical=8)]),
        appui.Section("Componentes", [_msg(x) for x in (
            "Freemediabros Browser — motor WKWebView de iPadOS a través de AppUI de PythonIDE",
            "Freemediabros Social Hub — acceso prioritario a redes sociales",
            "Freemediabros Connect — perfiles VPN/proxy, apps externas y verificación real",
            "Freemediabros License Manager — licencias firmadas Ed25519",
            "Freemediabros Update Center · Diagnostics · Recovery · Security",
        )]),
        appui.Section("Privacidad", [_msg(
            "Sin telemetría. Freemediabros no lee ni guarda contraseñas de redes sociales: inicias sesión en la página "
            "oficial de cada servicio. Freemediabros Admin no puede ver tu actividad, mensajes ni cookies.")]),
        appui.Section("Estado del sistema", [appui.LabeledContent("Licencia", value=STATE_LABELS.get(c.license_status().state, "")),
                                             appui.LabeledContent("Versión", value="v" + APP_VERSION)]),
    ])
