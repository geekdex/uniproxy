use askama::Template;
use std::path::Path;

pub const ASSET_VERSION: &str = crate::VERSION;

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    asset_version: &'static str,
    reset_password_cmd: String,
}

fn format_reset_password_cmd(script_path: &Path) -> String {
    let raw = script_path.to_string_lossy();
    if raw.chars().any(char::is_whitespace) {
        format!("\"{}\" reset-password", raw)
    } else {
        format!("{} reset-password", raw)
    }
}

fn resolve_reset_password_command(exe_path: Option<&Path>, cwd: Option<&Path>) -> String {
    let exe_dir = exe_path
        .and_then(Path::parent)
        .filter(|d| !d.as_os_str().is_empty() && *d != Path::new("/"));

    if let Some(dir) = exe_dir {
        let candidate = dir.join("uniproxy.sh");
        if candidate.is_file() {
            return format_reset_password_cmd(&candidate);
        }
    }

    if let Some(dir) = cwd.filter(|d| !d.as_os_str().is_empty()) {
        for rel in ["uniproxy.sh", "scripts/uniproxy.sh"] {
            let candidate = dir.join(rel);
            if candidate.is_file() {
                return format_reset_password_cmd(&candidate);
            }
        }
    }

    if let Some(dir) = exe_dir {
        return format_reset_password_cmd(&dir.join("uniproxy.sh"));
    }

    "./uniproxy.sh reset-password".to_string()
}

fn reset_password_command() -> String {
    let exe = std::env::current_exe().ok();
    let cwd = std::env::current_dir().ok();
    resolve_reset_password_command(exe.as_deref(), cwd.as_deref())
}

#[derive(Template)]
#[template(path = "pages/dashboard.html")]
struct DashboardTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/subscriptions.html")]
struct SubscriptionsTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/nodes.html")]
struct NodesTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/outbound_groups.html")]
struct OutboundGroupsTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/domain_groups.html")]
struct DomainGroupsTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/ip_groups.html")]
struct IpGroupsTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

#[derive(Template)]
#[template(path = "pages/tproxy.html")]
struct TproxyTemplate {
    active_tab: &'static str,
    asset_version: &'static str,
    app_version: &'static str,
    release_time: &'static str,
}

/// Returns whether the given request path corresponds to an authenticated UI page.
pub fn is_page_route(path: &str) -> bool {
    matches!(
        path,
        "/" | "/index.html"
            | "/dashboard"
            | "/subscriptions"
            | "/nodes"
            | "/outbound-groups"
            | "/domain-groups"
            | "/ip-groups"
            | "/tproxy"
    )
}

/// Renders an HTML page (including `/login`) via Askama templates.
pub fn render_page(path: &str) -> Option<String> {
    let app_version = crate::VERSION;
    let release_time = crate::RELEASE_TIME;
    let rendered = match path {
        "/login" => LoginTemplate {
            asset_version: ASSET_VERSION,
            reset_password_cmd: reset_password_command(),
        }
        .render(),
        "/" | "/index.html" | "/dashboard" => DashboardTemplate {
            active_tab: "dashboard",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/subscriptions" => SubscriptionsTemplate {
            active_tab: "subscriptions",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/nodes" => NodesTemplate {
            active_tab: "nodes",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/outbound-groups" => OutboundGroupsTemplate {
            active_tab: "outbound-groups",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/domain-groups" => DomainGroupsTemplate {
            active_tab: "domain-groups",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/ip-groups" => IpGroupsTemplate {
            active_tab: "ip-groups",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        "/tproxy" => TproxyTemplate {
            active_tab: "tproxy",
            asset_version: ASSET_VERSION,
            app_version,
            release_time,
        }
        .render(),
        _ => return None,
    };
    rendered.ok()
}

/// Builds a safe `/login` redirect location preserving the requested page path.
pub fn build_login_redirect(raw_path: &str) -> String {
    let path = raw_path.split('?').next().unwrap_or("/");
    if path == "/" || path == "/index.html" || !is_page_route(path) {
        "/login".to_string()
    } else {
        format!("/login?next={}", path)
    }
}

/// Looks up an embedded static asset by request path, returning `(content_type, bytes)`.
pub fn lookup_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/assets/app.css" => Some(("text/css; charset=utf-8", include_bytes!("assets/app.css"))),
        "/assets/common.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/common.js"),
        )),
        "/assets/pages/login.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/login.js"),
        )),
        "/assets/pages/dashboard.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/dashboard.js"),
        )),
        "/assets/pages/subscriptions.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/subscriptions.js"),
        )),
        "/assets/pages/nodes.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/nodes.js"),
        )),
        "/assets/pages/outbound_groups.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/outbound_groups.js"),
        )),
        "/assets/pages/domain_groups.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/domain_groups.js"),
        )),
        "/assets/pages/ip_groups.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/ip_groups.js"),
        )),
        "/assets/pages/tproxy.js" => Some((
            "application/javascript; charset=utf-8",
            include_bytes!("assets/pages/tproxy.js"),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_page_route() {
        assert!(is_page_route("/"));
        assert!(is_page_route("/index.html"));
        assert!(is_page_route("/dashboard"));
        assert!(is_page_route("/subscriptions"));
        assert!(is_page_route("/nodes"));
        assert!(is_page_route("/outbound-groups"));
        assert!(is_page_route("/domain-groups"));
        assert!(is_page_route("/ip-groups"));
        assert!(is_page_route("/tproxy"));
        assert!(!is_page_route("/login"));
        assert!(!is_page_route("/api/status"));
        assert!(!is_page_route("/assets/app.css"));
        assert!(!is_page_route("/unknown"));
    }

    #[test]
    fn test_render_all_pages_contain_expected_structure() {
        let login = render_page("/login").expect("login page should render");
        assert!(login.contains("id=\"login-pw\""));
        assert!(login.contains("/assets/app.css?v="));
        assert!(login.contains("/assets/pages/login.js?v="));
        assert!(!login.contains("id=\"tab-dashboard\""));

        let cases = [
            (
                "/",
                "id=\"tab-dashboard\"",
                "/assets/pages/dashboard.js",
                "href=\"/\"",
            ),
            (
                "/subscriptions",
                "id=\"tab-subscriptions\"",
                "/assets/pages/subscriptions.js",
                "href=\"/subscriptions\"",
            ),
            (
                "/nodes",
                "id=\"tab-nodes\"",
                "/assets/pages/nodes.js",
                "href=\"/nodes\"",
            ),
            (
                "/outbound-groups",
                "id=\"tab-outbound-groups\"",
                "/assets/pages/outbound_groups.js",
                "href=\"/outbound-groups\"",
            ),
            (
                "/domain-groups",
                "id=\"tab-domain-groups\"",
                "/assets/pages/domain_groups.js",
                "href=\"/domain-groups\"",
            ),
            (
                "/ip-groups",
                "id=\"tab-ip-groups\"",
                "/assets/pages/ip_groups.js",
                "href=\"/ip-groups\"",
            ),
            (
                "/tproxy",
                "id=\"tab-tproxy\"",
                "/assets/pages/tproxy.js",
                "href=\"/tproxy\"",
            ),
        ];

        for (route, section_id, page_js, active_href) in cases {
            let html = render_page(route).unwrap_or_else(|| panic!("failed to render {}", route));
            assert!(
                html.contains(section_id),
                "{} missing {}",
                route,
                section_id
            );
            assert!(html.contains(page_js), "{} missing {}", route, page_js);
            assert!(
                html.contains(&format!(
                    "class=\"nav-btn active\" {} aria-current=\"page\"",
                    active_href
                )),
                "{} should mark {} active with aria-current",
                route,
                active_href
            );
            assert!(
                !html.contains("header-sticky"),
                "{} should not wrap topbar in sticky container",
                route
            );
            assert!(
                html.contains("class=\"nav-wrap\""),
                "{} missing sticky nav wrapper",
                route
            );
            assert!(
                html.contains("id=\"modal-pw\""),
                "{} missing shared password modal",
                route
            );
            assert!(
                html.contains("id=\"modal-version\""),
                "{} missing shared version modal",
                route
            );
            assert!(
                html.contains("id=\"ver-check-btn\""),
                "{} missing update check button",
                route
            );
            assert!(
                html.contains(&format!(
                    "class=\"brand-ver\" onclick=\"openVersionModal()\" title=\"查看版本信息\">{}",
                    crate::VERSION
                )),
                "{} missing brand version badge",
                route
            );
            assert!(
                html.contains(&format!("data-release-time=\"{}\"", crate::RELEASE_TIME)),
                "{} missing release time attribute",
                route
            );
            assert!(
                !html.contains("<span>GitHub</span>"),
                "{} should replace header GitHub button with version info button",
                route
            );
            assert!(
                html.contains("github.com/geekdex/uniproxy"),
                "{} should keep footer GitHub link",
                route
            );
            assert!(
                html.contains("/assets/common.js?v="),
                "{} missing common.js",
                route
            );
        }

        let dash_html = render_page("/").expect("dashboard must render");
        for id in [
            "id=\"st-active-meta\"",
            "id=\"st-active-addr\"",
            "id=\"st-conn-meta\"",
            "id=\"st-speed\"",
            "id=\"st-traffic\"",
            "id=\"st-fakeip\"",
            "id=\"st-cpu\"",
            "id=\"st-mem\"",
            "id=\"st-rss\"",
            "id=\"st-load\"",
            "id=\"st-sys-uptime\"",
            "id=\"dash-monitor-card\"",
            "id=\"mon-tab-topo\"",
            "id=\"mon-tab-trend\"",
            "id=\"mon-collapse-btn\"",
            "id=\"chart-wrap-cpu-mem\"",
            "id=\"chart-tip-cpu-mem\"",
            "id=\"chart-wrap-load\"",
            "id=\"chart-tip-load\"",
            "id=\"chart-wrap-temp\"",
            "id=\"chart-tip-temp\"",
            "id=\"chart-wrap-rss\"",
            "id=\"chart-tip-rss\"",
            "id=\"conn-filter-peer\"",
            "id=\"conn-filter-target\"",
            "id=\"conn-limit-sel\"",
            "id=\"conn-capture-btn\"",
            "id=\"logs-capture-badge\"",
        ] {
            assert!(dash_html.contains(id), "dashboard missing {}", id);
        }

        assert!(render_page("/nonexistent").is_none());

        let speedtest_labels = [
            "Gstatic (http://www.gstatic.com/generate_204)",
            "Google (https://www.google.com/generate_204)",
            "Cloudflare (http://cp.cloudflare.com/generate_204)",
            "Microsoft Edge (http://edge-http.microsoft.com/captiveportal/generate_204)",
            "Android Connectivity (https://connectivitycheck.android.com/generate_204)",
        ];

        let nodes_html = render_page("/nodes").expect("nodes must render");
        let node_positions: Vec<usize> = speedtest_labels
            .iter()
            .map(|label| {
                nodes_html
                    .find(label)
                    .unwrap_or_else(|| panic!("nodes missing speedtest target: {}", label))
            })
            .collect();
        assert!(node_positions.windows(2).all(|w| w[0] < w[1]));
        assert!(nodes_html.contains("id=\"node-pager\""));
        assert!(nodes_html.contains("id=\"btn-test-selected\""));

        let og_html = render_page("/outbound-groups").expect("outbound-groups must render");
        assert!(og_html.contains("id=\"og-dyn-speedtest\""));
        let og_positions: Vec<usize> = speedtest_labels
            .iter()
            .map(|label| {
                og_html
                    .find(label)
                    .unwrap_or_else(|| panic!("og missing speedtest target: {}", label))
            })
            .collect();
        assert!(og_positions.windows(2).all(|w| w[0] < w[1]));
        assert!(og_html.contains("id=\"og-view-card-btn\""));
        assert!(og_html.contains("id=\"og-view-list-btn\""));
        assert!(og_html.contains("id=\"og-pager\""));

        for (route, card_id, list_id, pager_id) in [
            (
                "/subscriptions",
                "id=\"sub-view-card-btn\"",
                "id=\"sub-view-list-btn\"",
                "id=\"sub-pager\"",
            ),
            (
                "/domain-groups",
                "id=\"dg-view-card-btn\"",
                "id=\"dg-view-list-btn\"",
                "id=\"dg-pager\"",
            ),
            (
                "/ip-groups",
                "id=\"ig-view-card-btn\"",
                "id=\"ig-view-list-btn\"",
                "id=\"ig-pager\"",
            ),
        ] {
            let html = render_page(route).unwrap();
            assert!(html.contains(card_id), "{} missing {}", route, card_id);
            assert!(html.contains(list_id), "{} missing {}", route, list_id);
            assert!(html.contains(pager_id), "{} missing {}", route, pager_id);
        }
    }

    #[test]
    fn test_build_login_redirect() {
        assert_eq!(build_login_redirect("/"), "/login");
        assert_eq!(build_login_redirect("/index.html"), "/login");
        assert_eq!(build_login_redirect("/nodes"), "/login?next=/nodes");
        assert_eq!(
            build_login_redirect("/domain-groups?foo=1"),
            "/login?next=/domain-groups"
        );
        assert_eq!(build_login_redirect("/tproxy"), "/login?next=/tproxy");
        assert_eq!(build_login_redirect("/evil"), "/login");
    }

    #[test]
    fn test_lookup_asset() {
        let (ct_css, css) = lookup_asset("/assets/app.css").expect("app.css must exist");
        assert!(ct_css.starts_with("text/css"));
        assert!(!css.is_empty());
        let css_str = std::str::from_utf8(css).unwrap();
        assert!(!css_str.contains(".header-sticky"));
        assert!(css_str.contains(".nav-wrap{position:sticky;top:0;"));
        assert!(css_str.contains(".nav-wrap.is-stuck{"));
        assert!(css_str.contains("scroll-padding-top:52px;"));

        for js_path in [
            "/assets/common.js",
            "/assets/pages/login.js",
            "/assets/pages/dashboard.js",
            "/assets/pages/subscriptions.js",
            "/assets/pages/nodes.js",
            "/assets/pages/outbound_groups.js",
            "/assets/pages/domain_groups.js",
            "/assets/pages/ip_groups.js",
            "/assets/pages/tproxy.js",
        ] {
            let (ct, bytes) =
                lookup_asset(js_path).unwrap_or_else(|| panic!("asset {} must exist", js_path));
            assert!(ct.starts_with("application/javascript"));
            assert!(!bytes.is_empty());
        }

        assert!(lookup_asset("/assets/missing.js").is_none());
        assert!(lookup_asset("/assets/../mod.rs").is_none());

        let common_js = std::str::from_utf8(lookup_asset("/assets/common.js").unwrap().1).unwrap();
        assert!(common_js.contains("paginateItems"));
        assert!(common_js.contains("renderPagerBar"));
        assert!(common_js.contains("copyText"));
        assert!(common_js.contains("pagerSig"));
        assert!(common_js.contains("isInteractingInside(el)"));
        assert!(common_js.contains("initStickyNav"));

        let dash_js =
            std::str::from_utf8(lookup_asset("/assets/pages/dashboard.js").unwrap().1).unwrap();
        assert!(dash_js.contains("hasRecentConnsSelection"));
        assert!(dash_js.contains("isRecentConnsFrozenForInteraction"));
        assert!(dash_js.contains("g.selected"));
        assert!(!dash_js.contains("g.selected_tag"));
        assert!(dash_js.contains("setMonitorTab"));
        assert!(dash_js.contains("toggleMonitorCollapse"));
        assert!(dash_js.contains("UniProxy DNS"));
        assert!(!dash_js.contains("uniproxy DNS"));

        let dg_js =
            std::str::from_utf8(lookup_asset("/assets/pages/domain_groups.js").unwrap().1).unwrap();
        assert!(dg_js.contains("STATE.groups.unshift("));
        assert!(!dg_js.contains("STATE.groups.push("));
        assert!(dg_js.contains("fallback: \"default\""));
        assert!(!dg_js.contains("fallback: \"direct\""));
        assert!(!dg_js.contains("fallback: 'direct'"));
        assert!(dg_js.contains("antigravity:"));
        assert!(dg_js.contains("github:"));
        assert!(dg_js.contains("copilot:"));
        assert!(dg_js.contains("bing:"));
        assert!(dg_js.contains("dev:"));
        assert!(dg_js.contains("\"aicode.googleapis.com\""));
        assert!(dg_js.contains("\"daily-cloudcode-pa.googleapis.com\""));
        assert!(dg_js.contains("\"google\""));
        assert!(dg_js.contains("\"goog\""));
        assert!(dg_js.contains("\"gle\""));
        assert!(dg_js.contains("\"youtube\""));
        assert!(dg_js.contains("\"githubcopilot.com\""));
        assert!(dg_js.contains("\"copilot.microsoft.com\""));
        assert!(dg_js.contains("\"bing\""));
        assert!(dg_js.contains("\"bing.com\""));
        assert!(dg_js.contains("\"dev\", \"app\", \"wiki\", \"io\""));

        let dg_html = render_page("/domain-groups").expect("domain-groups page");
        assert!(dg_html.contains("<option value=\"default\" selected>"));
        assert!(dg_html.contains("addPreset('antigravity')"));
        assert!(dg_html.contains("addPreset('github')"));
        assert!(dg_html.contains("addPreset('copilot')"));
        assert!(dg_html.contains("addPreset('bing')"));
        assert!(dg_html.contains("addPreset('dev')"));

        let ig_js =
            std::str::from_utf8(lookup_asset("/assets/pages/ip_groups.js").unwrap().1).unwrap();
        assert!(ig_js.contains("STATE.ip_groups.unshift("));
        assert!(!ig_js.contains("STATE.ip_groups.push("));
        assert!(ig_js.contains("fallback: 'default'"));
        assert!(!ig_js.contains("fallback: 'direct'"));
        assert!(!ig_js.contains("renderTproxyPolicy"));
        assert!(!ig_js.contains("renderIpRedirects"));

        let ig_html = render_page("/ip-groups").expect("ip-groups page");
        assert!(ig_html.contains("<option value=\"default\" selected>"));
        assert!(!ig_html.contains("id=\"tp-wl-enabled\""));
        assert!(!ig_html.contains("id=\"ir-list\""));

        let tp_js =
            std::str::from_utf8(lookup_asset("/assets/pages/tproxy.js").unwrap().1).unwrap();
        assert!(tp_js.contains("renderTproxyPolicy"));
        assert!(tp_js.contains("renderIpRedirects"));
        assert!(tp_js.contains("tp-wl-label"));
        assert!(tp_js.contains("tp-wl-unavail-badge"));
        assert!(tp_js.contains("tp-wl-mode-hint"));
        assert!(tp_js.contains("--lan-if"));
        assert!(tp_js.contains("if (!cb || cb.disabled) return;"));
        assert!(tp_js.contains("openLanClientsModal"));
        assert!(tp_js.contains("refreshLanClientsModal"));
        assert!(tp_js.contains("renderLanClientsList"));
        assert!(tp_js.contains("toggleLanClientSelect"));
        assert!(tp_js.contains("lanClientsSelectFiltered"));
        assert!(tp_js.contains("confirmAddLanClientsToWhitelist"));
        assert!(!tp_js.contains("tp-lan-clients"));

        let tp_html = render_page("/tproxy").expect("tproxy page");
        assert!(tp_html.contains("id=\"tp-wl-label\""));
        assert!(tp_html.contains("id=\"tp-wl-unavail-badge\""));
        assert!(tp_html.contains("仅网关模式可用"));
        assert!(tp_html.contains("id=\"tp-wl-mode-hint\""));
        assert!(tp_html.contains("id=\"ir-list\""));
        assert!(tp_html.contains("onclick=\"openLanClientsModal()\""));
        assert!(tp_html.contains("id=\"modal-lan-clients\""));
        assert!(tp_html.contains("id=\"lc-kw-filter\""));
        assert!(tp_html.contains("id=\"lc-list\""));
        assert!(tp_html.contains("id=\"lc-confirm-btn\""));
        assert!(!tp_html.contains("id=\"tp-lan-clients\""));

        let app_css = std::str::from_utf8(lookup_asset("/assets/app.css").unwrap().1).unwrap();
        assert!(app_css.contains(".lan-client-list"));
        assert!(app_css.contains(".lan-client-item"));

        let nodes_js =
            std::str::from_utf8(lookup_asset("/assets/pages/nodes.js").unwrap().1).unwrap();
        assert!(nodes_js.contains("testSingleNode"));
        assert!(nodes_js.contains("testSelectedNodes"));
        assert!(nodes_js.contains("!PAGER_FORCE_UPDATE"));
    }

    #[test]
    fn test_resolve_reset_password_command() {
        let base =
            std::env::temp_dir().join(format!("uniproxy_reset_cmd_test_{}", std::process::id()));
        let exe_dir = base.join("deploy dir");
        let cwd_dir = base.join("workdir");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(cwd_dir.join("scripts")).unwrap();

        let exe_path = exe_dir.join("uniproxy");
        let exe_script = exe_dir.join("uniproxy.sh");
        let cwd_script = cwd_dir.join("uniproxy.sh");
        let cwd_nested_script = cwd_dir.join("scripts/uniproxy.sh");

        // 1. No script exists: falls back to exe directory path (quoted when containing whitespace).
        assert_eq!(
            resolve_reset_password_command(Some(&exe_path), Some(&cwd_dir)),
            format!("\"{}\" reset-password", exe_script.display())
        );

        // 2. Fallback when neither exe_path nor cwd is available.
        assert_eq!(
            resolve_reset_password_command(None, None),
            "./uniproxy.sh reset-password"
        );

        // 3. Script exists under cwd/scripts/uniproxy.sh.
        std::fs::write(&cwd_nested_script, "#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_reset_password_command(Some(&exe_path), Some(&cwd_dir)),
            format!("{} reset-password", cwd_nested_script.display())
        );

        // 4. Script exists directly under cwd/uniproxy.sh (takes precedence over scripts/).
        std::fs::write(&cwd_script, "#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_reset_password_command(Some(&exe_path), Some(&cwd_dir)),
            format!("{} reset-password", cwd_script.display())
        );

        // 5. Script exists alongside binary (highest precedence, quoted for spaces).
        std::fs::write(&exe_script, "#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_reset_password_command(Some(&exe_path), Some(&cwd_dir)),
            format!("\"{}\" reset-password", exe_script.display())
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
