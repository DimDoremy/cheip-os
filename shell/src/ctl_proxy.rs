//! Native mihomo proxy manager (Cheip system app "proxy").
//! Talks over loopback HTTP to the root mihomo-app helper (server.py on
//! 127.0.0.1:8787), which owns the mihomo core process, the TUN interface,
//! system DNS and policy routing. Never blocks the UI thread on network I/O:
//! HTTP runs in crate::bg threads and results come back through
//! slint::invoke_from_event_loop, where controller::ui_handle() is used.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use slint::{ComponentHandle, Model, ModelRc, VecModel};

use crate::controller::{self, Shared};
use crate::{AppWindow, ProxyG, PxGroup, PxNode, Shell};

const API_ROOT: &str = "http://127.0.0.1:8787";

#[derive(Clone)]
struct GroupData {
    name: String,
    label: String,
    kind: String,
    now: String,
    all: Vec<String>,
}

thread_local! {
    static GROUPS: RefCell<Vec<GroupData>> = const { RefCell::new(Vec::new()) };
    static DELAYS: RefCell<HashMap<String, i64>> = RefCell::new(HashMap::new());
    static ACTIVE_NAME: RefCell<String> = const { RefCell::new(String::new()) };
    static FILTER: RefCell<String> = const { RefCell::new(String::new()) };
    static LAST_GROUPS_POLL: RefCell<Option<Instant>> = const { RefCell::new(None) };
    static NOTICE_GEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static POLL_TIMER: RefCell<Option<slint::Timer>> = const { RefCell::new(None) };
}

static FETCHING_STATE: AtomicBool = AtomicBool::new(false);
static FETCHING_GROUPS: AtomicBool = AtomicBool::new(false);
static ACTION_BUSY: AtomicBool = AtomicBool::new(false);
static TESTING_GROUP: AtomicBool = AtomicBool::new(false);
static FETCHING_EXIT: AtomicBool = AtomicBool::new(false);
static FETCHING_LOGS: AtomicBool = AtomicBool::new(false);

/// Strip emoji flags and pictographs (which Noto Color Emoji may not draw on
/// the GPU text path) while keeping CJK, Latin, digits and separators.
fn clean_label(s: &str) -> String {
    let kept: String = s
        .chars()
        .filter(|c| {
            c.is_alphanumeric()
                || c.is_whitespace()
                || matches!(
                    *c,
                    '-' | '_' | '|' | '/' | ':' | '·' | '.' | '(' | ')' | '（' | '）' | '[' | ']' | '+' | '&' | '%' | '@' | '#'
                )
        })
        .collect();
    let mut out = String::with_capacity(kept.len());
    let mut last_ws = false;
    for ch in kept.chars() {
        if ch.is_whitespace() {
            if !last_ws {
                out.push(' ');
                last_ws = true;
            }
        } else {
            last_ws = false;
            out.push(ch);
        }
    }
    let t = out.trim_matches(|c: char| c.is_whitespace() || c == '|').to_string();
    if t.is_empty() { s.trim().to_string() } else { t }
}

fn fmt_bytes(n: i64) -> String {
    let b = n.max(0) as f64;
    if b >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2} GB", b / (1024.0 * 1024.0 * 1024.0))
    } else if b >= 1024.0 * 1024.0 {
        format!("{:.1} MB", b / (1024.0 * 1024.0))
    } else if b >= 1024.0 {
        format!("{:.0} KB", b / 1024.0)
    } else {
        format!("{} B", n.max(0))
    }
}

// ---------------------------------------------------------------------------
// HTTP transport (native only; stubs elsewhere so web/check builds compile)
// ---------------------------------------------------------------------------

#[cfg(feature = "native")]
fn ureq_agent(secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .timeout_connect(Duration::from_secs(3))
        .timeout(Duration::from_secs(secs))
        .user_agent("CheipProxy/1.0")
        .build()
}

#[cfg(feature = "native")]
fn http_result(r: Result<ureq::Response, ureq::Error>) -> Result<Value, String> {
    match r {
        Ok(resp) => resp.into_json::<Value>().map_err(|e| e.to_string()),
        Err(ureq::Error::Status(code, resp)) => {
            let v = resp.into_json::<Value>().unwrap_or(Value::Null);
            let msg = v.get("error").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if v.get("state").is_some() {
                Ok(v)
            } else if !msg.is_empty() {
                Err(msg)
            } else {
                Err(format!("HTTP {code}"))
            }
        }
        Err(e) => Err(format!("{} ({e})", crate::i18n::tr("Cannot reach proxy service"))),
    }
}

#[cfg(feature = "native")]
fn get_raw(path: &str, secs: u64) -> Result<Value, String> {
    http_result(ureq_agent(secs).get(&format!("{API_ROOT}{path}")).call())
}

#[cfg(feature = "native")]
fn post_raw(path: &str, body: &Value, secs: u64) -> Result<Value, String> {
    http_result(ureq_agent(secs).post(&format!("{API_ROOT}{path}")).send_json(body.clone()))
}

#[cfg(not(feature = "native"))]
fn get_raw(_path: &str, _secs: u64) -> Result<Value, String> {
    Err(crate::i18n::tr("Cannot reach proxy service"))
}

#[cfg(not(feature = "native"))]
fn post_raw(_path: &str, _body: &Value, _secs: u64) -> Result<Value, String> {
    Err(crate::i18n::tr("Cannot reach proxy service"))
}

// ---------------------------------------------------------------------------
// UI application helpers (UI thread ONLY)
// ---------------------------------------------------------------------------

fn apply_state(ui: &AppWindow, body: &Value) {
    let s = if body.get("state").is_some() { &body["state"] } else { body };
    let g = ui.global::<ProxyG>();
    g.set_power_on(s.get("proxy_on").and_then(|v| v.as_bool()).unwrap_or(false));
    g.set_tun_on(s.get("tun_on").and_then(|v| v.as_bool()).unwrap_or(false));
    g.set_tun_supported(s.get("tun_supported").and_then(|v| v.as_bool()).unwrap_or(true));
    g.set_core_running(s.get("core_running").and_then(|v| v.as_bool()).unwrap_or(false));
    g.set_tun_up(s.get("tun_iface_up").and_then(|v| v.as_bool()).unwrap_or(false));
    g.set_mode_idx(match s.get("mode").and_then(|v| v.as_str()).unwrap_or("rule") {
        "global" => 1,
        "direct" => 2,
        _ => 0,
    });
    g.set_connections(s.get("connections").and_then(|v| v.as_i64()).unwrap_or(0).min(100_000) as i32);
    g.set_up_text(fmt_bytes(s.get("up_total").and_then(|v| v.as_i64()).unwrap_or(0)).into());
    g.set_down_text(fmt_bytes(s.get("down_total").and_then(|v| v.as_i64()).unwrap_or(0)).into());
    let port = s.get("mixed_port").and_then(|v| v.as_i64()).unwrap_or(7897);
    g.set_port_text(format!("127.0.0.1:{port}").into());

    let post_err = if body.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        body.get("error").and_then(|v| v.as_str()).unwrap_or("")
    } else {
        ""
    };
    let srv_err = s.get("error").and_then(|v| v.as_str()).unwrap_or("");
    let err = if !post_err.is_empty() { post_err } else { srv_err };
    g.set_error(err.into());
}

fn merge_delays(body: &Value) {
    if let Some(obj) = body.get("delays").and_then(|v| v.as_object()) {
        let mut map: Vec<(String, i64)> = Vec::new();
        for (k, v) in obj {
            if let Some(ms) = v.as_i64() {
                map.push((k.clone(), ms));
            }
        }
        DELAYS.with(|d| {
            let mut d = d.borrow_mut();
            for (k, v) in map {
                d.insert(k, v);
            }
        });
    }
}

/// Rebuild the nodes model for the currently open group (respecting search filter).
fn push_nodes(ui: &AppWindow) {
    let g = ui.global::<ProxyG>();
    let active_name = ACTIVE_NAME.with(|a| a.borrow().clone());
    if active_name.is_empty() {
        g.set_nodes(ModelRc::new(VecModel::from(Vec::<PxNode>::new())));
        return;
    }
    let filter = FILTER.with(|f| f.borrow().to_lowercase());
    let delays = DELAYS.with(|d| d.borrow().clone());
    GROUPS.with(|gr| {
        let groups = gr.borrow();
        let pos = groups.iter().position(|x| x.name == active_name);
        match pos {
            Some(idx) => {
                let gd = &groups[idx];
                let q = filter.trim();
                let mut rows: Vec<PxNode> = Vec::new();
                for n in &gd.all {
                    let label = clean_label(n);
                    if !q.is_empty() && !label.to_lowercase().contains(q) && !n.to_lowercase().contains(q) {
                        continue;
                    }
                    let delay = delays.get(n).copied().unwrap_or(-1);
                    rows.push(PxNode {
                        name: n.clone().into(),
                        label: label.into(),
                        cur: n == &gd.now,
                        delay: delay.clamp(-1, 60_000) as i32,
                    });
                }
                g.set_active_group(idx as i32);
                g.set_active_group_label(gd.label.clone().into());
                g.set_active_group_now(clean_label(&gd.now).into());
                g.set_active_is_selector(gd.kind == "Selector");
                g.set_nodes(ModelRc::new(VecModel::from(rows)));
            }
            None => {
                g.set_active_group(-1);
                g.set_nodes(ModelRc::new(VecModel::from(Vec::<PxNode>::new())));
            }
        }
    });
}

fn apply_groups(ui: &AppWindow, body: &Value) {
    merge_delays(body);
    let mut new_groups: Vec<GroupData> = Vec::new();
    let mut rows: Vec<PxGroup> = Vec::new();
    if let Some(arr) = body.get("groups").and_then(|v| v.as_array()) {
        for gv in arr {
            let name = gv.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if name.is_empty() {
                continue;
            }
            let kind = gv.get("type").and_then(|x| x.as_str()).unwrap_or("Selector").to_string();
            let now = gv.get("now").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let all: Vec<String> = gv
                .get("all")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let label = clean_label(&name);
            let now_label = clean_label(&now);
            rows.push(PxGroup {
                name: name.clone().into(),
                label: label.clone().into(),
                kind: kind.clone().into(),
                now: now.clone().into(),
                now_label: now_label.into(),
                count: all.len().min(1000) as i32,
            });
            new_groups.push(GroupData { name, label, kind, now, all });
        }
    }
    GROUPS.with(|gr| *gr.borrow_mut() = new_groups);
    LAST_GROUPS_POLL.with(|l| *l.borrow_mut() = Some(Instant::now()));
    let g = ui.global::<ProxyG>();
    g.set_groups(ModelRc::new(VecModel::from(rows)));
    g.set_loading_groups(false);
    push_nodes(ui);
}

fn flash_notice(text: String) {
    let Some(ui) = controller::ui_handle() else { return };
    let g = ui.global::<ProxyG>();
    let n = NOTICE_GEN.with(|c| {
        let n = c.get().wrapping_add(1);
        c.set(n);
        n
    });
    g.set_notice(text.into());
    slint::Timer::single_shot(Duration::from_millis(3600), move || {
        let still = NOTICE_GEN.with(|c| c.get()) == n;
        if still {
            if let Some(ui) = controller::ui_handle() {
                ui.global::<ProxyG>().set_notice("".into());
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Background fetchers (HTTP in bg thread, UI update on event loop)
// ---------------------------------------------------------------------------

fn fetch_state_bg() {
    if FETCHING_STATE.swap(true, Ordering::SeqCst) {
        return;
    }
    crate::bg(move || {
        let r = get_raw("/api/state", 8);
        FETCHING_STATE.store(false, Ordering::SeqCst);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = controller::ui_handle() else { return };
            match r {
                Ok(v) => apply_state(&ui, &v),
                Err(e) => {
                    if !ui.global::<ProxyG>().get_power_on() {
                        ui.global::<ProxyG>().set_error(e.into());
                    }
                }
            }
        });
    });
}

fn fetch_groups_bg(force: bool) {
    if !force {
        let recent = LAST_GROUPS_POLL.with(|l| l.borrow().map(|t| t.elapsed().as_secs() < 10).unwrap_or(false));
        if recent {
            return;
        }
    }
    if FETCHING_GROUPS.swap(true, Ordering::SeqCst) {
        return;
    }
    crate::bg(move || {
        let r = get_raw("/api/groups", 12);
        FETCHING_GROUPS.store(false, Ordering::SeqCst);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = controller::ui_handle() else { return };
            match r {
                Ok(v) => apply_groups(&ui, &v),
                Err(_) => ui.global::<ProxyG>().set_loading_groups(false),
            }
        });
    });
}

fn refresh_all() {
    fetch_state_bg();
    if let Some(ui) = controller::ui_handle() {
        ui.global::<ProxyG>().set_loading_groups(true);
    }
    fetch_groups_bg(true);
}

fn run_state_action<F>(endpoint: &'static str, payload: Value, timeout_secs: u64, ok_msg: F)
where
    F: Fn() -> String + Send + 'static,
{
    if ACTION_BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(ui) = controller::ui_handle() {
        ui.global::<ProxyG>().set_busy(true);
        ui.global::<ProxyG>().set_error("".into());
    }
    crate::bg(move || {
        let r = post_raw(endpoint, &payload, timeout_secs);
        ACTION_BUSY.store(false, Ordering::SeqCst);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = controller::ui_handle() else { return };
            ui.global::<ProxyG>().set_busy(false);
            match r {
                Ok(body) => {
                    apply_state(&ui, &body);
                    let failed = body.get("ok").and_then(|v| v.as_bool()) == Some(false)
                        || ui.global::<ProxyG>().get_error().as_str() != "";
                    if !failed {
                        flash_notice(ok_msg());
                    }
                    // core may have restarted: refresh groups for the new state
                    fetch_groups_bg(true);
                }
                Err(e) => {
                    ui.global::<ProxyG>().set_error(e.into());
                    fetch_state_bg();
                }
            }
        });
    });
}

fn refresh_logs_bg() {
    if FETCHING_LOGS.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(ui) = controller::ui_handle() {
        ui.global::<ProxyG>().set_logs_loading(true);
    }
    crate::bg(move || {
        let r = get_raw("/api/logs", 8);
        FETCHING_LOGS.store(false, Ordering::SeqCst);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = controller::ui_handle() else { return };
            let g = ui.global::<ProxyG>();
            g.set_logs_loading(false);
            match r {
                Ok(v) => {
                    let txt = v.get("logs").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    g.set_logs_text(txt.into());
                }
                Err(e) => g.set_logs_text(e.into()),
            }
        });
    });
}

/// Map common ip-api country names to translated words (falls back to as-is).
fn country_label(en: &str) -> String {
    crate::i18n::tr(en)
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

pub fn wire(ui: &AppWindow, _st: &Shared) {
    let g = ui.global::<ProxyG>();
    g.set_port_text("127.0.0.1:7897".into());
    g.set_up_text("0 B".into());
    g.set_down_text("0 B".into());

    g.on_opened(|| {
        if let Some(ui) = controller::ui_handle() {
            let g = ui.global::<ProxyG>();
            g.set_page("".into());
            ACTIVE_NAME.with(|a| a.borrow_mut().clear());
            FILTER.with(|f| f.borrow_mut().clear());
            refresh_all();
        }
    });

    g.on_refresh(|| {
        refresh_all();
    });

    g.on_set_power(|on| {
        let key = if on { "Proxy started" } else { "Proxy stopped" };
        run_state_action("/api/power", serde_json::json!({ "on": on }), 40, move || crate::i18n::tr(key));
    });

    g.on_set_tun(|on| {
        let key = if on { "Global TUN on" } else { "Global TUN off" };
        run_state_action("/api/tun", serde_json::json!({ "on": on }), 45, move || crate::i18n::tr(key));
    });

    g.on_set_mode(|idx| {
        let cur = controller::ui_handle().map(|ui| ui.global::<ProxyG>().get_mode_idx()).unwrap_or(idx);
        if cur == idx {
            return;
        }
        if let Some(ui) = controller::ui_handle() {
            ui.global::<ProxyG>().set_mode_idx(idx);
        }
        let mode = match idx {
            1 => "global",
            2 => "direct",
            _ => "rule",
        };
        crate::bg(move || {
            let r = post_raw("/api/mode", &serde_json::json!({ "mode": mode }), 12);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = controller::ui_handle() else { return };
                match r {
                    Ok(body) => {
                        apply_state(&ui, &body);
                        if body.get("ok").and_then(|v| v.as_bool()) != Some(false) {
                            flash_notice(crate::i18n::tr("Mode updated"));
                        }
                    }
                    Err(e) => {
                        ui.global::<ProxyG>().set_error(e.into());
                        fetch_state_bg();
                    }
                }
            });
        });
    });

    g.on_open_group(|i| {
        let Some(ui) = controller::ui_handle() else { return };
        if i < 0 {
            return;
        }
        let idx = i as usize;
        let maybe: Option<(String, bool)> = GROUPS.with(|gr| {
            gr.borrow().get(idx).map(|gd| {
                let needs_test = !gd.all.is_empty()
                    && gd.all.iter().all(|n| !DELAYS.with(|d| d.borrow().contains_key(n)));
                (gd.name.clone(), needs_test)
            })
        });
        if let Some((name, needs_test)) = maybe {
            ACTIVE_NAME.with(|a| *a.borrow_mut() = name.clone());
            FILTER.with(|f| f.borrow_mut().clear());
            let p = ui.global::<ProxyG>();
            p.set_search_q("".into());
            p.set_page("nodes".into());
            push_nodes(&ui);
            if needs_test {
                start_group_delay(Some(name));
            }
        }
    });

    g.on_close_group(|| {
        let Some(ui) = controller::ui_handle() else { return };
        ACTIVE_NAME.with(|a| a.borrow_mut().clear());
        FILTER.with(|f| f.borrow_mut().clear());
        let p = ui.global::<ProxyG>();
        p.set_search_q("".into());
        p.set_page("".into());
        push_nodes(&ui);
        fetch_groups_bg(false);
    });

    g.on_search_nodes(|q| {
        FILTER.with(|f| *f.borrow_mut() = q.trim().to_lowercase());
        if let Some(ui) = controller::ui_handle() {
            push_nodes(&ui);
        }
    });

    g.on_select_node(|idx| {
        let Some(ui) = controller::ui_handle() else { return };
        if idx < 0 {
            return;
        }
        let Some(row) = ui.global::<ProxyG>().get_nodes().row_data(idx as usize) else { return };
        if row.cur {
            return;
        }
        if !ui.global::<ProxyG>().get_active_is_selector() {
            flash_notice(crate::i18n::tr("Auto group switches by latency; tap the bolt icon to re-test"));
            return;
        }
        if ACTION_BUSY.swap(true, Ordering::SeqCst) {
            return;
        }
        let gname = ACTIVE_NAME.with(|a| a.borrow().clone());
        if gname.is_empty() {
            ACTION_BUSY.store(false, Ordering::SeqCst);
            return;
        }
        let nname = row.name.to_string();
        let nlabel = row.label.to_string();
        ui.global::<ProxyG>().set_busy(true);
        crate::bg(move || {
            let r = post_raw("/api/select", &serde_json::json!({ "group": gname, "name": nname }), 20);
            ACTION_BUSY.store(false, Ordering::SeqCst);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = controller::ui_handle() else { return };
                ui.global::<ProxyG>().set_busy(false);
                match r {
                    Ok(body) => {
                        apply_state(&ui, &body);
                        let failed = body.get("ok").and_then(|v| v.as_bool()) == Some(false)
                            || ui.global::<ProxyG>().get_error().as_str() != "";
                        if !failed {
                            flash_notice(crate::i18n::trf("Switched to %1", &[&nlabel]));
                            fetch_groups_bg(true);
                        }
                    }
                    Err(e) => ui.global::<ProxyG>().set_error(e.into()),
                }
            });
        });
    });

    g.on_delay_group(|i| {
        let name = if i >= 0 {
            GROUPS.with(|gr| gr.borrow().get(i as usize).map(|g| g.name.clone()))
        } else {
            ACTIVE_NAME.with(|a| {
                let s = a.borrow().clone();
                if s.is_empty() { None } else { Some(s) }
            })
        };
        if let Some(name) = name {
            start_group_delay(Some(name));
        }
    });

    g.on_test_exit(|| {
        if FETCHING_EXIT.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(ui) = controller::ui_handle() {
            ui.global::<ProxyG>().set_exit_busy(true);
        }
        crate::bg(move || {
            let r = post_raw("/api/exit", &serde_json::json!({}), 25);
            FETCHING_EXIT.store(false, Ordering::SeqCst);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(ui) = controller::ui_handle() else { return };
                let g = ui.global::<ProxyG>();
                g.set_exit_busy(false);
                match r {
                    Ok(body) => {
                        let e = &body["exit"];
                        if body.get("ok").and_then(|v| v.as_bool()) == Some(true) && e.is_object() {
                            let c = e.get("country").and_then(|x| x.as_str()).unwrap_or("");
                            let ip = e.get("ip").and_then(|x| x.as_str()).unwrap_or("");
                            let isp = e.get("isp").and_then(|x| x.as_str()).unwrap_or("");
                            let via = e.get("via_proxy").and_then(|x| x.as_bool()).unwrap_or(false);
                            let via_txt = if via { crate::i18n::tr("Exit via proxy") } else { crate::i18n::tr("Exit direct (not proxied)") };
                            g.set_exit_text(format!("{}  ·  {}", country_label(c), ip).into());
                            g.set_exit_sub(if isp.is_empty() { via_txt } else { format!("{isp}  ·  {via_txt}") }.into());
                        } else {
                            let err = body.get("error").and_then(|x| x.as_str()).unwrap_or("");
                            g.set_exit_text(if err.is_empty() { crate::i18n::tr("Cannot reach proxy service") } else { err.to_string() }.into());
                        }
                    }
                    Err(err) => g.set_exit_text(err.into()),
                }
            });
        });
    });

    g.on_open_logs(|| {
        if let Some(ui) = controller::ui_handle() {
            ui.global::<ProxyG>().set_page("logs".into());
        }
        refresh_logs_bg();
    });

    g.on_refresh_logs(|| {
        refresh_logs_bg();
    });

    g.on_restart_core(|| {
        run_state_action("/api/restart", serde_json::json!({}), 45, || crate::i18n::tr("Core restarted"));
    });

    // Poll only while this app is on screen (never in background: saves CPU and battery)
    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, Duration::from_secs(3), || {
        let Some(ui) = controller::ui_handle() else { return };
        if !ui.global::<Shell>().get_app_open() || ui.global::<Shell>().get_app_id().as_str() != "proxy" {
            return;
        }
        if ui.global::<ProxyG>().get_busy() {
            return;
        }
        fetch_state_bg();
        let page = ui.global::<ProxyG>().get_page().to_string();
        if page != "logs" && !TESTING_GROUP.load(Ordering::Relaxed) {
            let due = LAST_GROUPS_POLL.with(|l| l.borrow().map(|t| t.elapsed().as_secs() >= 12).unwrap_or(true));
            if due {
                fetch_groups_bg(false);
            }
        }
    });
    POLL_TIMER.with(|t| *t.borrow_mut() = Some(timer));
}

fn start_group_delay(group: Option<String>) {
    if TESTING_GROUP.swap(true, Ordering::SeqCst) {
        return;
    }
    let gname = group.unwrap_or_else(|| ACTIVE_NAME.with(|a| a.borrow().clone()));
    if gname.is_empty() {
        TESTING_GROUP.store(false, Ordering::SeqCst);
        return;
    }
    if let Some(ui) = controller::ui_handle() {
        ui.global::<ProxyG>().set_testing_group(true);
    }
    crate::bg(move || {
        let r = post_raw("/api/delay", &serde_json::json!({ "group": gname }), 40);
        TESTING_GROUP.store(false, Ordering::SeqCst);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = controller::ui_handle() else { return };
            ui.global::<ProxyG>().set_testing_group(false);
            match r {
                Ok(body) => {
                    merge_delays(&body);
                    push_nodes(&ui);
                    let dmap = body.get("delays").and_then(|v| v.as_object());
                    let total = dmap.map(|m| m.len()).unwrap_or(0);
                    let alive = dmap
                        .map(|m| m.values().filter(|v| v.as_i64().unwrap_or(0) > 0).count())
                        .unwrap_or(0);
                    if total > 0 {
                        flash_notice(crate::i18n::trf("Alive nodes: %1/%2", &[&alive.to_string(), &total.to_string()]));
                    } else {
                        flash_notice(crate::i18n::tr("Latency test done"));
                    }
                }
                Err(e) => ui.global::<ProxyG>().set_error(e.into()),
            }
        });
    });
}
