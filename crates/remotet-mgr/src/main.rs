#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod file_dialog;
mod keymap;
mod mem;

use eframe::egui;
use mimalloc::MiMalloc;
use remotet_net::{
    generate_device_token, run_manager_server, spawn_mock_client_fleet, ManagerAuthContext,
    PairingManager, SessionRegistry,
};
use remotet_proto::{GroupAction, InputEvent, PixelFormat, StreamMode};
use remotet_storage::{
    ConfigStore, DeviceRegistryStore, LogRingBuffer, ManagerConfig, DEFAULT_LOG_RING_CAPACITY,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Use mimalloc globally for low fragmentation and fast OS page return during 24/7 uptime.
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileTab {
    Send,
    Receive,
    Update,
}

/// Per-session fixed GPU texture slot (updated in-place via `TextureHandle::set` to avoid churn).
struct TextureSlot {
    handle: egui::TextureHandle,
    last_seq: u64,
}

struct RemoteTMgrApp {
    rt: Arc<Runtime>,
    registry: SessionRegistry,
    devices: DeviceRegistryStore,
    pairing: PairingManager,
    internal_sim_token: String,
    cert_fp: String,
    lan_ip: String,
    public_ip: Arc<RwLock<Option<String>>>,
    port_open_status: Arc<RwLock<Option<String>>>,
    listen_port: u16,
    show_pairing_window: bool,
    last_paired_ts: u64,
    server_cancel: CancellationToken,
    sim_cancel: Option<CancellationToken>,

    config_store: ConfigStore,
    config: ManagerConfig,
    logs: LogRingBuffer,
    event_rx: mpsc::Receiver<String>,

    selected_group: String,
    new_group_input: String,
    selected_sessions: BTreeSet<u64>,
    open_viewports: BTreeSet<u64>,
    pending_tile_rects: BTreeMap<u64, (egui::Pos2, egui::Vec2)>,
    textures: BTreeMap<u64, TextureSlot>,

    group_cmd_path: String,
    cmd_seq: AtomicU64,
    global_paused: bool,
    auto_paused_by_minimize: bool,

    // Multi-control mirroring + clipboard
    multi_control_mirror: bool,
    clipboard_draft: String,

    // File transfer & remote update UI
    show_file_window: bool,
    file_tab: FileTab,
    push_local_path: String,
    update_exe_path: String,
    push_run_after: bool,
    pull_target_session: Option<u64>,
    pull_remote_dir: String,

    last_mem_check: Instant,
    working_set_mib: f64,
}

impl RemoteTMgrApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_korean_font_fallback(&cc.egui_ctx);

        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(4)
                .build()
                .expect("tokio runtime"),
        );

        // Always anchor config/certs next to `remotet-mgr.exe` (never depend on shortcut CWD).
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let config_dir = exe_dir.join("config");
        let config_store = ConfigStore::new(&config_dir);
        let (mut config, recovery_notice) = config_store.load_or_recover();
        if !config.groups.iter().any(|g| g == "기본") {
            config.groups.insert(1.min(config.groups.len()), "기본".into());
        }

        let listen_port = remotet_net::netinfo::extract_port(&config.listen_addr);
        let lan_ip = remotet_net::netinfo::detect_lan_ipv4();
        let public_ip: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
        {
            let pub_slot = public_ip.clone();
            rt.spawn(async move {
                if let Some(ip) = remotet_net::netinfo::fetch_public_ipv4().await {
                    *pub_slot.write().expect("public_ip lock") = Some(ip);
                }
            });
        }

        let (event_tx, event_rx) = mpsc::channel::<String>(512);
        let mut logs = LogRingBuffer::new(DEFAULT_LOG_RING_CAPACITY);
        if let Some(msg) = recovery_notice {
            logs.push(msg);
        }

        let (tls_acceptor, cert_fp) = remotet_net::tls::load_or_generate_server_tls(&config_dir)
            .expect("TLS certificate initialization failed");
        logs.push(format!("TLS 1.3 활성 | 지문: {}...", &cert_fp[..16]));

        let devices = DeviceRegistryStore::load_or_create(&config_dir);
        let last_paired_ts = devices
            .list_devices()
            .iter()
            .map(|d| d.paired_at_ms)
            .max()
            .unwrap_or(0);
        let pairing = PairingManager::new();
        let internal_sim_token = generate_device_token();
        let auth_ctx = ManagerAuthContext {
            tls_acceptor,
            cert_sha256: cert_fp.clone(),
            devices: devices.clone(),
            pairing: pairing.clone(),
            internal_sim_token: Some(internal_sim_token.clone()),
        };

        let registry = SessionRegistry::new(Some(event_tx));
        registry.set_receive_root(exe_dir.join("received"));
        let server_cancel = CancellationToken::new();

        let initial_mode = StreamMode::GridThumbnail {
            width: config.grid_thumb_width,
            height: config.grid_thumb_height,
            fps: config.grid_fps,
        };

        {
            let addr = config.listen_addr.clone();
            let reg = registry.clone();
            let cancel = server_cancel.clone();
            rt.spawn(async move {
                if let Err(e) =
                    run_manager_server(addr, auth_ctx, initial_mode, reg.clone(), cancel).await
                {
                    reg.emit_event(format!("서버 오류: {e}"));
                }
            });
        }

        let default_client_exe = exe_dir.join("remotet-client.exe");
        let initial_push_path = if default_client_exe.exists() {
            default_client_exe.to_string_lossy().to_string()
        } else {
            String::new()
        };

        Self {
            rt,
            registry,
            devices,
            pairing,
            internal_sim_token,
            cert_fp,
            lan_ip,
            public_ip,
            port_open_status: Arc::new(RwLock::new(None)),
            listen_port,
            show_pairing_window: false,
            last_paired_ts,
            server_cancel,
            sim_cancel: None,
            config_store,
            config,
            logs,
            event_rx,
            selected_group: "전체".to_string(),
            new_group_input: String::new(),
            selected_sessions: BTreeSet::new(),
            open_viewports: BTreeSet::new(),
            pending_tile_rects: BTreeMap::new(),
            textures: BTreeMap::new(),
            group_cmd_path: "notepad.exe".to_string(),
            cmd_seq: AtomicU64::new(1),
            global_paused: false,
            auto_paused_by_minimize: false,
            multi_control_mirror: false,
            clipboard_draft: String::new(),
            show_file_window: false,
            file_tab: FileTab::Send,
            push_local_path: String::new(),
            update_exe_path: initial_push_path,
            push_run_after: false,
            pull_target_session: None,
            pull_remote_dir: String::new(),
            last_mem_check: Instant::now(),
            working_set_mib: mem::process_working_set_mib(),
        }
    }

    fn drain_events(&mut self) {
        while let Ok(line) = self.event_rx.try_recv() {
            self.logs.push(line);
        }
    }

    fn prune_stale_textures(&mut self, active_ids: &BTreeSet<u64>) {
        // Immediately drop GPU textures & selection for disconnected sessions.
        self.textures.retain(|id, _| active_ids.contains(id));
        self.selected_sessions.retain(|id| active_ids.contains(id));
        self.open_viewports.retain(|id| active_ids.contains(id));
    }

    fn update_texture_slot(
        &mut self,
        ctx: &egui::Context,
        session_id: u64,
        frame: &remotet_proto::MediaFrame,
    ) {
        if let Some(slot) = self.textures.get(&session_id) {
            if slot.last_seq == frame.meta.seq {
                return;
            }
        }

        let img = match frame.meta.format {
            PixelFormat::Rgba8 => {
                let expected_len = (frame.meta.width as usize) * (frame.meta.height as usize) * 4;
                if frame.data.len() != expected_len {
                    return;
                }
                egui::ColorImage::from_rgba_unmultiplied(
                    [frame.meta.width as usize, frame.meta.height as usize],
                    &frame.data,
                )
            }
            PixelFormat::Jpeg => {
                let mut decoder = zune_jpeg::JpegDecoder::new(&frame.data[..]);
                let Ok(rgb) = decoder.decode() else {
                    return;
                };
                let Some(info) = decoder.info() else {
                    return;
                };
                egui::ColorImage::from_rgb([info.width as usize, info.height as usize], &rgb)
            }
            PixelFormat::H264AnnexB => return,
        };

        if let Some(slot) = self.textures.get_mut(&session_id) {
            slot.handle.set(img, egui::TextureOptions::LINEAR);
            slot.last_seq = frame.meta.seq;
        } else {
            let handle = ctx.load_texture(
                format!("session_tex_{session_id}"),
                img,
                egui::TextureOptions::LINEAR,
            );
            self.textures.insert(
                session_id,
                TextureSlot {
                    handle,
                    last_seq: frame.meta.seq,
                },
            );
        }
    }

    fn apply_grid_mode_to_idle_sessions(&self) {
        if self.global_paused {
            return;
        }
        let grid_mode = StreamMode::GridThumbnail {
            width: self.config.grid_thumb_width,
            height: self.config.grid_thumb_height,
            fps: self.config.grid_fps,
        };
        for h in self.registry.list_handles() {
            let sid = h.snapshot().session_id;
            if !self.open_viewports.contains(&sid) {
                let _ = h.set_mode(grid_mode);
            }
        }
    }

    fn toggle_simulator(&mut self, count: usize) {
        if let Some(cancel) = self.sim_cancel.take() {
            cancel.cancel();
            self.logs.push("가상 클라이언트 시뮬레이터 중지");
        } else {
            let cancel = self.server_cancel.child_token();
            let target = self.config.listen_addr.replace("0.0.0.0", "127.0.0.1");
            let token = self.internal_sim_token.clone();
            self.rt.spawn({
                let cancel = cancel.clone();
                async move {
                    spawn_mock_client_fleet(target, token, count, cancel);
                }
            });
            self.sim_cancel = Some(cancel);
            self.logs.push(format!("가상 클라이언트 {count}대 접속 시작 (TLS 1.3)"));
        }
    }

    fn open_1to1(&mut self, session_id: u64) {
        self.open_viewports.insert(session_id);
        if let Some(h) = self.registry.get(session_id) {
            let _ = h.set_mode(StreamMode::Active1to1 {
                max_fps: self.config.active_fps,
                quality: self.config.active_quality,
            });
        }
    }

    fn tile_open_viewports(&mut self, cols: usize) {
        let ids: Vec<u64> = self.open_viewports.iter().copied().collect();
        if ids.is_empty() {
            return;
        }
        let cols = cols.max(1);
        let tile_w = 620.0_f32;
        let tile_h = 390.0_f32;
        let margin = 24.0_f32;
        for (idx, sid) in ids.into_iter().enumerate() {
            let col = (idx % cols) as f32;
            let row = (idx / cols) as f32;
            let pos = egui::pos2(margin + col * (tile_w + 12.0), margin + row * (tile_h + 36.0));
            self.pending_tile_rects
                .insert(sid, (pos, egui::vec2(tile_w, tile_h)));
        }
        self.logs.push(format!(
            "1:1 제어 창 {}개 자동 정렬 ({}열)",
            self.open_viewports.len(),
            cols
        ));
    }

    fn dispatch_input_event(&self, primary_sid: u64, ev: InputEvent) {
        if self.multi_control_mirror && !self.selected_sessions.is_empty() {
            let mut targets: BTreeSet<u64> = self.selected_sessions.clone();
            targets.insert(primary_sid);
            let ids: Vec<u64> = targets.into_iter().collect();
            let delay = if self.config.group_random_delay_enabled {
                Some(self.config.group_random_delay_max_ms)
            } else {
                None
            };
            let reg = self.registry.clone();
            self.rt.spawn(async move {
                reg.broadcast_input(ids, ev, delay);
            });
        } else {
            let _ = self.registry.send_input(primary_sid, ev);
        }
    }

    fn close_1to1(&mut self, session_id: u64) {
        self.open_viewports.remove(&session_id);
        if let Some(h) = self.registry.get(session_id) {
            let mode = if self.global_paused {
                StreamMode::Paused
            } else {
                StreamMode::GridThumbnail {
                    width: self.config.grid_thumb_width,
                    height: self.config.grid_thumb_height,
                    fps: self.config.grid_fps,
                }
            };
            let _ = h.set_mode(mode);
        }
    }
}

impl Drop for RemoteTMgrApp {
    fn drop(&mut self) {
        self.server_cancel.cancel();
        let _ = self.config_store.save_atomic(&self.config);
    }
}

impl eframe::App for RemoteTMgrApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();

        if self.last_mem_check.elapsed() >= Duration::from_secs(1) {
            self.working_set_mib = mem::process_working_set_mib();
            self.last_mem_check = Instant::now();
        }

        // Minimized auto-pause (power-saving 24/7 mode: 0 bytes/s when minimized)
        let is_minimized = ctx.input(|i| i.viewport().minimized).unwrap_or(false);
        if self.config.pause_when_minimized && !self.global_paused {
            if is_minimized && !self.auto_paused_by_minimize {
                self.auto_paused_by_minimize = true;
                self.registry.set_all_modes(StreamMode::Paused);
                self.logs.push("창 최소화 감지 -> 전체 수신 자동 절전(Paused)");
            } else if !is_minimized && self.auto_paused_by_minimize {
                self.auto_paused_by_minimize = false;
                self.apply_grid_mode_to_idle_sessions();
                self.logs.push("창 복원 -> 그리드 수신 재개");
            }
        }

        // Drag & Drop local file onto manager window -> open File Transfer panel pre-filled
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if let Some(first) = dropped.first() {
            self.push_local_path = first.to_string_lossy().to_string();
            self.file_tab = FileTab::Send;
            self.show_file_window = true;
            self.logs.push(format!("드래그&드롭 파일 선택: {}", self.push_local_path));
        }

        // Global shortcut Ctrl+M -> auto-tile open 1:1 windows
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::M)) {
            self.tile_open_viewports(2);
        }

        let handles = self.registry.list_handles();
        let snapshots: Vec<(remotet_net::SessionSnapshot, Arc<remotet_net::SessionHandle>)> =
            handles.into_iter().map(|h| (h.snapshot(), h)).collect();
        let active_ids: BTreeSet<u64> = snapshots.iter().map(|(s, _)| s.session_id).collect();
        let online_device_ids: BTreeSet<String> =
            snapshots.iter().map(|(s, _)| s.device_id.clone()).collect();
        let paired_devices = self.devices.list_devices();
        let max_paired_ts = paired_devices
            .iter()
            .map(|d| d.paired_at_ms)
            .max()
            .unwrap_or(0);
        if max_paired_ts > self.last_paired_ts {
            self.last_paired_ts = max_paired_ts;
            if self.show_pairing_window {
                self.show_pairing_window = false;
            }
        }
        let offline_devices: Vec<_> = paired_devices
            .iter()
            .filter(|d| !d.revoked && !online_device_ids.contains(&d.device_id))
            .cloned()
            .collect();
        self.prune_stale_textures(&active_ids);

        // Update GPU textures only for sessions that have a newer frame.
        for (snap, h) in &snapshots {
            if let Some(frame) = h.latest_frame() {
                self.update_texture_slot(ctx, snap.session_id, &frame);
            }
        }

        // Top toolbar
        let lan_endpoint = format!("{}:{}", self.lan_ip, self.listen_port);
        let ext_endpoint = self
            .public_ip
            .read()
            .expect("public_ip lock")
            .as_ref()
            .map(|ip| format!("{ip}:{}", self.listen_port));

        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading("RemoteT Rust Manager");
                ui.separator();

                if ui
                    .small_button(format!("🌐 내부: {lan_endpoint}"))
                    .on_hover_text("클릭하여 내부(LAN) 접속 주소 복사")
                    .clicked()
                {
                    ui.output_mut(|o| o.copied_text = lan_endpoint.clone());
                    self.logs.push(format!("내부 접속 주소 복사: {lan_endpoint}"));
                }
                let ext_label = ext_endpoint
                    .as_deref()
                    .unwrap_or("외부 IP 조회 중...");
                if ui
                    .small_button(format!("🌍 외부: {ext_label}"))
                    .on_hover_text("클릭하여 외부(공인) 접속 주소 복사 (공유기 포트포워딩 필요)")
                    .clicked()
                {
                    if let Some(ext) = &ext_endpoint {
                        ui.output_mut(|o| o.copied_text = ext.clone());
                        self.logs.push(format!("외부 접속 주소 복사: {ext}"));
                    }
                }
                if ui
                    .small_button("🛡 방화벽/포트 열기")
                    .on_hover_text("관리자 권한으로 Windows 방화벽 TCP 포트를 열고 공유기 UPnP 자동 포트포워딩을 시도합니다.")
                    .clicked()
                {
                    let port = self.listen_port;
                    match remotet_net::port_open::open_windows_firewall_uac(port) {
                        Ok(()) => {
                            self.logs.push(format!(
                                "Windows 방화벽 TCP {port} 인바운드 허용 요청됨 (UAC 승인 시 즉시 적용)"
                            ));
                        }
                        Err(e) => {
                            self.logs.push(format!("방화벽 열기 실패: {e}"));
                        }
                    }
                    let status_slot = self.port_open_status.clone();
                    let reg = self.registry.clone();
                    let lan = self.lan_ip.clone();
                    *status_slot.write().expect("port status lock") =
                        Some("UPnP 확인 중...".into());
                    self.rt.spawn(async move {
                        match remotet_net::port_open::try_upnp_port_forward(&lan, port).await {
                            Ok(ext) => {
                                *status_slot.write().expect("port status lock") =
                                    Some(format!("UPnP 성공 ({ext})"));
                                reg.emit_event(format!("공유기 UPnP 포트포워딩 성공: {ext}"));
                            }
                            Err(e) => {
                                *status_slot.write().expect("port status lock") =
                                    Some("방화벽 요청됨 (UPnP 미지원)".into());
                                reg.emit_event(format!(
                                    "공유기 UPnP 자동 등록 실패: {e} (외부 접속 시 공유기 수동 포트포워딩 또는 Tailscale 사용)"
                                ));
                            }
                        }
                    });
                }
                if let Some(st) = self.port_open_status.read().expect("port status lock").as_ref() {
                    ui.small(st);
                }
                ui.separator();

                if ui.button("🔑 새 PC 페어링").clicked() {
                    if self.pairing.current_code().is_none() {
                        let code = self.pairing.issue_code(Duration::from_secs(600));
                        self.logs.push(format!("페어링 코드 발급: {code} (10분 유효)"));
                    }
                    self.show_pairing_window = true;
                }

                if ui.button("📁 파일 전송/업데이트").clicked() {
                    self.show_file_window = !self.show_file_window;
                }

                if !self.open_viewports.is_empty() && ui.button("⊞ 1:1 창 정렬 (Ctrl+M)").clicked() {
                    let cols = if self.open_viewports.len() >= 5 { 3 } else { 2 };
                    self.tile_open_viewports(cols);
                }

                if !offline_devices.is_empty() {
                    ui.colored_label(
                        egui::Color32::from_rgb(255, 100, 100),
                        format!("⚠ 오프라인 {}대", offline_devices.len()),
                    );
                }

                let sim_label = if self.sim_cancel.is_some() {
                    "시뮬레이터 중지"
                } else {
                    "30대 시뮬레이션 시작"
                };
                if ui.button(sim_label).clicked() {
                    self.toggle_simulator(30);
                }

                let pause_label = if self.global_paused {
                    "▶ 전체 수신 재개"
                } else {
                    "⏸ 전체 일시정지 (절전)"
                };
                if ui.button(pause_label).clicked() {
                    self.global_paused = !self.global_paused;
                    let mode = if self.global_paused {
                        StreamMode::Paused
                    } else {
                        StreamMode::GridThumbnail {
                            width: self.config.grid_thumb_width,
                            height: self.config.grid_thumb_height,
                            fps: self.config.grid_fps,
                        }
                    };
                    self.registry.set_all_modes(mode);
                }

                ui.separator();
                ui.label("열:");
                ui.add(egui::Slider::new(&mut self.config.grid_columns, 2..=8));

                ui.label("그리드 FPS:");
                if ui
                    .add(egui::Slider::new(&mut self.config.grid_fps, 1..=30))
                    .changed()
                {
                    self.apply_grid_mode_to_idle_sessions();
                }

                ui.label("1:1 FPS:");
                if ui
                    .add(egui::Slider::new(&mut self.config.active_fps, 5..=60))
                    .changed()
                {
                    let mode = StreamMode::Active1to1 {
                        max_fps: self.config.active_fps,
                        quality: self.config.active_quality,
                    };
                    for &sid in &self.open_viewports {
                        if let Some(h) = self.registry.get(sid) {
                            let _ = h.set_mode(mode);
                        }
                    }
                }

                ui.checkbox(&mut self.config.show_log_panel, "로그");
                if ui.button("설정 저장").clicked() {
                    match self.config_store.save_atomic(&self.config) {
                        Ok(()) => self.logs.push("설정 저장 완료 (백업 로테이션 적용)"),
                        Err(e) => self.logs.push(format!("설정 저장 실패: {e}")),
                    }
                }
            });
        });

        // Bottom status bar + collapsible bounded log viewer
        egui::TopBottomPanel::bottom("bottom_bar").show(ctx, |ui| {
            if self.config.show_log_panel {
                egui::ScrollArea::vertical()
                    .max_height(110.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for line in self.logs.iter() {
                            ui.monospace(line);
                        }
                    });
                ui.separator();
            }
            ui.horizontal(|ui| {
                let total_kbps: f32 = snapshots.iter().map(|(s, _)| s.rx_kbps).sum();
                ui.label(format!("접속 PC: {}대", snapshots.len()));
                ui.separator();
                ui.label(format!("총 수신: {:.1} KB/s", total_kbps));
                ui.separator();
                ui.label(format!("선택됨: {}대", self.selected_sessions.len()));
                ui.separator();
                ui.label(format!("1:1 창: {}개", self.open_viewports.len()));
                ui.separator();
                ui.label(format!("GPU 텍스처 슬롯: {}", self.textures.len()));
                ui.separator();
                ui.strong(format!("RAM (Working Set): {:.1} MiB", self.working_set_mib));
                ui.separator();
                ui.label(format!("로그 버퍼: {}/{}", self.logs.len(), DEFAULT_LOG_RING_CAPACITY));
            });
        });

        // Left sidebar: Group filter + Group control
        egui::SidePanel::left("left_panel")
            .default_width(210.0)
            .show(ctx, |ui| {
                ui.heading("그룹");
                let mut group_to_delete: Option<String> = None;
                for grp in &self.config.groups.clone() {
                    let count = if grp == "전체" {
                        snapshots.len()
                    } else {
                        snapshots
                            .iter()
                            .filter(|(s, _)| s.group_name == *grp)
                            .count()
                    };
                    let selected = self.selected_group == *grp;
                    let resp = ui.selectable_label(selected, format!("{grp} ({count})"));
                    if resp.clicked() {
                        self.selected_group = grp.clone();
                    }
                    if grp != "전체" && grp != "기본" {
                        resp.context_menu(|ui| {
                            if ui.button("🗑 그룹 삭제 (기본으로 이동)").clicked() {
                                group_to_delete = Some(grp.clone());
                                ui.close_menu();
                            }
                        });
                    }
                }
                if let Some(del_grp) = group_to_delete {
                    self.config.groups.retain(|g| g != &del_grp);
                    self.devices.reassign_group(&del_grp, "기본");
                    self.registry.reassign_session_group(&del_grp, "기본");
                    if self.selected_group == del_grp {
                        self.selected_group = "전체".into();
                    }
                    let _ = self.config_store.save_atomic(&self.config);
                    self.logs.push(format!("그룹 삭제: {del_grp} -> 기본으로 이동"));
                }
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_group_input)
                            .hint_text("새 그룹명...")
                            .desired_width(120.0),
                    );
                    if ui.small_button("+ 추가").clicked() {
                        let name = self.new_group_input.trim().to_string();
                        if !name.is_empty() && !self.config.groups.contains(&name) {
                            self.config.groups.push(name.clone());
                            let _ = self.config_store.save_atomic(&self.config);
                            self.logs.push(format!("그룹 추가: {name}"));
                            self.new_group_input.clear();
                        }
                    }
                });

                ui.separator();
                ui.heading("그룹 제어");
                ui.horizontal(|ui| {
                    if ui.button("전체 선택").clicked() {
                        for (s, _) in &snapshots {
                            if self.selected_group == "전체" || s.group_name == self.selected_group {
                                self.selected_sessions.insert(s.session_id);
                            }
                        }
                    }
                    if ui.button("해제").clicked() {
                        self.selected_sessions.clear();
                    }
                });

                ui.checkbox(&mut self.config.group_random_delay_enabled, "랜덤 지연 적용");
                if self.config.group_random_delay_enabled {
                    ui.add(
                        egui::Slider::new(&mut self.config.group_random_delay_max_ms, 100..=3000)
                            .suffix(" ms"),
                    );
                }

                ui.label("실행 명령:");
                ui.text_edit_singleline(&mut self.group_cmd_path);
                if ui.button("선택 PC 일괄 실행").clicked() && !self.selected_sessions.is_empty() {
                    let ids: Vec<u64> = self.selected_sessions.iter().copied().collect();
                    let seq = self.cmd_seq.fetch_add(1, Ordering::Relaxed);
                    let delay = if self.config.group_random_delay_enabled {
                        Some(self.config.group_random_delay_max_ms)
                    } else {
                        None
                    };
                    let reg = self.registry.clone();
                    let path = self.group_cmd_path.clone();
                    self.rt.spawn(async move {
                        reg.broadcast_group_action(
                            ids,
                            GroupAction::RunCommand {
                                seq,
                                path,
                                args: vec![],
                            },
                            delay,
                        );
                    });
                    self.logs.push(format!(
                        "그룹 명령 전송 (seq={seq}, 대상 {}대)",
                        self.selected_sessions.len()
                    ));
                }

                ui.separator();
                ui.heading(format!(
                    "등록된 PC ({}, 오프라인 {})",
                    paired_devices.len(),
                    offline_devices.len()
                ));
                ui.small("우클릭: 그룹 변경 / 차단 / 삭제");
                let assignable_groups: Vec<String> = self
                    .config
                    .groups
                    .iter()
                    .filter(|g| g.as_str() != "전체")
                    .cloned()
                    .collect();
                egui::ScrollArea::vertical()
                    .id_salt("paired_devices_scroll")
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for dev in &paired_devices {
                            let is_online = online_device_ids.contains(&dev.device_id);
                            let (status, color) = if dev.revoked {
                                ("🚫", egui::Color32::GRAY)
                            } else if is_online {
                                ("🟢", egui::Color32::from_rgb(110, 230, 130))
                            } else {
                                ("🔴", egui::Color32::from_rgb(255, 105, 105))
                            };
                            let label = egui::RichText::new(format!(
                                "{status} {} [{}]",
                                dev.display_name, dev.group_name
                            ))
                            .color(color);
                            let resp = ui.add(
                                egui::Label::new(label).sense(egui::Sense::click()),
                            );
                            resp.context_menu(|ui| {
                                ui.menu_button("📁 그룹 변경", |ui| {
                                    for g in &assignable_groups {
                                        let is_cur = dev.group_name == *g;
                                        if ui.selectable_label(is_cur, g).clicked() {
                                            self.devices.set_group(&dev.device_id, g.clone());
                                            self.registry.set_device_group(&dev.device_id, g);
                                            self.logs.push(format!(
                                                "그룹 변경: {} -> {}",
                                                dev.display_name, g
                                            ));
                                            ui.close_menu();
                                        }
                                    }
                                });
                                ui.separator();
                                let toggle_text = if dev.revoked {
                                    "✅ 차단 해제 (허용)"
                                } else {
                                    "🚫 차단"
                                };
                                if ui.button(toggle_text).clicked() {
                                    let next = !dev.revoked;
                                    self.devices.set_revoked(&dev.device_id, next);
                                    if next {
                                        let dropped =
                                            self.registry.disconnect_device(&dev.device_id);
                                        self.logs.push(format!(
                                            "기기 차단: {} (활성 세션 {}건 종료)",
                                            dev.display_name, dropped
                                        ));
                                    } else {
                                        self.logs.push(format!(
                                            "기기 차단 해제: {}",
                                            dev.display_name
                                        ));
                                    }
                                    ui.close_menu();
                                }
                                if ui.button("🗑 삭제").clicked() {
                                    self.devices.remove_device(&dev.device_id);
                                    self.registry.disconnect_device(&dev.device_id);
                                    self.logs
                                        .push(format!("기기 삭제: {}", dev.display_name));
                                    ui.close_menu();
                                }
                            });
                        }
                    });
            });

        // Central panel: GPU texture grid
        let mut to_open: Option<u64> = None;
        egui::CentralPanel::default().show(ctx, |ui| {
            let filtered: Vec<_> = snapshots
                .iter()
                .filter(|(s, _)| {
                    self.selected_group == "전체" || s.group_name == self.selected_group
                })
                .collect();

            if filtered.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.label("접속된 PC가 없습니다. 상단 '30대 시뮬레이션 시작'을 눌러 테스트할 수 있습니다.");
                });
                return;
            }

            let max_cols = self.config.grid_columns.max(1);
            let avail_w = ui.available_width();
            let spacing = 8.0_f32;
            let min_tile_w = 180.0_f32;
            // Responsive wrap: automatically reduce column count when window narrows so tiles never clip.
            let fit_cols = ((avail_w - spacing) / (min_tile_w + spacing))
                .floor()
                .max(1.0) as usize;
            let cols = max_cols.min(fit_cols);
            let tile_w =
                ((avail_w - spacing * (cols as f32 + 1.0)) / cols as f32).max(120.0);
            let tile_h = tile_w * 9.0 / 16.0;

            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                egui::Grid::new("pc_monitor_grid")
                    .spacing([spacing, spacing])
                    .show(ui, |ui| {
                        for (i, (snap, _)) in filtered.iter().enumerate() {
                            let is_sel = self.selected_sessions.contains(&snap.session_id);

                            let frame_stroke = if is_sel {
                                egui::Stroke::new(2.0_f32, egui::Color32::from_rgb(66, 165, 245))
                            } else {
                                egui::Stroke::new(1.0_f32, egui::Color32::from_gray(65))
                            };

                            egui::Frame::none()
                                .fill(egui::Color32::from_gray(28))
                                .stroke(frame_stroke)
                                .rounding(4.0)
                                .inner_margin(4.0)
                                .show(ui, |ui| {
                                    ui.set_width(tile_w);
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            let mut checked = is_sel;
                                            if ui.checkbox(&mut checked, "").changed() {
                                                if checked {
                                                    self.selected_sessions.insert(snap.session_id);
                                                } else {
                                                    self.selected_sessions.remove(&snap.session_id);
                                                }
                                            }
                                            ui.strong(&snap.display_name);
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    ui.small(format!(
                                                        "CPU {}% | {}ms | {:.0}KB/s",
                                                        snap.cpu_percent, snap.rtt_ms, snap.rx_kbps
                                                    ));
                                                },
                                            );
                                        });

                                        if let Some(slot) = self.textures.get(&snap.session_id) {
                                            let resp = ui.add(
                                                egui::Image::new((
                                                    slot.handle.id(),
                                                    egui::vec2(tile_w - 8.0, tile_h),
                                                ))
                                                .sense(egui::Sense::click()),
                                            );
                                            if resp.double_clicked() {
                                                to_open = Some(snap.session_id);
                                            } else if resp.clicked() {
                                                if is_sel {
                                                    self.selected_sessions.remove(&snap.session_id);
                                                } else {
                                                    self.selected_sessions.insert(snap.session_id);
                                                }
                                            }
                                        } else {
                                            ui.allocate_space(egui::vec2(tile_w - 8.0, tile_h));
                                        }
                                    });
                                });

                            if (i + 1) % cols == 0 {
                                ui.end_row();
                            }
                        }
                    });
            });
        });

        if let Some(id) = to_open {
            self.open_1to1(id);
        }

        if self.show_pairing_window {
            let mut open = self.show_pairing_window;
            egui::Window::new("🔑 새 PC 페어링 (1회 코드)")
                .open(&mut open)
                .resizable(false)
                .show(ctx, |ui| {
                    if let Some((code, rem_secs)) = self.pairing.current_code() {
                        ui.label("클라이언트 최초 실행 시 아래 6자리 코드를 입력하세요:");
                        ui.add_space(6.0);
                        ui.heading(
                            egui::RichText::new(&code)
                                .size(28.0)
                                .strong()
                                .color(egui::Color32::from_rgb(100, 210, 255)),
                        );
                        ui.label(format!("남은 시간: {:02}:{:02}", rem_secs / 60, rem_secs % 60));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label(format!("내부(LAN) 주소: {lan_endpoint}"));
                            if ui.small_button("복사").clicked() {
                                ui.output_mut(|o| o.copied_text = lan_endpoint.clone());
                            }
                        });
                        if let Some(ext) = &ext_endpoint {
                            ui.horizontal(|ui| {
                                ui.label(format!("외부(공인) 주소: {ext}"));
                                if ui.small_button("복사").clicked() {
                                    ui.output_mut(|o| o.copied_text = ext.clone());
                                }
                            });
                        }
                        let cmd = format!(
                            "remotet-client.exe --manager {lan_endpoint} --pair {code}"
                        );
                        ui.monospace(&cmd);
                        ui.horizontal(|ui| {
                            if ui.button("명령어 복사").clicked() {
                                ui.output_mut(|o| o.copied_text = cmd.clone());
                            }
                            if ui.button("코드 재발급").clicked() {
                                let next = self.pairing.issue_code(Duration::from_secs(600));
                                self.logs.push(format!("페어링 코드 재발급: {next}"));
                            }
                            if ui.button("코드 폐기").clicked() {
                                self.pairing.revoke_code();
                                self.logs.push("페어링 코드 폐기됨");
                            }
                        });
                    } else {
                        ui.label("활성화된 페어링 코드가 없습니다.");
                        if ui.button("새 코드 발급 (10분 유효)").clicked() {
                            let code = self.pairing.issue_code(Duration::from_secs(600));
                            self.logs.push(format!("페어링 코드 발급: {code} (10분 유효)"));
                        }
                    }
                    ui.separator();
                    ui.small(format!("서버 TLS 지문: {}...", &self.cert_fp[..24]));
                });
            self.show_pairing_window = open;
        }

        if self.show_file_window {
            let mut open = self.show_file_window;
            egui::Window::new("📁 파일 전송 / 업데이트")
                .open(&mut open)
                .default_width(470.0)
                .resizable(false)
                .show(ctx, |ui| {
                    // Clean 3-tab bar
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.file_tab, FileTab::Send, "📤 파일 보내기");
                        ui.selectable_value(&mut self.file_tab, FileTab::Receive, "📥 파일 받기");
                        ui.selectable_value(
                            &mut self.file_tab,
                            FileTab::Update,
                            "🔄 클라이언트 업데이트",
                        );
                    });
                    ui.separator();

                    let target_count = self.selected_sessions.len();

                    match self.file_tab {
                        FileTab::Send => {
                            ui.small("파일을 이 창에 끌어다 놓거나 아래 버튼으로 선택하세요.");
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if ui.button("📂 파일 선택...").clicked() {
                                    if let Some(p) = file_dialog::pick_local_file(false) {
                                        self.push_local_path = p.to_string_lossy().to_string();
                                    }
                                }
                                let display_name = PathBuf::from(&self.push_local_path)
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("선택된 파일 없음")
                                    .to_string();
                                ui.strong(display_name);
                            });
                            ui.small("저장 위치: 클라이언트 PC 바탕화면\\다운로드");
                            ui.add_space(6.0);
                            ui.checkbox(&mut self.push_run_after, "전송 완료 후 바로 실행");
                            ui.add_space(6.0);

                            let can_send = !self.push_local_path.trim().is_empty() && target_count > 0;
                            let btn_text = if target_count == 0 {
                                "그리드에서 보낼 PC를 먼저 선택하세요".to_string()
                            } else {
                                format!("📤 선택된 PC {target_count}대에 파일 보내기")
                            };
                            if ui
                                .add_enabled(
                                    can_send,
                                    egui::Button::new(egui::RichText::new(btn_text).strong())
                                        .min_size(egui::vec2(ui.available_width(), 32.0)),
                                )
                                .clicked()
                            {
                                let ids: Vec<u64> =
                                    self.selected_sessions.iter().copied().collect();
                                let local = PathBuf::from(self.push_local_path.trim());
                                let run_after = self.push_run_after;
                                let reg = self.registry.clone();
                                self.rt.spawn(async move {
                                    reg.push_file_to_sessions(
                                        ids,
                                        local,
                                        String::new(),
                                        run_after,
                                        false,
                                    );
                                });
                            }
                        }
                        FileTab::Receive => {
                            let cur_target = self
                                .pull_target_session
                                .filter(|id| active_ids.contains(id))
                                .or_else(|| self.selected_sessions.iter().next().copied())
                                .or_else(|| snapshots.first().map(|(s, _)| s.session_id));
                            self.pull_target_session = cur_target;

                            ui.horizontal(|ui| {
                                ui.label("대상 PC:");
                                egui::ComboBox::from_id_salt("pull_target_combo")
                                    .selected_text(
                                        cur_target
                                            .and_then(|id| {
                                                snapshots
                                                    .iter()
                                                    .find(|(s, _)| s.session_id == id)
                                                    .map(|(s, _)| s.display_name.clone())
                                            })
                                            .unwrap_or_else(|| "접속된 PC 없음".into()),
                                    )
                                    .show_ui(ui, |ui| {
                                        for (s, _) in &snapshots {
                                            ui.selectable_value(
                                                &mut self.pull_target_session,
                                                Some(s.session_id),
                                                &s.display_name,
                                            );
                                        }
                                    });
                                if ui.button("📂 바탕화면\\다운로드 보기").clicked() {
                                    if let Some(sid) = self.pull_target_session {
                                        self.pull_remote_dir.clear();
                                        let reg = self.registry.clone();
                                        self.rt.spawn(async move {
                                            reg.request_list_dir(sid, String::new());
                                        });
                                    }
                                }
                            });

                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.pull_remote_dir)
                                        .hint_text("다른 폴더 경로 (비우면 바탕화면\\다운로드)")
                                        .desired_width(340.0),
                                );
                                if ui.button("열기").clicked() {
                                    if let Some(sid) = self.pull_target_session {
                                        let reg = self.registry.clone();
                                        let p = self.pull_remote_dir.clone();
                                        self.rt.spawn(async move {
                                            reg.request_list_dir(sid, p);
                                        });
                                    }
                                }
                            });

                            if let Some(listing) = self.registry.latest_dir() {
                                if let Some(err) = &listing.error {
                                    ui.colored_label(
                                        egui::Color32::LIGHT_RED,
                                        format!("폴더 열기 오류: {err}"),
                                    );
                                } else {
                                    ui.small(format!("현재 위치: {}", listing.path));
                                    egui::ScrollArea::vertical()
                                        .id_salt("remote_dir_scroll")
                                        .max_height(150.0)
                                        .show(ui, |ui| {
                                            if listing.entries.is_empty() {
                                                ui.small("(폴더가 비어 있습니다)");
                                            }
                                            for entry in &listing.entries {
                                                ui.horizontal(|ui| {
                                                    if entry.is_dir {
                                                        if ui
                                                            .small_button(format!(
                                                                "📁 {}",
                                                                entry.name
                                                            ))
                                                            .clicked()
                                                        {
                                                            let next = PathBuf::from(&listing.path)
                                                                .join(&entry.name)
                                                                .to_string_lossy()
                                                                .to_string();
                                                            self.pull_remote_dir = next.clone();
                                                            let reg = self.registry.clone();
                                                            let sid = listing.session_id;
                                                            self.rt.spawn(async move {
                                                                reg.request_list_dir(sid, next);
                                                            });
                                                        }
                                                    } else {
                                                        ui.label(format!(
                                                            "📄 {} ({:.1} KB)",
                                                            entry.name,
                                                            entry.size_bytes as f64 / 1024.0
                                                        ));
                                                        ui.with_layout(
                                                            egui::Layout::right_to_left(
                                                                egui::Align::Center,
                                                            ),
                                                            |ui| {
                                                                if ui
                                                                    .small_button("⬇ 받기")
                                                                    .clicked()
                                                                {
                                                                    let full =
                                                                        PathBuf::from(&listing.path)
                                                                            .join(&entry.name)
                                                                            .to_string_lossy()
                                                                            .to_string();
                                                                    let reg = self.registry.clone();
                                                                    let sid = listing.session_id;
                                                                    self.rt.spawn(async move {
                                                                        reg.request_pull_file(
                                                                            sid, full,
                                                                        );
                                                                    });
                                                                }
                                                            },
                                                        );
                                                    }
                                                });
                                            }
                                        });
                                }
                            }
                            ui.add_space(4.0);
                            if ui.small_button("📂 받은 파일 폴더 열기").clicked() {
                                let rx_dir = self.registry.receive_root();
                                let _ = std::fs::create_dir_all(&rx_dir);
                                let _ = std::process::Command::new("explorer.exe")
                                    .arg(rx_dir)
                                    .spawn();
                            }
                        }
                        FileTab::Update => {
                            ui.small(
                                "선택한 PC의 remotet-client.exe를 교체 후 자동 재실행합니다.\n최초 페어링·연결 정보(client_config.json)는 그대로 유지됩니다.",
                            );
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if ui.button("📂 업데이트 exe 선택...").clicked() {
                                    if let Some(p) = file_dialog::pick_local_file(true) {
                                        self.update_exe_path = p.to_string_lossy().to_string();
                                    }
                                }
                                let exe_name = PathBuf::from(&self.update_exe_path)
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("선택된 exe 없음")
                                    .to_string();
                                ui.strong(exe_name);
                            });
                            ui.add_space(8.0);
                            let can_update =
                                !self.update_exe_path.trim().is_empty() && target_count > 0;
                            let btn_text = if target_count == 0 {
                                "그리드에서 업데이트할 PC를 먼저 선택하세요".to_string()
                            } else {
                                format!("🔄 선택된 PC {target_count}대 원격 자동 업데이트")
                            };
                            if ui
                                .add_enabled(
                                    can_update,
                                    egui::Button::new(egui::RichText::new(btn_text).strong())
                                        .min_size(egui::vec2(ui.available_width(), 32.0)),
                                )
                                .clicked()
                            {
                                let local = PathBuf::from(self.update_exe_path.trim());
                                let is_exe = local
                                    .extension()
                                    .and_then(|s| s.to_str())
                                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
                                if !is_exe || !local.exists() {
                                    self.logs.push(format!(
                                        "원격 업데이트 취소: 유효한 .exe 파일이 아닙니다 ({})",
                                        local.display()
                                    ));
                                } else {
                                    let ids: Vec<u64> =
                                        self.selected_sessions.iter().copied().collect();
                                    let reg = self.registry.clone();
                                    self.rt.spawn(async move {
                                        reg.push_file_to_sessions(
                                            ids,
                                            local,
                                            String::new(),
                                            false,
                                            true,
                                        );
                                    });
                                }
                            }
                        }
                    }

                    // Compact progress section (only shown when transfers exist)
                    let transfers = self.registry.list_transfers();
                    if !transfers.is_empty() {
                        ui.separator();
                        ui.small("전송 현황");
                        egui::ScrollArea::vertical()
                            .id_salt("transfers_scroll")
                            .max_height(100.0)
                            .show(ui, |ui| {
                                for t in transfers.iter().rev().take(6) {
                                    let dir_tag = if t.is_upload { "📤" } else { "📥" };
                                    let frac = if t.total_bytes > 0 {
                                        (t.bytes_done as f32 / t.total_bytes as f32).clamp(0.0, 1.0)
                                    } else {
                                        0.0
                                    };
                                    ui.label(format!(
                                        "{dir_tag} [{}] {} — {}",
                                        t.display_name, t.file_name, t.status
                                    ));
                                    ui.add(egui::ProgressBar::new(frac).text(format!(
                                        "{:.1} / {:.1} KB",
                                        t.bytes_done as f64 / 1024.0,
                                        t.total_bytes as f64 / 1024.0
                                    )));
                                }
                            });
                    }
                });
            self.show_file_window = open;
        }

        // Independent 1:1 Control Viewports (multi-window with keyboard, clipboard & multi-control)
        let open_ids: Vec<u64> = self.open_viewports.iter().copied().collect();
        let mut to_close: Vec<u64> = Vec::new();
        let mut pending_inputs: Vec<(u64, InputEvent)> = Vec::new();
        for sid in open_ids {
            let Some(handle) = self.registry.get(sid) else {
                to_close.push(sid);
                continue;
            };
            let snap = handle.snapshot();
            let tex_id = self.textures.get(&sid).map(|s| s.handle.id());
            let vp_id = egui::ViewportId::from_hash_of(format!("control_1to1_{sid}"));
            let title = format!("1:1 제어 - {} ({})", snap.display_name, snap.peer_addr);
            let tile_rect = self.pending_tile_rects.remove(&sid);
            let mut mirror_flag = self.multi_control_mirror;
            let mut clip_draft = self.clipboard_draft.clone();
            let selected_count = self.selected_sessions.len();

            ctx.show_viewport_immediate(
                vp_id,
                egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([960.0, 580.0]),
                |vctx, _class| {
                    if let Some((pos, size)) = tile_rect {
                        vctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(pos));
                        vctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
                    }
                    if vctx.input(|i| i.viewport().close_requested()) {
                        to_close.push(sid);
                    }
                    egui::CentralPanel::default().show(vctx, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(format!(
                                "세션 #{} | {}x{} | 프레임: {}",
                                snap.session_id,
                                snap.screen_width,
                                snap.screen_height,
                                snap.frames_received
                            ));
                            ui.separator();
                            ui.checkbox(
                                &mut mirror_flag,
                                format!("멀티 컨트롤 미러링 (+{}대)", selected_count),
                            );
                            ui.separator();
                            ui.add(
                                egui::TextEdit::singleline(&mut clip_draft)
                                    .hint_text("클립보드 텍스트 입력...")
                                    .desired_width(160.0),
                            );
                            if ui.button("📋 클립보드 전송").clicked() && !clip_draft.is_empty() {
                                pending_inputs
                                    .push((sid, InputEvent::ClipboardText(clip_draft.clone())));
                            }
                        });
                        ui.separator();

                        // Capture keyboard & paste events when text input is not focused
                        let wants_kb = vctx.wants_keyboard_input();
                        if !wants_kb {
                            vctx.input(|i| {
                                for ev in &i.events {
                                    match ev {
                                        egui::Event::Key { key, pressed, .. } => {
                                            if let Some(vk) = keymap::egui_key_to_vk(*key) {
                                                pending_inputs.push((
                                                    sid,
                                                    InputEvent::Key {
                                                        vk_code: vk,
                                                        pressed: *pressed,
                                                    },
                                                ));
                                            }
                                        }
                                        egui::Event::Paste(text) if !text.is_empty() => {
                                            pending_inputs.push((
                                                sid,
                                                InputEvent::ClipboardText(text.clone()),
                                            ));
                                        }
                                        _ => {}
                                    }
                                }
                            });
                        }

                        if let Some(tid) = tex_id {
                            let avail = ui.available_size();
                            let aspect = if snap.screen_height > 0 {
                                snap.screen_width as f32 / snap.screen_height as f32
                            } else {
                                16.0 / 9.0
                            };
                            let fit_size = if avail.x / avail.y.max(1.0) > aspect {
                                egui::vec2(avail.y * aspect, avail.y)
                            } else {
                                egui::vec2(avail.x, avail.x / aspect)
                            };
                            let resp = ui
                                .centered_and_justified(|ui| {
                                    ui.add(
                                        egui::Image::new((tid, fit_size))
                                            .sense(egui::Sense::click_and_drag()),
                                    )
                                })
                                .inner;
                            if let Some(pos) = resp.hover_pos() {
                                let nx = (((pos.x - resp.rect.left()) / resp.rect.width().max(1.0))
                                    .clamp(0.0, 1.0)
                                    * 65535.0) as u16;
                                let ny = (((pos.y - resp.rect.top()) / resp.rect.height().max(1.0))
                                    .clamp(0.0, 1.0)
                                    * 65535.0) as u16;
                                if resp.drag_started() || resp.dragged() {
                                    pending_inputs.push((
                                        sid,
                                        InputEvent::MouseMove {
                                            norm_x: nx,
                                            norm_y: ny,
                                        },
                                    ));
                                }
                                let (l_down, l_up, r_down, r_up, m_down, m_up) = vctx.input(|i| {
                                    (
                                        i.pointer.button_pressed(egui::PointerButton::Primary),
                                        i.pointer.button_released(egui::PointerButton::Primary),
                                        i.pointer.button_pressed(egui::PointerButton::Secondary),
                                        i.pointer.button_released(egui::PointerButton::Secondary),
                                        i.pointer.button_pressed(egui::PointerButton::Middle),
                                        i.pointer.button_released(egui::PointerButton::Middle),
                                    )
                                });
                                if l_down || l_up || r_down || r_up || m_down || m_up {
                                    pending_inputs.push((
                                        sid,
                                        InputEvent::MouseMove {
                                            norm_x: nx,
                                            norm_y: ny,
                                        },
                                    ));
                                }
                                if l_down {
                                    pending_inputs.push((sid, InputEvent::MouseButton { button: 0, pressed: true }));
                                }
                                if l_up {
                                    pending_inputs.push((sid, InputEvent::MouseButton { button: 0, pressed: false }));
                                }
                                if r_down {
                                    pending_inputs.push((sid, InputEvent::MouseButton { button: 1, pressed: true }));
                                }
                                if r_up {
                                    pending_inputs.push((sid, InputEvent::MouseButton { button: 1, pressed: false }));
                                }
                                if m_down {
                                    pending_inputs.push((sid, InputEvent::MouseButton { button: 2, pressed: true }));
                                }
                                if m_up {
                                    pending_inputs.push((sid, InputEvent::MouseButton { button: 2, pressed: false }));
                                }
                                let scroll_y = vctx.input(|i| i.smooth_scroll_delta.y);
                                if scroll_y.abs() > 0.5 {
                                    pending_inputs.push((
                                        sid,
                                        InputEvent::MouseWheel {
                                            delta_y: (scroll_y * 3.0) as i16,
                                        },
                                    ));
                                }
                            }
                        } else {
                            ui.centered_and_justified(|ui| ui.label("영상 수신 대기 중..."));
                        }
                    });
                },
            );
            self.multi_control_mirror = mirror_flag;
            self.clipboard_draft = clip_draft;
        }
        for (sid, ev) in pending_inputs {
            self.dispatch_input_event(sid, ev);
        }
        for sid in to_close {
            self.close_1to1(sid);
        }

        // Adaptive repaint rate for minimal 24/7 CPU/GPU usage:
        // - Active 1:1 window open: match active_fps
        // - Paused or no connections: 1 FPS (nearly 0% CPU)
        // - Grid-only monitoring: 2x grid_fps (e.g. 500ms at 1 FPS)
        // Note: egui still repaints immediately on any mouse/keyboard interaction.
        let repaint_ms = if !self.open_viewports.is_empty() {
            (1000 / self.config.active_fps.max(1) as u64).max(16)
        } else if self.global_paused || snapshots.is_empty() {
            1000
        } else {
            (1000 / (self.config.grid_fps.max(1) as u64 * 2)).clamp(33, 500)
        };
        ctx.request_repaint_after(Duration::from_millis(repaint_ms));
    }
}

/// Load Windows Malgun Gothic font so Korean labels render cleanly in egui.
fn setup_korean_font_fallback(ctx: &egui::Context) {
    let font_path = r"C:\Windows\Fonts\malgun.ttf";
    if let Ok(bytes) = std::fs::read(font_path) {
        let mut fonts = egui::FontDefinitions::default();
        fonts
            .font_data
            .insert("malgun".to_owned(), egui::FontData::from_owned(bytes));
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .insert(0, "malgun".to_owned());
        fonts
            .families
            .entry(egui::FontFamily::Monospace)
            .or_default()
            .push("malgun".to_owned());
        ctx.set_fonts(fonts);
    }
}

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .init();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("RemoteT Rust Manager (egui)")
            .with_inner_size([1280.0, 800.0]),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };

    eframe::run_native(
        "RemoteT Rust Manager",
        options,
        Box::new(|cc| Ok(Box::new(RemoteTMgrApp::new(cc)))),
    )
}
