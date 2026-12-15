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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Use mimalloc globally for low fragmentation and fast OS page return during 24/7 uptime.
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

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
    show_pairing_window: bool,
    server_cancel: CancellationToken,
    sim_cancel: Option<CancellationToken>,

    config_store: ConfigStore,
    config: ManagerConfig,
    logs: LogRingBuffer,
    event_rx: mpsc::Receiver<String>,

    selected_group: String,
    selected_sessions: BTreeSet<u64>,
    open_viewports: BTreeSet<u64>,
    textures: BTreeMap<u64, TextureSlot>,

    group_cmd_path: String,
    cmd_seq: AtomicU64,
    global_paused: bool,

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

        let config_dir = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join("config");
        let config_store = ConfigStore::new(&config_dir);
        let (config, recovery_notice) = config_store.load_or_recover();

        let (event_tx, event_rx) = mpsc::channel::<String>(512);
        let mut logs = LogRingBuffer::new(DEFAULT_LOG_RING_CAPACITY);
        if let Some(msg) = recovery_notice {
            logs.push(msg);
        }

        let (tls_acceptor, cert_fp) = remotet_net::tls::load_or_generate_server_tls(&config_dir)
            .expect("TLS certificate initialization failed");
        logs.push(format!("TLS 1.3 활성 | 지문: {}...", &cert_fp[..16]));

        let devices = DeviceRegistryStore::load_or_create(&config_dir);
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

        Self {
            rt,
            registry,
            devices,
            pairing,
            internal_sim_token,
            cert_fp,
            show_pairing_window: false,
            server_cancel,
            sim_cancel: None,
            config_store,
            config,
            logs,
            event_rx,
            selected_group: "전체".to_string(),
            selected_sessions: BTreeSet::new(),
            open_viewports: BTreeSet::new(),
            textures: BTreeMap::new(),
            group_cmd_path: "notepad.exe".to_string(),
            cmd_seq: AtomicU64::new(1),
            global_paused: false,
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

        let handles = self.registry.list_handles();
        let snapshots: Vec<(remotet_net::SessionSnapshot, Arc<remotet_net::SessionHandle>)> =
            handles.into_iter().map(|h| (h.snapshot(), h)).collect();
        let active_ids: BTreeSet<u64> = snapshots.iter().map(|(s, _)| s.session_id).collect();
        self.prune_stale_textures(&active_ids);

        // Update GPU textures only for sessions that have a newer frame.
        for (snap, h) in &snapshots {
            if let Some(frame) = h.latest_frame() {
                self.update_texture_slot(ctx, snap.session_id, &frame);
            }
        }

        // Top toolbar
        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading("RemoteT Rust Manager");
                ui.separator();

                if ui.button("🔑 새 PC 페어링").clicked() {
                    if self.pairing.current_code().is_none() {
                        let code = self.pairing.issue_code(Duration::from_secs(600));
                        self.logs.push(format!("페어링 코드 발급: {code} (10분 유효)"));
                    }
                    self.show_pairing_window = true;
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
                ui.label(format!("접속 PC: {}대", snapshots.len()));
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
                    if ui
                        .selectable_label(selected, format!("{grp} ({count})"))
                        .clicked()
                    {
                        self.selected_group = grp.clone();
                    }
                }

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
                let paired = self.devices.list_devices();
                ui.heading(format!("등록된 PC ({})", paired.len()));
                egui::ScrollArea::vertical()
                    .id_salt("paired_devices_scroll")
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for dev in paired {
                            ui.horizontal(|ui| {
                                let status = if dev.revoked { "🚫" } else { "✅" };
                                ui.label(format!("{status} {}", dev.display_name));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("삭제").clicked() {
                                            self.devices.remove_device(&dev.device_id);
                                            self.registry.disconnect_device(&dev.device_id);
                                            self.logs
                                                .push(format!("기기 삭제: {}", dev.display_name));
                                        }
                                        let btn = if dev.revoked { "허용" } else { "차단" };
                                        if ui.small_button(btn).clicked() {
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
                                        }
                                    },
                                );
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

            let cols = self.config.grid_columns.max(1);
            let avail_w = ui.available_width();
            let spacing = 8.0;
            let tile_w = ((avail_w - spacing * (cols as f32 + 1.0)) / cols as f32).max(140.0);
            let tile_h = tile_w * 9.0 / 16.0;

            egui::ScrollArea::vertical().show(ui, |ui| {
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
                                                        "CPU {}% | {}MB",
                                                        snap.cpu_percent, snap.mem_mb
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
                        let cmd = format!(
                            "remotet-client.exe --manager {} --pair {}",
                            self.config.listen_addr.replace("0.0.0.0", "<매니저IP>"),
                            code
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

        // Independent 1:1 Control Viewports (multi-window)
        let open_ids: Vec<u64> = self.open_viewports.iter().copied().collect();
        let mut to_close: Vec<u64> = Vec::new();
        for sid in open_ids {
            let Some(handle) = self.registry.get(sid) else {
                to_close.push(sid);
                continue;
            };
            let snap = handle.snapshot();
            let tex_id = self.textures.get(&sid).map(|s| s.handle.id());
            let vp_id = egui::ViewportId::from_hash_of(format!("control_1to1_{sid}"));
            let title = format!("1:1 제어 - {} ({})", snap.display_name, snap.peer_addr);
            let reg = self.registry.clone();

            ctx.show_viewport_immediate(
                vp_id,
                egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([960.0, 580.0]),
                |vctx, _class| {
                    if vctx.input(|i| i.viewport().close_requested()) {
                        to_close.push(sid);
                    }
                    egui::CentralPanel::default().show(vctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(format!(
                                "세션 #{} | {}x{} | 프레임: {}",
                                snap.session_id,
                                snap.screen_width,
                                snap.screen_height,
                                snap.frames_received
                            ));
                        });
                        ui.separator();
                        if let Some(tid) = tex_id {
                            let avail = ui.available_size();
                            let resp = ui.add(
                                egui::Image::new((tid, avail)).sense(egui::Sense::click_and_drag()),
                            );
                            if let Some(pos) = resp.hover_pos() {
                                let nx = (((pos.x - resp.rect.left()) / resp.rect.width().max(1.0))
                                    .clamp(0.0, 1.0)
                                    * 65535.0) as u16;
                                let ny = (((pos.y - resp.rect.top()) / resp.rect.height().max(1.0))
                                    .clamp(0.0, 1.0)
                                    * 65535.0) as u16;
                                if resp.clicked() || resp.secondary_clicked() {
                                    let btn = if resp.secondary_clicked() { 1 } else { 0 };
                                    let _ = reg.send_input(
                                        sid,
                                        InputEvent::MouseMove {
                                            norm_x: nx,
                                            norm_y: ny,
                                        },
                                    );
                                    let _ = reg.send_input(
                                        sid,
                                        InputEvent::MouseButton {
                                            button: btn,
                                            pressed: true,
                                        },
                                    );
                                    let _ = reg.send_input(
                                        sid,
                                        InputEvent::MouseButton {
                                            button: btn,
                                            pressed: false,
                                        },
                                    );
                                }
                                let scroll_y = vctx.input(|i| i.smooth_scroll_delta.y);
                                if scroll_y.abs() > 0.5 {
                                    let _ = reg.send_input(
                                        sid,
                                        InputEvent::MouseWheel {
                                            delta_y: (scroll_y * 3.0) as i16,
                                        },
                                    );
                                }
                            }
                        } else {
                            ui.centered_and_justified(|ui| ui.label("영상 수신 대기 중..."));
                        }
                    });
                },
            );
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
