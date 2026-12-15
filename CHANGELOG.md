# Changelog

All notable changes to **RemoteT Rust (`remotet-rs`)** are documented in this file.

## [0.1.0] - 2026-12-15

### Added — Core Architecture & Multi-PC Manager
- **Cargo Workspace (5 Crates)**: `remotet-proto`, `remotet-storage`, `remotet-net`, `remotet-mgr`, `remotet-client`.
- **Native Rust GUI (`egui` + `Glow` OpenGL + `mimalloc`)**:
  - 2~8열 가변 그리드 모니터링 (고정 슬롯 GPU 텍스처 덮어쓰기, 30대 가상 클라이언트 시뮬레이터 내장).
  - 독립 1:1 제어 멀티 뷰포트 창 (좌/우클릭, 휠, Windows VK 키보드 전체 매핑, 클립보드 동기화).
  - **`Ctrl+M` 1:1 다중 창 자동 타일링** 및 **멀티 컨트롤 입력 미러링** (랜덤 지연 연동).
  - **최소화 자동 절전(`Paused`)** 및 **오프라인 PC 알림** (`⚠ 오프라인 N대` 배지 + 좌측 상태 표시).
  - **Atomic 설정 저장** + 최근 5개 자동 백업·손상 복구 + 2,000줄 고정 `LogRingBuffer`.

### Added — Security & Onboarding
- **TLS 1.3 종단간 암호화** (`tokio-rustls` + `rcgen` ECDSA 자체 서명 인증서 자동 생성).
- **1회 6자리 페어링 코드 (`XXX-XXX`, 10분 유효)** + **기기별 256-bit 랜덤 토큰** 발급 + **서버 TLS 인증서 SHA-256 자동 핀닝**.
- **Windows DPAPI 암호화 저장** (`CryptProtectData` / `CryptUnprotectData`): 클라이언트 토큰을 평문 없이 로컬 사용자 계정에 바인딩해 저장.
- **매니저 기기별 즉시 차단/허용/삭제**: 특정 PC 차단 시 활성 세션 즉시 종료 및 재접속 거부.
- **클라이언트 최초 실행 네이티브 Win32 페어링 GUI** + **`Windows 시작 시 자동 실행 등록` (`HKCU\...\Run`)**.

### Added — File Transfer & Remote Self-Update
- **64 KiB 청크 스트리밍 파일 전송 + SHA-256 무결성 검증** (`Channel::File`, 경로 탈출 `..` 차단).
- **파일 일괄 보내기 (Drag & Drop 지원)**: 선택된 PC(최대 30대) 동시 배포 + `전송 후 자동 실행` 옵션.
- **원격 파일 받기 & 원격 폴더 탐색**: 매니저에서 원격 폴더 탐색 후 `received/<PC이름>/`로 암호화 다운로드.
- **30대 원격 클라이언트 자가 업데이트**: 새 `remotet-client.exe` SHA-256 검증 후 자동 교체 및 재시작.

### Optimized — Performance, Memory & Network Reliability
- **매니저 RAM 약 71% 절감**: `wgpu` → `Glow` 전환 및 미사용 `wgpu` 피처 제거 (`remotet-mgr.exe` **8.62 MB**, 실측 RAM **~102 MiB**).
- **클라이언트 초경량화**:
  - 네이티브 **BGRA → JPEG 직접 인코딩** (`jpeg-encoder` / `zune-jpeg`, 픽셀 스왑 제거, 대역폭 20~30배 절감).
  - **화면 변화 감지(Frame Diff Skip)** + **60초 유휴 시 0.5 FPS 적응형 슬립**.
  - `Paused`/그리드 복귀 시 버퍼 축소(`shrink_to`) 및 GDI `HBITMAP` 즉시 해제.
  - 미완료 파일 전송 5분 타임아웃 자동 회수(핸들/디스크 누수 차단).
  - 릴리스 빌드 **콘솔 창 숨김 (`windows_subsystem = "windows"`)** + **`BelowNormal` 우선순위** (`remotet-client.exe` **3.52 MB**, 실측 Private RAM **5.8 MiB**, 유휴 CPU **0.000s**).
- **네트워크 계층 고도화**:
  - **High / Low 우선순위 송신 큐** (`tokio::select! { biased; }`): 대용량 파일 전송 중에도 입력·하트비트 지연 없음.
  - **OS TCP Keepalive (15초)** + **양방향 `HeartbeatPong` 15초 Half-Open 워치독** + **재접속 랜덤 지터**.
  - **실시간 PC별 CPU% (`GetSystemTimes`), RTT(ms), 수신 대역폭(KB/s)** 표시.
