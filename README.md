# RemoteT Rust Manager (`remotet-rs`)

10~30대 다중 PC 원격 제어 및 **24/7 상시 실행 메모리 안정성**에 초점을 맞춘 순수 Rust (`egui` + `wgpu` + `tokio` + `mimalloc`) 매니저 프로토타입입니다.

## 워크스페이스 구조

- `crates/remotet-proto`: 8바이트 고정 헤더 바이너리 프레이밍 + `postcard` 직렬화 (Control / Media 분리, 최대 페이로드 4 MiB 상한)
- `crates/remotet-storage`: Atomic 설정 저장 + 최근 5개 자동 백업/복구 + 2,000줄 고정 `LogRingBuffer`
- `crates/remotet-net`: `tokio` 비동기 TCP 서버, 세션별 `CancellationToken` RAII, `watch` 최신 프레임 덮어쓰기(백로그 0), 랜덤 지연 그룹 제어, **30대 가상 클라이언트 시뮬레이터**
- `crates/remotet-mgr`: `mimalloc` 글로벌 할당자 + `egui`/`wgpu` 네이티브 매니저 UI (고정 슬롯 GPU 텍스처 그리드, 다중 선택 그룹 제어, 독립 1:1 멀티 뷰포트 창, 실시간 Windows Working Set RAM 표시)

## 빌드 및 실행 방법 (Windows)

Rust 툴체인이 설치되어 있지 않다면 먼저 설치하세요:

```powershell
winget install Rustlang.Rustup
winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

설치 후 새 터미널에서:

```powershell
cd C:\Users\user\.gemini\antigravity\scratch\remotet-rs
cargo test --workspace
cargo run --release -p remotet-mgr
```

실행 후 상단의 **`30대 시뮬레이션 시작`** 버튼을 누르면 30대 동시 연결 그리드 렌더링, 1:1 창(타일 더블클릭), 그룹 제어, 실시간 `RAM (Working Set)` 추이를 바로 확인할 수 있습니다.
