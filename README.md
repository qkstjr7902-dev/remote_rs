# RemoteT Rust (`remotet-rs`)

**10~30대 다중 PC 원격 제어** 및 **24/7 상시 실행 메모리 안정성**에 초점을 맞춘 순수 Rust (`egui` + `Glow` + `tokio` + `rustls` + `mimalloc`) 원격 매니저 및 클라이언트입니다.

> 상세 변경 이력은 [CHANGELOG.md](./CHANGELOG.md)를 참고하세요.

## 주요 기능

- **다중 PC 모니터링 & 제어 (`remotet-mgr.exe`, 8.62 MB / ~102 MiB RAM)**
  - 2~8열 가변 GPU 텍스처 그리드, PC별 실시간 `CPU % | RTT ms | KB/s` 및 총 수신 대역폭 표시
  - 1:1 제어 멀티 창 (마우스 좌/우클릭·휠, 키보드 전체 매핑, 클립보드 동기화, `Ctrl+M` 자동 정렬)
  - 멀티 컨트롤 입력 미러링 (선택된 그룹 동시 입력 + 랜덤 지연)
  - 최소화 자동 절전(`Paused`) + 미접속 등록 PC 오프라인 알림
  - 설정 Atomic 저장 + 최근 5개 자동 백업·손상 복구 + 2,000줄 링버퍼 로그
- **초경량 상주 클라이언트 (`remotet-client.exe`, 3.52 MB / 5.8 MiB Private RAM)**
  - 최초 실행 시 네이티브 Win32 페어링 GUI + `Windows 시작 시 자동 실행` 등록
  - 릴리스 빌드 콘솔 창 숨김 + `BelowNormal` 우선순위 + 60초 유휴 0.5 FPS 적응형 슬립
  - BGRA 직접 JPEG 인코딩 + 화면 변화 감지(정지 화면 0 B/s)
- **보안 & 네트워크**
  - TLS 1.3 자동 인증서 + SHA-256 지문 자동 핀닝
  - 1회 6자리 페어링 코드 + 기기별 256-bit 토큰(Windows DPAPI 암호화 저장) + 개별 차단
  - High/Low 우선순위 송신 큐 + OS TCP Keepalive + 15초 Half-Open 자동 재접속 + 재접속 지터
- **파일 전송 & 원격 업데이트**
  - 64 KiB 청크 스트리밍 + SHA-256 무결성 검증 (드래그&드롭 일괄 배포, 원격 폴더 탐색·다운로드, 30대 원격 자가 업데이트)

## 워크스페이스 구조

- `crates/remotet-proto`: 바이너리 프레이밍(`Control` / `Media` / `File`) + `postcard` 직렬화
- `crates/remotet-storage`: Atomic 설정·백업, `PairedDevice` 해시 저장소, Windows DPAPI, `LogRingBuffer`
- `crates/remotet-net`: TLS 1.3, 6자리 페어링, 우선순위 큐, TCP Keepalive, 64 KiB 파일 I/O, 30대 시뮬레이터
- `crates/remotet-mgr`: 순수 Rust 네이티브 GUI 매니저
- `crates/remotet-client`: 순수 Rust 초경량 Windows 클라이언트

## 빌드 및 실행 (Windows)

```powershell
cargo test --workspace
cargo build --release --workspace
```

### 빠른 시작
1. 매니저 PC에서 `target\release\remotet-mgr.exe` 실행 (외부 PC 접속 시 Windows 방화벽 **TCP `65333` 인바운드** 허용).
2. 매니저 상단 **`🔑 새 PC 페어링`** 클릭 → 6자리 코드 확인.
3. 클라이언트 PC에서 `target\release\remotet-client.exe` 더블클릭 → 매니저 IP와 6자리 코드 입력 (이후 24/7 자동 재접속).
