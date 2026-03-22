# ids_v1 — Rust 기반 네트워크 침입 탐지 시스템 (IDS)

학습 목적으로 구현한 네트워크 IDS. libpcap으로 raw 패킷을 캡처하고, 멀티스레드 파이프라인으로 실시간 위협을 탐지한다.

## 탐지 기능

| 룰 | 탐지 원리 | 기본 임계값 | 심각도 |
|---|---|---|---|
| **포트스캔** | 동일 출발지 IP가 10초 안에 20개 이상 포트로 TCP SYN 전송 | 20포트 / 10초 | Medium |
| **브루트포스** | SSH·Telnet·DB 포트에 60초 안에 SYN 10회 반복 | 10회 / 60초 | High |
| **SQL 인젝션** | HTTP 포트 TCP 페이로드에서 SQLi 정규식 패턴 매칭 | — | Critical |

### SQLi 감지 패턴

- `UNION SELECT` — 테이블 데이터 추출
- `Comment Injection` — `--`, `#`으로 쿼리 잘라내기
- `OR Tautology` — `' OR '1'='1` 형태
- `Schema Discovery` — `information_schema`, `sys.objects`
- `EXEC Injection` — 저장 프로시저 실행
- `Time-based Blind SQLi` — `SLEEP()`, `WAITFOR DELAY`
- `Stacked Query` — `; DROP TABLE`, `; DELETE FROM` 등

### 브루트포스 모니터링 포트

`22` (SSH), `23` (Telnet), `21` (FTP), `3306` (MySQL), `5432` (PostgreSQL), `3389` (RDP), `6379` (Redis), `27017` (MongoDB)

---

## 아키텍처

4단계 멀티스레드 파이프라인으로 각 단계가 독립적으로 실행된다.

```
[캡처 스레드]  pcap → raw bytes
     │  mpsc::channel
     ▼
[파서 스레드]  pnet → PacketInfo (Ethernet/IP/TCP/UDP 파싱)
     │  mpsc::channel
     ▼
[탐지 스레드]  DetectionEngine → Vec<Alert>
     │  mpsc::channel
     ▼
[경보 출력]  tracing (INFO / WARN / ERROR) + JSON 직렬화
```

### 모듈 구조

```
src/
├── main.rs              # 스레드 조율 및 엔진 조립
├── capture/mod.rs       # libpcap 래퍼, BPF 필터 적용
├── parser/mod.rs        # raw bytes → PacketInfo 파싱
├── detection/
│   ├── mod.rs           # Rule 트레이트 + DetectionEngine
│   ├── port_scan.rs     # 포트스캔 탐지
│   ├── brute_force.rs   # 브루트포스 탐지
│   └── sqli.rs          # SQL 인젝션 탐지
└── alert/mod.rs         # Alert 타입 정의 + 출력 핸들러
```

---

## 빌드 및 실행

### 사전 요구사항

- Rust (edition 2021)
- libpcap 개발 패키지

```bash
# Ubuntu / Debian
sudo apt install libpcap-dev

# Fedora / RHEL
sudo dnf install libpcap-devel
```

### 빌드

```bash
cargo build --release
```

### 실행

패킷 캡처에 root 권한이 필요하다.

```bash
sudo ./target/release/ids
```

### 로그 레벨 조정

```bash
# 기본: info 레벨
sudo ./target/release/ids

# 패킷 상세 출력 (debug 레벨)
RUST_LOG=debug sudo ./target/release/ids

# 경보만 출력
RUST_LOG=warn sudo ./target/release/ids
```

---

## 경보 출력 예시

경보는 심각도에 따라 로그 레벨이 다르게 출력된다.

```
# 포트스캔 (Medium → INFO)
INFO ids::alert: IDS 경보 severity=Medium summary=[포트스캔] 127.0.0.1 → 20개 포트 스캔 감지 detail={"PortScan":{...}}

# 브루트포스 (High → WARN)
WARN ids::alert: IDS 경보 severity=High summary=[브루트포스] 127.0.0.1 → 포트:22 (10회 시도) detail={"BruteForce":{...}}

# SQL 인젝션 (Critical → ERROR)
ERROR ids::alert: 🚨 IDS 경보 severity=Critical summary=[SQLi] 127.0.0.1 → 패턴: 'UNION SELECT' detail={"SqlInjection":{...}}
```

`detail` 필드는 JSON 직렬화된 경보 구조체로, ELK 스택 등에 직접 연동 가능하다.

---

## 주요 의존성

| 크레이트 | 용도 |
|---|---|
| `pcap` | libpcap C 라이브러리 Rust 바인딩 (raw 패킷 캡처) |
| `pnet` | Ethernet/IP/TCP/UDP 패킷 파싱 |
| `dashmap` | 멀티스레드 안전 HashMap (탐지 룰 상태 저장) |
| `regex` | SQLi 패턴 매칭 |
| `tracing` + `tracing-subscriber` | 구조화 로깅 (레벨 필터, 타임스탬프) |
| `serde` + `serde_json` | 경보 JSON 직렬화 |
| `chrono` | 타임스탬프 |
| `urlencoding` | HTTP 페이로드 URL 디코딩 |

---

## 새 탐지 룰 추가 방법

1. `src/detection/` 에 새 파일 생성
2. `Rule` 트레이트 구현 (`name()`, `inspect()`)
3. `src/detection/mod.rs` 에 `pub mod` 선언
4. `src/main.rs` 에서 `engine.add_rule(Box::new(MyRule::new()))` 한 줄 추가

```rust
// 예시
pub struct MyRule;

impl Rule for MyRule {
    fn name(&self) -> &str { "MyRule" }

    fn inspect(&self, packet: &PacketInfo) -> Option<Alert> {
        // 탐지 로직
        None
    }
}
```

---

## 제한 사항

- HTTPS(암호화) 트래픽은 SQLi 탐지 불가 (평문 HTTP만 가능)
- IPv4 전용 (`BPF 필터: ip`)
- 학습용 프로젝트 — 프로덕션 배포 전 에러 처리 보강 필요
