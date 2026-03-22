// src/main.rs
//
// IDS 진입점 — 스레드 조율
//
// 전체 파이프라인:
//
//   [캡처 스레드]  pcap → raw bytes
//        |  mpsc::channel (RawPacket)
//        v
//   [파서 스레드]  pnet → PacketInfo
//        |  mpsc::channel (PacketInfo)
//        v
//   [탐지 스레드]  DetectionEngine → Vec<Alert>
//        |  mpsc::channel (Alert)
//        v
//   [경보 스레드]  콘솔 / 파일 출력
//
// 학습 포인트:
//   - 각 단계를 스레드로 분리 → 파싱 중에도 캡처 계속 가능
//   - mpsc (multi-producer single-consumer) 채널로 스레드 연결
//   - Arc로 탐지 엔진을 여러 스레드에서 공유

mod alert;
mod capture;
mod detection;
mod parser;

use alert::handle_alert;
use capture::start_capture;
use detection::{
    brute_force::BruteForceRule, port_scan::PortScanRule, sqli::SqlInjectionRule, DetectionEngine,
};
use parser::parse_packet;
use std::sync::mpsc;
use std::thread;
use tracing::info;

fn main() {
    // ── 로깅 초기화 ───────────────────────────────────────────────────────────
    // RUST_LOG 환경변수로 레벨 조정: RUST_LOG=debug cargo run
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("ids=info".parse().unwrap()),
        )
        .init();

    info!("🛡️  Rust IDS 시작");

    // ── 인터페이스 목록 출력 ─────────────────────────────────────────────────
    capture::list_interfaces();

    // ── 채널 생성 ────────────────────────────────────────────────────────────
    // 학습 포인트:
    //   mpsc = multi-producer, single-consumer
    //   tx(Sender) → 여러 개 clone 가능
    //   rx(Receiver) → 하나만 존재, 소유권 이동

    // 캡처 → 파서
    let (raw_tx, raw_rx) = mpsc::channel::<capture::RawPacket>();

    // 파서 → 탐지
    let (pkt_tx, pkt_rx) = mpsc::channel::<parser::PacketInfo>();

    // 탐지 → 경보
    let (alert_tx, alert_rx) = mpsc::channel::<alert::Alert>();

    // ── 탐지 엔진 조립 ───────────────────────────────────────────────────────
    let mut engine = DetectionEngine::new();

    // 포트스캔: 10초 안에 20개 포트 → 경보
    engine.add_rule(Box::new(PortScanRule::new(10, 20)));

    // 브루트포스: 60초 안에 10회 SYN → 경보
    engine.add_rule(Box::new(BruteForceRule::new(60, 10)));

    // SQLi: HTTP 포트 페이로드 패턴 매칭
    engine.add_rule(Box::new(SqlInjectionRule::new()));

    // Arc로 탐지 스레드에 이동
    // 학습 포인트: Arc = Atomic Reference Count — 멀티스레드 공유 소유권
    let engine = std::sync::Arc::new(engine);

    // ── 스레드 1: 패킷 캡처 ─────────────────────────────────────────────────
    let capture_thread = thread::Builder::new()
        .name("capture".to_string())
        .spawn(move || {
            // 인터페이스: None → 기본 인터페이스 자동 선택
            // BPF 필터: IPv4 패킷만 캡처 (ARP, IPv6 제외)
            // root(sudo) 권한 필요
            if let Err(e) = start_capture(Some("any"), "ip", raw_tx) {
                tracing::error!("캡처 스레드 오류: {e}");
            }
        })
        .expect("캡처 스레드 생성 실패");

    // ── 스레드 2: 패킷 파싱 ─────────────────────────────────────────────────
    let parse_thread = thread::Builder::new()
        .name("parser".to_string())
        .spawn(move || {
            // raw_rx가 닫히면 for 루프 자동 종료
            for raw in raw_rx {
                if let Some(pkt) = parse_packet(&raw) {
                    // 파싱 성공한 패킷만 탐지 단계로 전달
                    if pkt_tx.send(pkt).is_err() {
                        break; // 탐지 스레드 종료됨
                    }
                }
            }
            info!("파서 스레드 종료");
        })
        .expect("파서 스레드 생성 실패");

    // ── 스레드 3: 탐지 ──────────────────────────────────────────────────────
    let detect_thread = thread::Builder::new()
        .name("detection".to_string())
        .spawn(move || {
            for pkt in pkt_rx {
                // 패킷 정보 디버그 출력 (RUST_LOG=debug 시 표시)
                alert::log_packet(&pkt);

                // 모든 룰에 패킷 통과
                for a in engine.inspect(&pkt) {
                    if alert_tx.send(a).is_err() {
                        break;
                    }
                }
            }
            info!("탐지 스레드 종료");
        })
        .expect("탐지 스레드 생성 실패");

    // ── 스레드 4: 경보 출력 (메인 스레드에서 실행) ──────────────────────────
    // 학습 포인트: 마지막 소비자는 메인 스레드에서 처리해도 OK
    for a in alert_rx {
        handle_alert(&a);
    }

    // 정상 종료 대기 (Ctrl+C 등으로 채널이 닫히면 join)
    let _ = capture_thread.join();
    let _ = parse_thread.join();
    let _ = detect_thread.join();

    info!("IDS 종료");
}
