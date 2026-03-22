// src/detection/port_scan.rs
//
// 포트스캔 탐지 룰
//
// 탐지 원리:
//   동일 출발지 IP가 짧은 시간 안에 여러 목적지 포트로
//   SYN 패킷을 보내면 → 포트스캔으로 판정
//
// 학습 포인트:
//   DashMap: 멀티스레드 환경에서 Mutex 없이 IP별 상태를 저장
//   Instant: 마지막 패킷 시각 추적 → 윈도우 밖이면 상태 리셋

use crate::alert::Alert;
use crate::parser::{PacketInfo, TransportProtocol};
use dashmap::DashMap;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::Rule;

// ── 상태 구조체 ───────────────────────────────────────────────────────────────

/// IP 하나의 스캔 상태
struct ScanState {
    /// 스캔된 포트 집합 (중복 제거용 HashSet)
    ports: HashSet<u16>,
    /// 첫 SYN 패킷 수신 시각
    window_start: Instant,
}

impl ScanState {
    fn new(first_port: u16) -> Self {
        let mut ports = HashSet::new();
        ports.insert(first_port);
        ScanState {
            ports,
            window_start: Instant::now(),
        }
    }
}

// ── 룰 구조체 ─────────────────────────────────────────────────────────────────

pub struct PortScanRule {
    /// IP → ScanState 매핑
    /// DashMap은 내부적으로 샤딩(sharding)으로 락 경합 줄임
    state: DashMap<Ipv4Addr, Mutex<ScanState>>,

    /// 이 시간 안에 (time_window)
    time_window: Duration,

    /// 이 포트 수 이상 SYN 보내면 → 경보
    threshold: usize,
}

impl PortScanRule {
    pub fn new(time_window_secs: u64, threshold: usize) -> Self {
        PortScanRule {
            state: DashMap::new(),
            time_window: Duration::from_secs(time_window_secs),
            threshold,
        }
    }
}

impl Rule for PortScanRule {
    fn name(&self) -> &str {
        "PortScan"
    }

    fn inspect(&self, packet: &PacketInfo) -> Option<Alert> {
        // TCP SYN 패킷만 관심 있음 (SYN+ACK는 응답이라 제외)
        let dst_port = match &packet.transport {
            TransportProtocol::Tcp {
                dst_port, flags, ..
            } if flags.syn && !flags.ack => *dst_port,
            _ => return None,
        };

        let src = packet.src_ip;

        // DashMap entry API: 없으면 insert, 있으면 기존 값 사용
        let entry = self
            .state
            .entry(src)
            .or_insert_with(|| Mutex::new(ScanState::new(dst_port)));

        let mut scan = entry.lock().unwrap();

        // 시간 윈도우가 지났으면 상태 리셋
        if scan.window_start.elapsed() > self.time_window {
            *scan = ScanState::new(dst_port);
            return None;
        }

        scan.ports.insert(dst_port);

        // 임계값 초과 시 경보
        if scan.ports.len() >= self.threshold {
            let ports: Vec<u16> = scan.ports.iter().copied().collect();
            let count = ports.len();

            // 경보 발생 후 상태 리셋 (중복 경보 방지)
            *scan = ScanState::new(dst_port);

            return Some(Alert::PortScan {
                src_ip: src.to_string(),
                dst_ip: packet.dst_ip.to_string(),
                ports_scanned: ports,
                count,
                timestamp: packet.timestamp,
            });
        }

        None
    }
}
