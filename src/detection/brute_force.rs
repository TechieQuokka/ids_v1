// src/detection/brute_force.rs
//
// 브루트포스 탐지 룰
//
// 탐지 원리:
//   동일 출발지 IP가 동일 목적지 IP:Port에 짧은 시간 안에
//   TCP SYN을 반복 전송 → 로그인 반복 시도로 판정
//
// 모니터링 대상 포트 예시:
//   22   = SSH
//   23   = Telnet
//   3306 = MySQL
//   5432 = PostgreSQL
//   3389 = RDP

use crate::alert::Alert;
use crate::parser::{PacketInfo, TransportProtocol};
use dashmap::DashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::Rule;

// ── 상태 ─────────────────────────────────────────────────────────────────────

/// (src_ip, dst_ip, dst_port) 를 키로 사용하는 상태
struct BfState {
    count: usize,
    window_start: Instant,
}

impl BfState {
    fn new() -> Self {
        BfState {
            count: 1,
            window_start: Instant::now(),
        }
    }
}

// ── 룰 ───────────────────────────────────────────────────────────────────────

pub struct BruteForceRule {
    /// 키: (src_ip, dst_ip, dst_port)
    state: DashMap<(Ipv4Addr, Ipv4Addr, u16), Mutex<BfState>>,

    /// 모니터링할 포트 목록
    monitored_ports: Vec<u16>,

    time_window: Duration,
    threshold: usize,
}

impl BruteForceRule {
    pub fn new(time_window_secs: u64, threshold: usize) -> Self {
        BruteForceRule {
            state: DashMap::new(),
            // 흔히 공격 대상이 되는 포트들
            monitored_ports: vec![22, 23, 21, 3306, 5432, 3389, 6379, 27017],
            time_window: Duration::from_secs(time_window_secs),
            threshold,
        }
    }

    /// 모니터링 포트 추가 (빌더 패턴)
    pub fn with_ports(mut self, ports: Vec<u16>) -> Self {
        self.monitored_ports = ports;
        self
    }
}

impl Rule for BruteForceRule {
    fn name(&self) -> &str {
        "BruteForce"
    }

    fn inspect(&self, packet: &PacketInfo) -> Option<Alert> {
        // SYN 패킷 + 모니터링 대상 포트인지 확인
        let dst_port = match &packet.transport {
            TransportProtocol::Tcp {
                dst_port, flags, ..
            } if flags.syn && !flags.ack => *dst_port,
            _ => return None,
        };

        // 모니터링 포트 리스트에 없으면 무시
        if !self.monitored_ports.contains(&dst_port) {
            return None;
        }

        let key = (packet.src_ip, packet.dst_ip, dst_port);
        let entry = self
            .state
            .entry(key)
            .or_insert_with(|| Mutex::new(BfState::new()));

        let mut state = entry.lock().unwrap();

        // 윈도우 리셋
        if state.window_start.elapsed() > self.time_window {
            *state = BfState::new();
            return None;
        }

        state.count += 1;

        if state.count >= self.threshold {
            let count = state.count;
            *state = BfState::new(); // 리셋

            return Some(Alert::BruteForce {
                src_ip: packet.src_ip.to_string(),
                dst_ip: packet.dst_ip.to_string(),
                dst_port,
                attempt_count: count,
                timestamp: packet.timestamp,
            });
        }

        None
    }
}
