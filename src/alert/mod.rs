// src/alert/mod.rs
//
// 역할: 탐지 결과를 콘솔/파일에 출력
//
// 학습 포인트:
//   - Alert를 enum으로 만들면 탐지 종류가 늘어나도 match 한 곳만 수정
//   - serde_json으로 구조화 로그 출력 → ELK 스택 등에 바로 연동 가능

use crate::parser::PacketInfo;
use chrono::{DateTime, Utc};
use serde::Serialize;
use tracing::{error, info, warn};

// ── Alert 타입 정의 ───────────────────────────────────────────────────────────

/// 탐지 룰이 생성하는 경보
/// 학습 포인트: enum variant마다 필요한 필드가 달라서 구조체 enum이 깔끔
#[derive(Debug, Clone, Serialize)]
pub enum Alert {
    PortScan {
        src_ip: String,
        dst_ip: String,
        ports_scanned: Vec<u16>, // 스캔된 포트 목록
        count: usize,
        timestamp: DateTime<Utc>,
    },
    BruteForce {
        src_ip: String,
        dst_ip: String,
        dst_port: u16,           // 공격 대상 포트 (22=SSH, 3306=MySQL 등)
        attempt_count: usize,
        timestamp: DateTime<Utc>,
    },
    SqlInjection {
        src_ip: String,
        dst_ip: String,
        dst_port: u16,
        matched_pattern: String, // 어떤 패턴에 걸렸는지
        payload_snippet: String, // 페이로드 앞 100자
        timestamp: DateTime<Utc>,
    },
}

impl Alert {
    /// 경보 심각도 — 로그 레벨 결정에 사용
    pub fn severity(&self) -> Severity {
        match self {
            Alert::PortScan { count, .. } => {
                if *count > 100 {
                    Severity::High
                } else {
                    Severity::Medium
                }
            }
            Alert::BruteForce { attempt_count, .. } => {
                if *attempt_count > 50 {
                    Severity::Critical
                } else {
                    Severity::High
                }
            }
            Alert::SqlInjection { .. } => Severity::Critical,
        }
    }

    /// 사람이 읽기 좋은 한 줄 요약
    pub fn summary(&self) -> String {
        match self {
            Alert::PortScan { src_ip, count, .. } => {
                format!("[포트스캔] {} → {}개 포트 스캔 감지", src_ip, count)
            }
            Alert::BruteForce {
                src_ip,
                dst_port,
                attempt_count,
                ..
            } => {
                format!(
                    "[브루트포스] {} → 포트:{} ({}회 시도)",
                    src_ip, dst_port, attempt_count
                )
            }
            Alert::SqlInjection {
                src_ip,
                matched_pattern,
                ..
            } => {
                format!("[SQLi] {} → 패턴: '{}'", src_ip, matched_pattern)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

// ── 출력 핸들러 ───────────────────────────────────────────────────────────────

/// 경보를 받아 적절히 출력
///
/// 학습 포인트:
///   tracing 크레이트는 레벨별 매크로를 제공
///   info!  → 일반 정보
///   warn!  → 주의 필요
///   error! → 즉시 대응 필요
pub fn handle_alert(alert: &Alert) {
    // JSON 직렬화 — 학습용이므로 unwrap, 실제 서비스에선 에러 처리 필요
    let json = serde_json::to_string(alert).unwrap_or_else(|_| "직렬화 실패".to_string());

    match alert.severity() {
        Severity::Low | Severity::Medium => {
            info!(
                severity = ?alert.severity(),
                summary = %alert.summary(),
                detail = %json,
                "IDS 경보"
            );
        }
        Severity::High => {
            warn!(
                severity = ?alert.severity(),
                summary = %alert.summary(),
                detail = %json,
                "IDS 경보"
            );
        }
        Severity::Critical => {
            error!(
                severity = ?alert.severity(),
                summary = %alert.summary(),
                detail = %json,
                "🚨 IDS 경보"
            );
        }
    }
}

/// 패킷 정보를 디버그 로그로 출력 (학습용 — 실 서비스에선 끄세요)
pub fn log_packet(pkt: &PacketInfo) {
    tracing::debug!(
        src = %pkt.src_ip,
        dst = %pkt.dst_ip,
        len = pkt.length,
        protocol = ?pkt.transport,
        "패킷"
    );
}
