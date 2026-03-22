// src/detection/mod.rs
//
// 역할: Rule 트레이트 정의 + DetectionEngine (룰 목록 관리)
//
// 학습 포인트:
//   - 트레이트 객체(dyn Rule)로 룰 목록을 동적으로 관리
//   - 새 룰 추가 = 새 파일에서 Rule 구현 → engine.add_rule() 한 줄
//   - Send + Sync: 멀티스레드 환경에서 안전하게 공유 가능하도록 제약

pub mod brute_force;
pub mod port_scan;
pub mod sqli;

use crate::alert::Alert;
use crate::parser::PacketInfo;

// ── Rule 트레이트 ─────────────────────────────────────────────────────────────

/// 모든 탐지 룰이 구현해야 하는 인터페이스
///
/// 학습 포인트:
///   Send  → 스레드 간 소유권 이동 가능
///   Sync  → 여러 스레드에서 &Rule 동시 참조 가능
///   이 두 조건이 충족되어야 Arc<dyn Rule>로 스레드 간 공유 가능
pub trait Rule: Send + Sync {
    /// 룰 이름 (로그에 출력)
    fn name(&self) -> &str;

    /// 패킷을 받아 경보 생성 여부 판단
    /// 반환: Some(Alert) → 경보 발생, None → 정상
    fn inspect(&self, packet: &PacketInfo) -> Option<Alert>;
}

// ── DetectionEngine ───────────────────────────────────────────────────────────

/// 룰 목록을 들고 있다가 패킷마다 전부 실행
///
/// 학습 포인트:
///   Box<dyn Rule> — 힙에 할당된 트레이트 객체
///   컴파일 타임에 크기를 알 수 없는 타입(trait object)은 Box에 넣어야 함
pub struct DetectionEngine {
    rules: Vec<Box<dyn Rule>>,
}

impl DetectionEngine {
    pub fn new() -> Self {
        DetectionEngine { rules: Vec::new() }
    }

    /// 룰 등록
    pub fn add_rule(&mut self, rule: Box<dyn Rule>) {
        tracing::info!("룰 등록: {}", rule.name());
        self.rules.push(rule);
    }

    /// 패킷 하나를 모든 룰에 통과시킴
    /// 반환: 발생한 경보 목록 (없으면 빈 Vec)
    pub fn inspect(&self, packet: &PacketInfo) -> Vec<Alert> {
        self.rules
            .iter()
            .filter_map(|rule| rule.inspect(packet))
            .collect()
    }
}

impl Default for DetectionEngine {
    fn default() -> Self {
        Self::new()
    }
}
