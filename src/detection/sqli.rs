// src/detection/sqli.rs
//
// SQL 인젝션 탐지 룰
//
// 탐지 원리:
//   TCP 페이로드를 UTF-8 문자열로 변환 후
//   알려진 SQLi 패턴(정규식)과 매칭
//
// 학습 포인트:
//   - 정규식은 컴파일 비용이 높으므로 once_cell(또는 lazy_static)로 한 번만 컴파일
//   - 실제 IDS에선 Aho-Corasick, Hyperscan 등 멀티패턴 매칭 엔진 사용
//   - HTTP 평문 트래픽만 탐지 가능 (HTTPS는 복호화 필요 → 다른 레이어에서 처리)

use crate::alert::Alert;
use crate::parser::{PacketInfo, TransportProtocol};
use regex::Regex;
use std::sync::OnceLock;

use super::Rule;

// ── 패턴 정의 ─────────────────────────────────────────────────────────────────

/// SQLi 패턴 목록 — (정규식 문자열, 패턴 이름)
const SQLI_PATTERNS: &[(&str, &str)] = &[
    // UNION SELECT: 다른 테이블 데이터 추출 시도
    (r"(?i)union\s+select", "UNION SELECT"),
    // 주석으로 쿼리 잘라내기: -- 또는 #
    (r"(?i)'\s*(--|#)", "Comment Injection"),
    // 항상 참인 조건: ' OR '1'='1
    (r"(?i)'\s*or\s+'?\d+'?\s*=\s*'?\d+", "OR Tautology"),
    // 항상 참인 조건: ' OR 1=1
    (r"(?i)'\s*or\s+\d+\s*=\s*\d+", "OR Integer Tautology"),
    // 시스템 테이블 접근: information_schema, sys.objects 등
    (r"(?i)information_schema|sys\.objects|sysobjects", "Schema Discovery"),
    // EXEC / EXECUTE: 저장 프로시저 실행
    (r"(?i)exec\s*\(|execute\s*\(", "EXEC Injection"),
    // SLEEP / WAITFOR: 시간 기반 블라인드 SQLi
    (r"(?i)sleep\s*\(|waitfor\s+delay", "Time-based Blind SQLi"),
    // 다중 쿼리: ; DROP TABLE, ; DELETE FROM 등
    (r"(?i);\s*(drop|delete|truncate|insert|update)\s+", "Stacked Query"),
];

/// 한 번만 컴파일된 Regex 목록
/// OnceLock: std 1.70+, lazy_static 없이 스레드 안전 초기화
static COMPILED_PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();

fn get_patterns() -> &'static Vec<(Regex, &'static str)> {
    COMPILED_PATTERNS.get_or_init(|| {
        SQLI_PATTERNS
            .iter()
            .map(|(pattern, name)| {
                let re = Regex::new(pattern).expect("SQLi 정규식 컴파일 실패");
                (re, *name)
            })
            .collect()
    })
}

// ── 룰 ───────────────────────────────────────────────────────────────────────

pub struct SqlInjectionRule {
    /// 검사할 목적지 포트 (HTTP: 80, 8080, 8000 등)
    http_ports: Vec<u16>,
}

impl SqlInjectionRule {
    pub fn new() -> Self {
        SqlInjectionRule {
            http_ports: vec![80, 8080, 8000, 8443, 3000, 5000],
        }
    }

    pub fn with_ports(mut self, ports: Vec<u16>) -> Self {
        self.http_ports = ports;
        self
    }
}

impl Default for SqlInjectionRule {
    fn default() -> Self {
        Self::new()
    }
}

impl Rule for SqlInjectionRule {
    fn name(&self) -> &str {
        "SqlInjection"
    }

    fn inspect(&self, packet: &PacketInfo) -> Option<Alert> {
        // HTTP 포트 TCP 패킷 + 페이로드 있는 것만 검사
        let dst_port = match &packet.transport {
            TransportProtocol::Tcp { dst_port, payload, .. }
                if !payload.is_empty() => *dst_port,
            _ => return None,
        };

        if !self.http_ports.contains(&dst_port) {
            return None;
        }

        // 페이로드 → 문자열 변환
        let raw_text = packet.payload_as_str()?;
        let replaced = raw_text.replace('+', " ");
        let text = urlencoding::decode(&replaced)
            .map(|s| s.into_owned())
            .unwrap_or(raw_text);

        // URL 디코딩 없이 raw 문자열 검사 (학습용 단순화)
        // 실제에선 urlencoding::decode() 등으로 %27 → ' 변환 필요
        let patterns = get_patterns();
        for (regex, pattern_name) in patterns {
            if regex.is_match(&text) {
                // 페이로드 앞 200자만 저장 (로그 폭주 방지)
                let snippet: String = text.chars().take(200).collect();

                return Some(Alert::SqlInjection {
                    src_ip: packet.src_ip.to_string(),
                    dst_ip: packet.dst_ip.to_string(),
                    dst_port,
                    matched_pattern: pattern_name.to_string(),
                    payload_snippet: snippet,
                    timestamp: packet.timestamp,
                });
            }
        }

        None
    }
}
