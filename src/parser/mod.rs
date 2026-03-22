// src/parser/mod.rs
//
// 역할: pcap이 넘겨준 raw bytes를 사람이 읽기 좋은 구조체로 변환
//
// 학습 포인트:
//   - pnet은 네트워크 레이어를 "Packet" 트레이트로 추상화
//   - 각 레이어(Ethernet → IP → TCP/UDP)를 순서대로 unwrap
//   - 파싱 실패는 Option으로 처리 → panic 없이 그냥 None 반환

use chrono::{DateTime, Utc};
use pnet::packet::{
    ethernet::{EtherTypes, EthernetPacket},
    ip::IpNextHeaderProtocols,
    ipv4::Ipv4Packet,
    tcp::TcpPacket,
    udp::UdpPacket,
    Packet, // raw bytes → 구조체 변환 트레이트
};
use serde::Serialize;
use std::net::Ipv4Addr;

// ── 프로토콜 enum ─────────────────────────────────────────────────────────────

/// 전송 계층 프로토콜
/// 학습 포인트: C-style enum이지만 Rust에서는 패턴 매칭에 훨씬 강력
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum TransportProtocol {
    Tcp {
        src_port: u16,
        dst_port: u16,
        flags: TcpFlags, // SYN, ACK, FIN 등
        payload: Vec<u8>,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
        payload: Vec<u8>,
    },
    Other(u8), // ICMP 등 나머지
}

/// TCP 플래그 — 비트마스크를 구조체로 표현
/// 학습 포인트: pnet은 u8 하나에 플래그 전부를 담음, 직접 비트 AND로 추출
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub urg: bool,
}

impl TcpFlags {
    /// pnet TcpPacket의 flags 필드(u16)에서 추출
    /// RFC 793 기준 비트 위치
    fn from_pnet(flags: u8) -> Self {
        TcpFlags {
            urg: flags & 0b0010_0000 != 0,
            ack: flags & 0b0001_0000 != 0,
            psh: flags & 0b0000_1000 != 0,
            rst: flags & 0b0000_0100 != 0,
            syn: flags & 0b0000_0010 != 0,
            fin: flags & 0b0000_0001 != 0,
        }
    }
}

// ── 파싱된 패킷 ──────────────────────────────────────────────────────────────

/// 탐지 엔진이 소비하는 정규화된 패킷 정보
/// 학습 포인트: 여러 스레드로 보내려면 Send + Sync 필요 → 기본 타입만 사용
#[derive(Debug, Clone, Serialize)]
pub struct PacketInfo {
    pub timestamp: DateTime<Utc>,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub transport: TransportProtocol,
    pub length: usize,
}

impl PacketInfo {
    /// src_port 편의 접근자 — 탐지 룰에서 자주 씀
    pub fn src_port(&self) -> Option<u16> {
        match &self.transport {
            TransportProtocol::Tcp { src_port, .. } => Some(*src_port),
            TransportProtocol::Udp { src_port, .. } => Some(*src_port),
            _ => None,
        }
    }

    /// dst_port 편의 접근자
    pub fn dst_port(&self) -> Option<u16> {
        match &self.transport {
            TransportProtocol::Tcp { dst_port, .. } => Some(*dst_port),
            TransportProtocol::Udp { dst_port, .. } => Some(*dst_port),
            _ => None,
        }
    }

    /// 페이로드를 UTF-8 문자열로 변환 (SQLi 등 텍스트 탐지용)
    /// lossy: 유효하지 않은 바이트는 '?' 로 대체 → panic 없음
    pub fn payload_as_str(&self) -> Option<String> {
        let payload = match &self.transport {
            TransportProtocol::Tcp { payload, .. } => payload,
            TransportProtocol::Udp { payload, .. } => payload,
            _ => return None,
        };
        if payload.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(payload).to_string())
    }
}

// ── 파서 함수 ─────────────────────────────────────────────────────────────────

/// raw bytes → PacketInfo
/// any 인터페이스(SLL 헤더) + Ethernet 둘 다 처리
pub fn parse_packet(raw: &[u8]) -> Option<PacketInfo> {
    // Ethernet 헤더(14바이트)로 먼저 시도
    // 학습 포인트: eth.payload()를 바로 쓰면 eth의 라이프타임에 묶임
    //             → ipv4_raw 슬라이스로 먼저 뽑아서 eth 드롭 후에도 사용 가능하게
    let ipv4_raw: &[u8] = if let Some(eth) = EthernetPacket::new(raw) {
        if eth.get_ethertype() == EtherTypes::Ipv4 {
            // Ethernet: 14바이트 헤더 이후가 IPv4
            &raw[14..]
        } else {
            // SLL: 16바이트 헤더 스킵
            raw.get(16..)?
        }
    } else {
        // Ethernet 파싱 실패 → SLL로 간주
        raw.get(16..)?
    };

    let ipv4 = Ipv4Packet::new(ipv4_raw)?;
    let src_ip = ipv4.get_source();
    let dst_ip = ipv4.get_destination();
    let total_len = ipv4.get_total_length() as usize;

    let transport = match ipv4.get_next_level_protocol() {
        IpNextHeaderProtocols::Tcp => parse_tcp(ipv4.payload())?,
        IpNextHeaderProtocols::Udp => parse_udp(ipv4.payload())?,
        other => TransportProtocol::Other(other.0),
    };

    Some(PacketInfo {
        timestamp: Utc::now(),
        src_ip,
        dst_ip,
        transport,
        length: total_len,
    })
}

fn parse_tcp(payload: &[u8]) -> Option<TransportProtocol> {
    let tcp = TcpPacket::new(payload)?;
    Some(TransportProtocol::Tcp {
        src_port: tcp.get_source(),
        dst_port: tcp.get_destination(),
        flags: TcpFlags::from_pnet(tcp.get_flags()),
        payload: tcp.payload().to_vec(),
    })
}

fn parse_udp(payload: &[u8]) -> Option<TransportProtocol> {
    let udp = UdpPacket::new(payload)?;
    Some(TransportProtocol::Udp {
        src_port: udp.get_source(),
        dst_port: udp.get_destination(),
        payload: udp.payload().to_vec(),
    })
}
