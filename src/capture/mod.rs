// src/capture/mod.rs
//
// 역할: NIC(네트워크 인터페이스 카드)에서 raw 패킷을 읽어 channel로 전달
//
// 학습 포인트:
//   - pcap::Capture: libpcap C 라이브러리 래퍼
//   - BPF(Berkeley Packet Filter): 커널 레벨 필터로 필요한 패킷만 userspace 전달
//   - mpsc: 생산자(캡처) - 소비자(파서) 패턴

use pcap::{Capture, Device};
use std::sync::mpsc::Sender;
use tracing::{error, info};

/// 캡처된 패킷의 raw bytes 타입 별칭
pub type RawPacket = Vec<u8>;

/// 패킷 캡처 시작
///
/// # Arguments
/// * `interface` - 캡처할 인터페이스 이름 (None이면 기본 인터페이스 자동 선택)
/// * `filter`    - BPF 필터 문자열 (예: "tcp", "ip", "tcp port 80")
/// * `tx`        - 파서 스레드로 패킷을 보낼 채널 송신단
///
/// # 반환
/// 에러 발생 시 String 에러 메시지 반환 (학습용 단순화 — 실제는 thiserror 추천)
pub fn start_capture(
    interface: Option<&str>,
    filter: &str,
    tx: Sender<RawPacket>,
) -> Result<(), String> {
    // 인터페이스 선택
    let device = match interface {
        Some(name) => Device::list()
            .map_err(|e| format!("디바이스 목록 조회 실패: {e}"))?
            .into_iter()
            .find(|d| d.name == name)
            .ok_or_else(|| format!("인터페이스 '{name}' 없음"))?,
        None => {
            // 학습 포인트: Device::lookup()은 deprecated → list() + 첫 번째
            Device::list()
                .map_err(|e| format!("디바이스 목록 조회 실패: {e}"))?
                .into_iter()
                .next()
                .ok_or("사용 가능한 인터페이스 없음")?
        }
    };

    info!("캡처 시작: 인터페이스={}, BPF 필터='{}'", device.name, filter);

    // Capture 빌더 패턴
    let mut cap = Capture::from_device(device)
        .map_err(|e| format!("캡처 초기화 실패: {e}"))?
        .promisc(true)   // 무차별 모드: 내 MAC이 아닌 패킷도 수신
        .snaplen(65535)  // 패킷 캡처 최대 크기 (bytes)
        .timeout(1000)   // 읽기 타임아웃 (ms) — 0이면 무한 대기
        .open()
        .map_err(|e| format!("캡처 오픈 실패 (root 권한 필요): {e}"))?;

    // BPF 필터 적용
    // 학습 포인트: BPF 필터는 커널에서 실행되어 userspace 복사 최소화
    if !filter.is_empty() {
        cap.filter(filter, true)
            .map_err(|e| format!("BPF 필터 적용 실패: {e}"))?;
    }

    // 패킷 루프 — 이 함수는 무한 루프라 별도 스레드에서 실행해야 함
    loop {
        match cap.next_packet() {
            Ok(packet) => {
                let raw = packet.data.to_vec();
                // 채널이 닫히면 (파서 스레드 종료) 루프 종료
                if tx.send(raw).is_err() {
                    info!("채널 닫힘 — 캡처 종료");
                    break;
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                // 타임아웃은 정상 — 계속 시도
                continue;
            }
            Err(e) => {
                error!("패킷 캡처 오류: {e}");
                break;
            }
        }
    }

    Ok(())
}

/// 시스템의 모든 인터페이스 이름을 출력 (디버그용)
pub fn list_interfaces() {
    match Device::list() {
        Ok(devices) => {
            info!("사용 가능한 인터페이스:");
            for d in devices {
                info!("  - {} ({:?})", d.name, d.desc);
            }
        }
        Err(e) => error!("인터페이스 목록 조회 실패: {e}"),
    }
}
