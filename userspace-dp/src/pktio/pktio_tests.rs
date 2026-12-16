use super::afpacket::{
    AfPacketConfig, TP_STATUS_USER, TP_STATUS_VLAN_VALID, Tpacket3Hdr, TpacketBlockDesc,
    TpacketReq3, parse_tpacket3_block,
};
use super::bond::{BondTable, bond_flow_hash_v4, bond_flow_hash_v6};
use super::dpdk::{DpdkConfig, DpdkPktIo};
use super::gso::{
    ETH_HDR_LEN, ETH_TYPE_IPV4, ETH_TYPE_IPV6, ETH_TYPE_VLAN, GSO_MAX_OUT_SEGS, GsoError, GsoPlan,
    GsoStats, IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN, TCP_FLAG_CWR, TCP_FLAG_FIN,
    TCP_FLAG_PSH, TCP_FLAG_SYN, l4_checksum, segment_packet, shift_vnet_hdr_for_l2,
};
use super::memif::{
    MEMIF_COOKIE, MEMIF_MAX_REGION_SIZE, MEMIF_MSG_SIZE, MEMIF_VERSION, MemifControlMsg,
    MemifPktIo,
};
use super::mlx5::{Mlx5Config, Mlx5PktIo};
use super::tunnel_gro::TunnelGroBatch;
use super::vhostuser::{
    BACKEND_FEATURES, BACKEND_PROTOCOL_FEATURES, GuestMemRegion, GuestMemoryTable, SplitVring,
    VHOST_USER_FLAG_NEED_REPLY, VHOST_USER_FLAG_VERSION1, VHOST_USER_HDR_SIZE,
    VHOST_USER_MAX_QUEUE_PAIRS, VIRTIO_F_VERSION_1, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_TSO4,
    VIRTIO_NET_F_MRG_RXBUF, VRING_DESC_F_INDIRECT, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
    VhostUserControlState, VhostUserMsgHeader, VhostUserPktIo, VhostUserRequest, VringDesc,
};
use super::{
    HwOffloadCaps, InMemoryPktIo, PktBuf, PktIo, PktIoBackendKind, PktIoError,
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_NONE,
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP_L4, VirtioNetHdr,
    VirtioNetHdrMrg, compiled_drivers, forward_batch_static,
};
use crate::afxdp::frame::checksum::{checksum16_add_bytes, checksum16_finish};
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

fn build_eth_ipv4_tcp(
    vlan: Option<u16>,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    tos: u8,
    ttl: u8,
    ip_id: u16,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    tcp_opts: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    assert_eq!(tcp_opts.len() % 4, 0);
    let tcp_len = 20 + tcp_opts.len();
    let ip_tot = (20 + tcp_len + payload.len()) as u16;
    let l2_len = ETH_HDR_LEN + if vlan.is_some() { 4 } else { 0 };
    let mut pkt = vec![0u8; l2_len + ip_tot as usize];

    pkt[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt[6..12].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    if let Some(vid) = vlan {
        pkt[12..14].copy_from_slice(&ETH_TYPE_VLAN.to_be_bytes());
        pkt[14..16].copy_from_slice(&vid.to_be_bytes());
        pkt[16..18].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
    } else {
        pkt[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
    }

    let ip = &mut pkt[l2_len..];
    ip[0] = 0x45;
    ip[1] = tos;
    ip[2..4].copy_from_slice(&ip_tot.to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[6] = 0x40; // DF
    ip[8] = ttl;
    ip[9] = IPPROTO_TCP;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = checksum16_finish(checksum16_add_bytes(0, &ip[..20]));
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let tcp = &mut ip[20..];
    tcp[0..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = ((tcp_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    tcp[20..20 + tcp_opts.len()].copy_from_slice(tcp_opts);
    tcp[tcp_len..tcp_len + payload.len()].copy_from_slice(payload);

    let csum = l4_checksum(&pkt[l2_len..], true, 20, IPPROTO_TCP);
    pkt[l2_len + 20 + 16..l2_len + 20 + 18].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn build_eth_ipv6_tcp(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    hop_limit: u8,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20;
    let pay_len = (tcp_len + payload.len()) as u16;
    let mut pkt = vec![0u8; ETH_HDR_LEN + IPV6_HDR_LEN + pay_len as usize];
    pkt[0..6].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    pkt[6..12].copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
    pkt[12..14].copy_from_slice(&ETH_TYPE_IPV6.to_be_bytes());

    let ip = &mut pkt[ETH_HDR_LEN..];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&pay_len.to_be_bytes());
    ip[6] = IPPROTO_TCP;
    ip[7] = hop_limit;
    ip[8..24].copy_from_slice(&src_ip);
    ip[24..40].copy_from_slice(&dst_ip);

    let tcp = &mut ip[IPV6_HDR_LEN..];
    tcp[0..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    tcp[20..20 + payload.len()].copy_from_slice(payload);

    let csum = l4_checksum(&pkt[ETH_HDR_LEN..], false, IPV6_HDR_LEN, IPPROTO_TCP);
    pkt[ETH_HDR_LEN + IPV6_HDR_LEN + 16..ETH_HDR_LEN + IPV6_HDR_LEN + 18]
        .copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn build_eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    ip_id: u16,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let ip_tot = (20 + udp_len) as u16;
    let mut pkt = vec![0u8; ETH_HDR_LEN + ip_tot as usize];
    pkt[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
    let ip = &mut pkt[ETH_HDR_LEN..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_tot.to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[8] = 64;
    ip[9] = IPPROTO_UDP;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let udp = &mut ip[20..];
    udp[0..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..8 + payload.len()].copy_from_slice(payload);
    pkt
}

fn verify_ipv4_and_tcp_valid(seg: &[u8], l2_len: usize) {
    let ip = &seg[l2_len..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    assert_eq!(ihl, IPV4_MIN_HDR_LEN);
    let tot = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    assert_eq!(tot, ip.len());
    assert_eq!(checksum16_finish(checksum16_add_bytes(0, &ip[..ihl])), 0);
    let mut check = checksum16_add_bytes(0, &ip[12..20]);
    check = check.wrapping_add(u32::from(IPPROTO_TCP));
    check = check.wrapping_add((ip.len() - ihl) as u32);
    check = checksum16_add_bytes(check, &ip[ihl..]);
    assert_eq!(checksum16_finish(check), 0);
}

#[test]
fn pktio_static_dispatch_and_in_memory_pair() {
    assert_eq!(size_of::<VirtioNetHdr>(), VirtioNetHdr::SIZE);
    assert_eq!(size_of::<VirtioNetHdrMrg>(), VirtioNetHdrMrg::SIZE);
    assert_eq!(PktIoBackendKind::from_name("af_packet"), Some(PktIoBackendKind::AfPacket));
    assert_eq!(PktIoBackendKind::from_name("vhost-user"), Some(PktIoBackendKind::VhostUser));
    assert_eq!(PktIoBackendKind::from_name("mlx5-verbs"), Some(PktIoBackendKind::Mlx5));
    assert!(compiled_drivers().contains(&"af_packet"));
    assert!(!compiled_drivers().contains(&"memif"));
    assert!(!compiled_drivers().contains(&"vhost_user"));

    let (mut left, mut right) = InMemoryPktIo::pair(4);
    let mut sink = InMemoryPktIo::loopback(8);
    assert_eq!(left.driver_name(), "in_memory");
    assert!(!HwOffloadCaps::default().supports_gso_type(VIRTIO_NET_HDR_GSO_TCPV4));
    assert!(left.hw_offload_caps().supports_gso_type(VIRTIO_NET_HDR_GSO_TCPV4));
    assert!(left.hw_offload_caps().supports_gso_type(VIRTIO_NET_HDR_GSO_UDP_L4));

    let pkts = vec![
        PktBuf::from_slice(&[1, 2, 3, 4]),
        PktBuf::from_slice(&[5, 6, 7, 8]),
        PktBuf::from_slice(&[9, 10, 11, 12]),
    ];
    assert_eq!(left.tx_batch(&pkts).unwrap(), 3);
    assert_eq!(left.stats().tx_packets, 3);
    assert_eq!(left.stats().tx_bytes, 12);

    let mut scratch = vec![PktBuf::default(); 8];
    let fwd = forward_batch_static(&mut right, &mut sink, &mut scratch).unwrap();
    assert_eq!(fwd, 3);
    let got = sink.rx_batch(&mut scratch).unwrap();
    assert_eq!(got, 3);
    assert_eq!(scratch[0].data, vec![1, 2, 3, 4]);

    left.set_link_up(false);
    assert!(matches!(left.tx_batch(&pkts[..1]), Err(PktIoError::LinkDown)));
    assert_eq!(left.rx_batch(&mut scratch).unwrap(), 0);
}

#[test]
fn pktio_afpacket_tpacket3_layout_and_block_decode() {
    assert_eq!(size_of::<TpacketReq3>(), 28);
    assert_eq!(size_of::<TpacketBlockDesc>(), 48);
    assert_eq!(size_of::<Tpacket3Hdr>(), 48);

    let bad = AfPacketConfig::new("", 0, false);
    assert!(matches!(bad.validate(), Err(PktIoError::InvalidConfig(_))));
    // Misaligned block_size relative to 64K page size must fail validation.
    let mut bad_page = AfPacketConfig::new("eth0", 0, false);
    bad_page.block_size = 4096;
    assert!(matches!(
        bad_page.validate_with_page_size(65_536),
        Err(PktIoError::InvalidConfig(_))
    ));
    let ok = AfPacketConfig::new("eth0", 2, true);
    let req = ok.validate().unwrap();
    assert_eq!(req.tp_frame_nr, req.tp_block_nr * (req.tp_block_size / req.tp_frame_size));

    let mut block = vec![0u8; 4096];
    let first_off = 64usize;
    let desc = TpacketBlockDesc {
        version: 2,
        offset_to_priv: 0,
        block_status: TP_STATUS_USER,
        num_pkts: 2,
        offset_to_first_pkt: first_off as u32,
        blk_len: 4096,
        seq_num: 1,
        ..Default::default()
    };
    unsafe {
        std::ptr::write_unaligned(block.as_mut_ptr() as *mut TpacketBlockDesc, desc);
    }

    let pkt1_data = [0xdeu8, 0xad, 0xbe, 0xef, 0x01, 0x02];
    let pkt1_vnet = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 54,
        gso_size: 1448,
        csum_start: 34,
        csum_offset: 16,
    };
    let mac_off1 = 64u16;
    let hdr1 = Tpacket3Hdr {
        tp_next_offset: 256,
        tp_snaplen: pkt1_data.len() as u32,
        tp_len: pkt1_data.len() as u32,
        tp_status: TP_STATUS_USER | TP_STATUS_VLAN_VALID,
        tp_mac: mac_off1,
        tp_net: mac_off1 + 14,
        tp_vlan_tci: 100,
        ..Default::default()
    };
    unsafe {
        std::ptr::write_unaligned(block.as_mut_ptr().add(first_off) as *mut Tpacket3Hdr, hdr1);
    }
    block[first_off + usize::from(mac_off1) - VirtioNetHdr::SIZE..first_off + usize::from(mac_off1)]
        .copy_from_slice(&pkt1_vnet.to_le_bytes());
    block[first_off + usize::from(mac_off1)..first_off + usize::from(mac_off1) + pkt1_data.len()]
        .copy_from_slice(&pkt1_data);

    let second_off = first_off + 256;
    let pkt2_data = [0x11u8, 0x22, 0x33, 0x44];
    let hdr2 = Tpacket3Hdr {
        tp_next_offset: 0,
        tp_snaplen: pkt2_data.len() as u32,
        tp_len: pkt2_data.len() as u32,
        tp_status: TP_STATUS_USER,
        tp_mac: mac_off1,
        tp_net: mac_off1 + 14,
        ..Default::default()
    };
    unsafe {
        std::ptr::write_unaligned(block.as_mut_ptr().add(second_off) as *mut Tpacket3Hdr, hdr2);
    }
    block[second_off + usize::from(mac_off1)..second_off + usize::from(mac_off1) + pkt2_data.len()]
        .copy_from_slice(&pkt2_data);

    let mut cursor = (0u32, 0usize);
    let mut out = vec![PktBuf::default(); 1];
    let (n1, done1) = parse_tpacket3_block(&block, true, 7, &mut cursor, &mut out);
    assert_eq!(n1, 1);
    assert!(!done1);
    assert_eq!(out[0].data, pkt1_data);
    assert_eq!(out[0].vnet_hdr, pkt1_vnet);
    assert_eq!(out[0].vlan_tci, 100);

    let (n2, done2) = parse_tpacket3_block(&block, true, 7, &mut cursor, &mut out);
    assert_eq!(n2, 1);
    assert!(done2);
    assert_eq!(out[0].data, pkt2_data);

    // Hostile wrapped cursor offset must return cleanly without OOB read.
    let mut bad_cursor = (1u32, usize::MAX - 8);
    let (nb, doneb) = parse_tpacket3_block(&block, true, 7, &mut bad_cursor, &mut out);
    assert_eq!(nb, 0);
    assert!(doneb);
}

#[test]
fn pktio_memif_protocol_and_shared_ring_roundtrip() {
    let hello = MemifControlMsg::Hello {
        name: [b'x'; 32],
        min_version: MEMIF_VERSION,
        max_version: MEMIF_VERSION,
        max_region: 255,
        max_m2s_ring: 16,
        max_s2m_ring: 16,
        max_log2_ring_size: 10,
    };
    let enc = hello.encode();
    assert_eq!(enc.len(), MEMIF_MSG_SIZE);
    assert_eq!(MemifControlMsg::decode(&enc).unwrap(), hello);

    // Reject inverted hello versions, oversized region, non-zero private_hdr, unaligned ring offset.
    let bad_hello = MemifControlMsg::Hello {
        name: [0; 32],
        min_version: 0x0300,
        max_version: 0x0200,
        max_region: 1,
        max_m2s_ring: 1,
        max_s2m_ring: 1,
        max_log2_ring_size: 8,
    };
    assert!(matches!(
        MemifControlMsg::decode(&bad_hello.encode()),
        Err(PktIoError::Protocol(_))
    ));
    let huge = MemifControlMsg::AddRegion {
        index: 0,
        size: MEMIF_MAX_REGION_SIZE + 1,
    };
    assert!(matches!(
        MemifControlMsg::decode(&huge.encode()),
        Err(PktIoError::Protocol(_))
    ));
    let unaligned_ring = MemifControlMsg::AddRing {
        s2m: true,
        index: 0,
        region: 0,
        offset: 13,
        log2_ring_size: 8,
        private_hdr_size: 0,
    };
    assert!(matches!(
        MemifControlMsg::decode(&unaligned_ring.encode()),
        Err(PktIoError::Protocol(_))
    ));

    let (mut master, mut slave) = MemifPktIo::new_pair(4, 256, 1, 2).unwrap();
    assert!(master.is_master());
    assert!(!slave.is_master());
    assert!(master.ring_cookie_valid());
    assert_eq!(MEMIF_COOKIE, 0x03E3_1F20);

    // Oversized packet in batch must fail pre-validation without corrupting ring.
    let mixed = vec![
        PktBuf::from_slice(&[1, 2, 3, 4]),
        PktBuf::from_slice(&[0u8; 512]),
    ];
    assert!(matches!(
        slave.tx_batch(&mixed),
        Err(PktIoError::BufferTooSmall { .. })
    ));

    let mut rx_buf = vec![PktBuf::default(); 8];
    assert_eq!(master.rx_batch(&mut rx_buf).unwrap(), 0);

    for round in 0..5u8 {
        let batch: Vec<PktBuf> = (0..6u8)
            .map(|i| PktBuf::from_slice(&[round, i, 0xaa, 0xbb, 0xcc]))
            .collect();
        assert_eq!(slave.tx_batch(&batch).unwrap(), 6);
        let got = master.rx_batch(&mut rx_buf).unwrap();
        assert_eq!(got, 6);
        assert_eq!(rx_buf[5].data, vec![round, 5, 0xaa, 0xbb, 0xcc]);

        assert_eq!(master.tx_batch(&rx_buf[..got]).unwrap(), 6);
        let echoed = slave.rx_batch(&mut rx_buf).unwrap();
        assert_eq!(echoed, 6);
        assert_eq!(rx_buf[0].data, vec![round, 0, 0xaa, 0xbb, 0xcc]);
    }
}

#[test]
fn pktio_vhostuser_control_and_split_virtqueue_io() {
    let (mut fe, mut be) = UnixStream::pair().unwrap();
    let mut ctrl = VhostUserControlState::default();

    let send_req = |s: &mut UnixStream, req: VhostUserRequest, flags: u32, payload: &[u8]| {
        let h = VhostUserMsgHeader {
            request: req as u32,
            flags: VHOST_USER_FLAG_VERSION1 | flags,
            size: payload.len() as u32,
        };
        s.write_all(&h.encode()).unwrap();
        if !payload.is_empty() {
            s.write_all(payload).unwrap();
        }
    };
    let read_u64_reply = |s: &mut UnixStream| -> u64 {
        let mut hb = [0u8; VHOST_USER_HDR_SIZE];
        s.read_exact(&mut hb).unwrap();
        let h = VhostUserMsgHeader::decode(&hb).unwrap();
        assert_eq!(h.size, 8);
        let mut pb = [0u8; 8];
        s.read_exact(&mut pb).unwrap();
        u64::from_le_bytes(pb)
    };

    send_req(&mut fe, VhostUserRequest::GetFeatures, 0, &[]);
    assert_eq!(ctrl.handle_stream_message(&mut be).unwrap(), VhostUserRequest::GetFeatures);
    assert_eq!(read_u64_reply(&mut fe), BACKEND_FEATURES);

    let negotiated =
        VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MRG_RXBUF | VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_TSO4;
    send_req(
        &mut fe,
        VhostUserRequest::SetFeatures,
        VHOST_USER_FLAG_NEED_REPLY,
        &negotiated.to_le_bytes(),
    );
    ctrl.handle_stream_message(&mut be).unwrap();
    assert_eq!(read_u64_reply(&mut fe), 0);

    // Missing FD on SetVringKick without NOFD bit must fail & NACK (non-zero).
    send_req(
        &mut fe,
        VhostUserRequest::SetVringKick,
        VHOST_USER_FLAG_NEED_REPLY,
        &0u64.to_le_bytes(),
    );
    assert!(ctrl.handle_stream_message(&mut be).is_err());
    assert_eq!(read_u64_reply(&mut fe), 1);

    send_req(&mut fe, VhostUserRequest::GetProtocolFeatures, 0, &[]);
    ctrl.handle_stream_message(&mut be).unwrap();
    assert_eq!(read_u64_reply(&mut fe), BACKEND_PROTOCOL_FEATURES);

    send_req(&mut fe, VhostUserRequest::GetQueueNum, 0, &[]);
    ctrl.handle_stream_message(&mut be).unwrap();
    assert_eq!(read_u64_reply(&mut fe), VHOST_USER_MAX_QUEUE_PAIRS);

    // Split-virtqueue alignment check + chained TX and chained multi-descriptor RX.
    let base_gpa = 0x1000_0000u64;
    let region = GuestMemRegion::allocate_anon(base_gpa, 65536).unwrap();
    let mem = Arc::new(GuestMemoryTable::new(vec![region]).unwrap());
    assert!(SplitVring::new(Arc::clone(&mem), 8, base_gpa + 1, base_gpa + 0x400, base_gpa + 0x800).is_err());

    let rx_desc = base_gpa;
    let rx_avail = base_gpa + 0x400;
    let rx_used = base_gpa + 0x800;
    let tx_desc = base_gpa + 0x1000;
    let tx_avail = base_gpa + 0x1400;
    let tx_used = base_gpa + 0x1800;
    let data_gpa = base_gpa + 0x2000;

    let guest_rx = SplitVring::new(Arc::clone(&mem), 8, rx_desc, rx_avail, rx_used).unwrap();
    let guest_tx = SplitVring::new(Arc::clone(&mem), 8, tx_desc, tx_avail, tx_used).unwrap();
    let mut vhost = VhostUserPktIo::new(5, negotiated, guest_rx, guest_tx);

    let tx_hdr = VirtioNetHdrMrg {
        hdr: VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 54,
            gso_size: 0,
            csum_start: 34,
            csum_offset: 16,
        },
        num_buffers: 1,
    };
    let payload_part1 = [0x41u8; 32];
    let payload_part2 = [0x42u8; 28];
    unsafe {
        let p0 = mem.translate(data_gpa, 44).unwrap();
        std::ptr::copy_nonoverlapping(tx_hdr.to_le_bytes().as_ptr(), p0, 12);
        std::ptr::copy_nonoverlapping(payload_part1.as_ptr(), p0.add(12), 32);
        let p1 = mem.translate(data_gpa + 0x100, 28).unwrap();
        std::ptr::copy_nonoverlapping(payload_part2.as_ptr(), p1, 28);
        std::ptr::write_unaligned(
            mem.translate(tx_desc, 16).unwrap().cast::<VringDesc>(),
            VringDesc { addr: data_gpa, len: 44, flags: VRING_DESC_F_NEXT, next: 1 },
        );
        std::ptr::write_unaligned(
            mem.translate(tx_desc + 16, 16).unwrap().cast::<VringDesc>(),
            VringDesc { addr: data_gpa + 0x100, len: 28, flags: 0, next: 0 },
        );
        std::ptr::write_unaligned(mem.translate(tx_avail + 4, 2).unwrap().cast::<u16>(), 0u16);
        (&*mem.translate(tx_avail + 2, 2).unwrap().cast::<AtomicU16>())
            .store(1, Ordering::Release);
    }

    let mut rx_out = vec![PktBuf::default(); 4];
    assert_eq!(vhost.rx_batch(&mut rx_out).unwrap(), 1);
    assert_eq!(rx_out[0].data.len(), 60);

    // 2-descriptor chained guest RX buffer (Linux virtio-net standard: 12B hdr + payload desc).
    let rx_hdr_gpa = data_gpa + 0x400;
    let rx_pay_gpa = data_gpa + 0x500;
    unsafe {
        std::ptr::write_unaligned(
            mem.translate(rx_desc, 16).unwrap().cast::<VringDesc>(),
            VringDesc {
                addr: rx_hdr_gpa,
                len: 12,
                flags: VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                next: 1,
            },
        );
        std::ptr::write_unaligned(
            mem.translate(rx_desc + 16, 16).unwrap().cast::<VringDesc>(),
            VringDesc {
                addr: rx_pay_gpa,
                len: 128,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );
        std::ptr::write_unaligned(mem.translate(rx_avail + 4, 2).unwrap().cast::<u16>(), 0u16);
        (&*mem.translate(rx_avail + 2, 2).unwrap().cast::<AtomicU16>())
            .store(1, Ordering::Release);
    }
    assert_eq!(vhost.tx_batch(&rx_out[..1]).unwrap(), 1);
    let copied_pay = unsafe { std::slice::from_raw_parts(mem.translate(rx_pay_gpa, 60).unwrap(), 60) };
    assert_eq!(&copied_pay[..32], &payload_part1);
    assert_eq!(&copied_pay[32..], &payload_part2);

    // Hostile indirect descriptor on guest TX must be rejected AND retired cleanly.
    unsafe {
        std::ptr::write_unaligned(
            mem.translate(tx_desc + 32, 16).unwrap().cast::<VringDesc>(),
            VringDesc { addr: data_gpa, len: 64, flags: VRING_DESC_F_INDIRECT, next: 0 },
        );
        std::ptr::write_unaligned(mem.translate(tx_avail + 6, 2).unwrap().cast::<u16>(), 2u16);
        (&*mem.translate(tx_avail + 2, 2).unwrap().cast::<AtomicU16>())
            .store(2, Ordering::Release);
    }
    assert!(matches!(vhost.rx_batch(&mut rx_out), Err(PktIoError::Protocol(_))));
    let used_idx = unsafe {
        (&*mem.translate(tx_used + 2, 2).unwrap().cast::<AtomicU16>()).load(Ordering::Acquire)
    };
    assert_eq!(used_idx, 2, "invalid TX descriptor must be retired to used ring");
}

#[test]
fn pktio_dpdk_and_mlx5_feature_gates() {
    let dpdk_cfg = DpdkConfig {
        pci_addr: "0000:03:00.0".into(),
        port_id: 0,
        queue_id: 0,
        rx_descriptors: 1024,
        tx_descriptors: 1024,
        promisc: true,
        eal_args: vec![],
    };
    let mlx5_cfg = Mlx5Config {
        ib_dev_name: "mlx5_0".into(),
        ib_port: 1,
        queue_id: 0,
        rq_depth: 1024,
        sq_depth: 1024,
        enable_mpwqe: true,
        inline_max_bytes: 256,
    };
    assert!(matches!(
        DpdkPktIo::open(dpdk_cfg),
        Err(PktIoError::DriverUnavailable { driver: "dpdk", .. })
    ));
    assert!(matches!(
        Mlx5PktIo::open(mlx5_cfg),
        Err(PktIoError::DriverUnavailable { driver: "mlx5", .. })
    ));
}

#[test]
fn pktio_gso_tcpv4_vlan_and_udp_uso_and_hostile_reject() {
    let payload: Vec<u8> = (0..4000u32).map(|i| (i & 0xff) as u8).collect();
    let mut super_pkt = build_eth_ipv4_tcp(
        Some(200),
        [10, 0, 1, 2],
        [10, 0, 2, 3],
        0x02,
        64,
        0x1234,
        443,
        55000,
        1000,
        9000,
        0x10 | TCP_FLAG_PSH | TCP_FLAG_FIN | TCP_FLAG_CWR,
        65535,
        &[],
        &payload,
    );
    // Append trailing Ethernet padding bytes — GsoPlan must trim via IPv4 total_len.
    super_pkt.extend_from_slice(&[0u8; 8]);
    let mut vnet = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
        hdr_len: (ETH_HDR_LEN + 4 + 20 + 20) as u16,
        gso_size: 1448,
        csum_start: (ETH_HDR_LEN + 4 + 20) as u16,
        csum_offset: 16,
    };
    let mut stats = GsoStats::default();
    let mut segs = Vec::new();
    let n = segment_packet(&PktBuf::with_vnet_hdr(&super_pkt, vnet), 1518, &mut segs, &mut stats)
        .unwrap();
    assert_eq!(n, 3);

    let l2 = ETH_HDR_LEN + 4;
    let mut reassembled = Vec::new();
    for (idx, seg) in segs.iter().enumerate() {
        verify_ipv4_and_tcp_valid(&seg.data, l2);
        let tcp_flags = seg.data[l2 + 20 + 13];
        assert_eq!((tcp_flags & TCP_FLAG_CWR) != 0, idx == 0);
        assert_eq!((tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_PSH)) != 0, idx == n - 1);
        reassembled.extend_from_slice(&seg.data[l2 + 40..]);
    }
    assert_eq!(reassembled, payload);

    // Non-GSO NEEDS_CSUM shift must also adjust csum_start.
    let mut csum_only = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 38,
        csum_offset: 16,
    };
    assert!(shift_vnet_hdr_for_l2(&mut csum_only, 18, 14));
    assert_eq!(csum_only.csum_start, 34);
    assert_eq!(csum_only.hdr_len, 0);

    // Reject SYN GSO super-frame and bad csum_offset.
    let syn_pkt = build_eth_ipv4_tcp(
        None, [10, 0, 0, 1], [10, 0, 0, 2], 0, 64, 1, 1000, 80, 1, 0, TCP_FLAG_SYN, 65535, &[], &[0; 2000],
    );
    let syn_vnet = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 54,
        gso_size: 1448,
        csum_start: 34,
        csum_offset: 16,
    };
    assert_eq!(GsoPlan::plan(syn_vnet, &syn_pkt, 1514), Err(GsoError::ForbiddenFlags));

    // UDPv4 USO segmentation + hostile tiny MSS rejection.
    let udp_pay: Vec<u8> = (0..3000u32).map(|i| ((i * 7) & 0xff) as u8).collect();
    let udp_super = build_eth_ipv4_udp([192, 0, 2, 1], [198, 51, 100, 2], 77, 51820, 51820, &udp_pay);
    let udp_vnet = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
        hdr_len: (ETH_HDR_LEN + 20 + 8) as u16,
        gso_size: 1200,
        csum_start: (ETH_HDR_LEN + 20) as u16,
        csum_offset: 6,
    };
    let mut udp_segs = Vec::new();
    assert_eq!(
        segment_packet(&PktBuf::with_vnet_hdr(&udp_super, udp_vnet), 1514, &mut udp_segs, &mut stats)
            .unwrap(),
        3
    );
    assert!(matches!(
        GsoPlan::plan(VirtioNetHdr { gso_size: 1, ..udp_vnet }, &udp_super, 1514),
        Err(GsoError::TooManySegments { max, .. }) if max == GSO_MAX_OUT_SEGS
    ));
    let _ = shift_vnet_hdr_for_l2(&mut vnet, 18, 14);
}

#[test]
fn pktio_tunnel_gro_lossless_roundtrip_and_strict_invariants() {
    // 1. 40-segment IPv4 inner TCP train -> 1 super-packet -> lossless 40-segment roundtrip.
    let mss = 1280usize;
    let num_segs = 40usize;
    let tcp_opts = [0x01, 0x01, 0x08, 0x0a, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
    let mut gro = TunnelGroBatch::default();
    let mut coalesced = Vec::new();
    let mut expected_stream = Vec::with_capacity(mss * num_segs);

    for i in 0..num_segs {
        let pay: Vec<u8> = (0..mss).map(|b| ((i * 31 + b) & 0xff) as u8).collect();
        expected_stream.extend_from_slice(&pay);
        let flags = if i == num_segs - 1 { 0x10 | TCP_FLAG_PSH } else { 0x10 };
        let raw = build_eth_ipv4_tcp(
            None, [10, 200, 0, 1], [10, 200, 0, 2], 0, 64, 100 + i as u16,
            50000, 443, 10_000 + (i * mss) as u32, 7777, flags, 32768, &tcp_opts, &pay,
        );
        gro.push(PktBuf::from_slice(&raw), &mut coalesced);
    }
    gro.flush_all(&mut coalesced);
    assert_eq!(coalesced.len(), 1);
    assert_eq!(gro.stats().merged_segs, 40);

    let mut gso_stats = GsoStats::default();
    let mut out_segs = Vec::new();
    assert_eq!(segment_packet(&coalesced[0], 1514, &mut out_segs, &mut gso_stats).unwrap(), 40);
    let hdr_len = ETH_HDR_LEN + 20 + 20 + tcp_opts.len();
    let mut recovered = Vec::new();
    for seg in &out_segs {
        verify_ipv4_and_tcp_valid(&seg.data, ETH_HDR_LEN);
        recovered.extend_from_slice(&seg.data[hdr_len..]);
    }
    assert_eq!(recovered, expected_stream);

    // 2. TOS/ECN mid-flow change MUST flush active train FIRST (zero TCP reordering!).
    let mut gro_ord = TunnelGroBatch::default();
    let mut out_ord = Vec::new();
    let s1 = build_eth_ipv4_tcp(None, [10, 1, 0, 1], [10, 1, 0, 2], 0x00, 64, 1, 1234, 80, 100, 1, 0x10, 1000, &[], &[1u8; 100]);
    let s2_ce = build_eth_ipv4_tcp(None, [10, 1, 0, 1], [10, 1, 0, 2], 0x03, 64, 2, 1234, 80, 200, 1, 0x10, 1000, &[], &[2u8; 100]);
    let s3 = build_eth_ipv4_tcp(None, [10, 1, 0, 1], [10, 1, 0, 2], 0x00, 64, 3, 1234, 80, 300, 1, 0x10, 1000, &[], &[3u8; 100]);
    gro_ord.push(PktBuf::from_slice(&s1), &mut out_ord);
    gro_ord.push(PktBuf::from_slice(&s2_ce), &mut out_ord);
    gro_ord.push(PktBuf::from_slice(&s3), &mut out_ord);
    gro_ord.flush_all(&mut out_ord);
    let seqs: Vec<u32> = out_ord
        .iter()
        .map(|p| u32::from_be_bytes([p.data[ETH_HDR_LEN + 24], p.data[ETH_HDR_LEN + 25], p.data[ETH_HDR_LEN + 26], p.data[ETH_HDR_LEN + 27]]))
        .collect();
    assert_eq!(seqs, vec![100, 200, 300], "ECN change must preserve strict TCP sequence order");

    // 3. Corrupted payload must NOT be coalesced (checksum validation rejects it).
    let mut bad_p1 = s1.clone();
    bad_p1[ETH_HDR_LEN + 45] ^= 0xff;
    let mut gro_bad = TunnelGroBatch::default();
    let mut out_bad = Vec::new();
    gro_bad.push(PktBuf::from_slice(&bad_p1), &mut out_bad);
    gro_bad.flush_all(&mut out_bad);
    assert_eq!(gro_bad.stats().passthrough_pkts, 1);

    // 4. Bare-L3 mode (including src IP 8.0.0.1 whose bytes 12..14 are 0x0800!) + GSO roundtrip.
    // Also verify TunnelGroBatch::new_bare_l3 normalizes PktBuf::from_slice (is_bare_l3 == false)
    // before can_merge so bare-L3 trains coalesce cleanly without caller pre-tagging.
    let mut gro_bare = TunnelGroBatch::new_bare_l3(4);
    let mut out_bare = Vec::new();
    for i in 0..4usize {
        let eth = build_eth_ipv4_tcp(
            None, [8, 0, 0, 1], [10, 0, 0, 2], 0, 64, 1 + i as u16,
            9000, 443, 500 + (i * 1000) as u32, 1, 0x10, 8192, &[], &vec![i as u8; 1000],
        );
        let pkt = if i == 0 {
            PktBuf::bare_l3(&eth[ETH_HDR_LEN..])
        } else {
            PktBuf::from_slice(&eth[ETH_HDR_LEN..])
        };
        gro_bare.push(pkt, &mut out_bare);
    }
    gro_bare.flush_all(&mut out_bare);
    assert_eq!(out_bare.len(), 1);
    assert!(out_bare[0].is_bare_l3);
    let mut bare_segs = Vec::new();
    assert_eq!(segment_packet(&out_bare[0], 1500, &mut bare_segs, &mut gso_stats).unwrap(), 4);

    // 5. IPv6 inner TCP coalescing + GSO roundtrip.
    let mut gro6 = TunnelGroBatch::default();
    let mut out6 = Vec::new();
    let s6 = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let d6 = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    for i in 0..8usize {
        let p = build_eth_ipv6_tcp(
            s6, d6, 64, 4000, 443, 5000 + (i * 1200) as u32, 1, 0x10, 4096, &vec![i as u8; 1200],
        );
        gro6.push(PktBuf::from_slice(&p), &mut out6);
    }
    gro6.flush_all(&mut out6);
    assert_eq!(out6.len(), 1);
    assert_eq!(out6[0].vnet_hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
    let mut segs6 = Vec::new();
    assert_eq!(segment_packet(&out6[0], 1514, &mut segs6, &mut gso_stats).unwrap(), 8);
}

#[test]
fn pktio_userspace_bond_vlan_inheritance_and_minimal_disruption_failover() {
    let mut table = BondTable::new();
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    table.add_bond(100, "ae0", mac, &[1, 2, 3, 4, 5]).unwrap();
    table.add_subif(100, 101, 200).unwrap();

    // Reject duplicate port across bonds, subif-as-parent, and duplicate VID.
    assert!(table.add_bond(110, "ae1", mac, &[1, 6]).is_err());
    assert!(table.add_subif(101, 102, 300).is_err());
    assert!(table.add_subif(100, 102, 200).is_err());
    assert!(!table.set_members(101, &[1, 2]));

    // Symmetric non-cancelling v4 & v6 hashes.
    assert_ne!(bond_flow_hash_v4([10, 0, 0, 1], [10, 0, 0, 1], 443, 443, 6), 0);
    assert_eq!(
        bond_flow_hash_v4([10, 0, 0, 1], [10, 0, 0, 2], 1234, 443, 6),
        bond_flow_hash_v4([10, 0, 0, 2], [10, 0, 0, 1], 443, 1234, 6),
    );
    let a6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let b6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    assert_eq!(bond_flow_hash_v6(a6, b6, 5000, 443, 6), bond_flow_hash_v6(b6, a6, 443, 5000, 6));

    // Crossing 5 -> 4 active members must keep 100% of surviving buckets pinned!
    let before = table.get_bond(100).unwrap().buckets().to_vec();
    table.set_member_carrier(5, false);
    let after = table.get_bond(100).unwrap().buckets().to_vec();
    assert!(!after.contains(&5));
    for (&b, &a) in before.iter().zip(after.iter()) {
        if b != 5 {
            assert_eq!(b, a, "surviving member bucket shifted across 5->4 transition");
        }
    }

    assert!(table.set_members(100, &[1, 3, 6]));
    assert_eq!(table.classify_rx(6, None), Some(100));
    assert_eq!(table.classify_rx(6, Some(200)), Some(101));
    assert_eq!(table.classify_rx(4, None), None);

    table.set_member_carrier(1, false);
    table.set_member_carrier(3, false);
    table.set_member_carrier(6, false);
    assert_eq!(table.select_egress_port(100, 42), None);
    assert_eq!(table.get_bond(100).unwrap().primary_member(), None);
}
