use super::*;

fn build_nlmsg(msg_type: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let total_len = NLMSG_HDR_LEN + payload.len();
    let aligned = (total_len + 3) & !3;
    let mut buf = vec![0u8; aligned];
    buf[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[NLMSG_HDR_LEN..NLMSG_HDR_LEN + payload.len()].copy_from_slice(payload);
    buf
}

fn sample_key(spi: u32) -> IpsecSaKey {
    ipsec_sa_key(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        spi,
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1)),
    )
    .expect("same-family SA fixture")
}

/// #20226 fail-on-revert: a mid-dump IKE-daemon SA notification (strongSwan /
/// charon `XFRM_MSG_NEWSA`, `UPDSA`, `DELSA`, `EXPIRE`, `FLUSHSA`) carrying a
/// nonzero `nlmsg_seq != dump_seq` with `NLM_F_MULTI == 0` MUST invalidate the
/// active GETSA dump and prevent publishing a stale snapshot that omits the new
/// SA until the 30-second drift timer.
#[test]
fn dump_invalidates_on_nonzero_seq_interleaved_ike_sa_notifications_20226() {
    let retained = sample_key(0x1111_2222);

    for (label, msg_type) in [
        ("NEWSA", XFRM_MSG_NEWSA),
        ("UPDSA", XFRM_MSG_UPDSA),
        ("DELSA", XFRM_MSG_DELSA),
        ("EXPIRE", XFRM_MSG_EXPIRE),
        ("FLUSHSA", XFRM_MSG_FLUSHSA),
    ] {
        let store = IpsecSaStore::new();
        let mut baseline = FastMap::default();
        baseline.insert(
            retained,
            IpsecSaEpoch {
                generation: 1,
                incarnation: 0,
            },
        );
        store.publish_full_dump(baseline);

        let dump_seq = 77u32;
        let charon_req_seq = 9001u32; // nonzero seq echoed by kernel xfrm_notify_sa
        let mut entries = FastMap::default();
        let mut invalid = false;

        // Interleaved multicast SA event from strongSwan/charon (flags == 0, nonzero seq).
        let event = build_nlmsg(msg_type, 0, charon_req_seq, &[]);
        assert_eq!(
            consume_dump_datagram(&store, &mut entries, dump_seq, &event, &mut invalid),
            DumpStep::NeedMore,
            "{label}: must drain through current dump's NLMSG_DONE"
        );
        assert!(
            invalid,
            "{label}: nonzero-seq interleaved IKE SA notification must mark dump_invalid (#20226)"
        );

        // Terminal NLMSG_DONE for the active dump must fail rather than publish
        // the incomplete snapshot.
        let done = build_nlmsg(NLMSG_DONE, NLM_F_MULTI, dump_seq, &[]);
        assert_eq!(
            consume_dump_datagram(&store, &mut entries, dump_seq, &done, &mut invalid),
            DumpStep::Failed,
            "{label}: invalidated dump must return Failed on NLMSG_DONE"
        );
        assert_eq!(
            store.lookup(retained),
            IpsecSaLookup::Hit,
            "{label}: prior published SA snapshot must stay intact until clean retry"
        );
    }
}

/// #20226 negative control: stale `NLM_F_MULTI` dump chunks and `NLMSG_DONE`
/// from an earlier dump sequence must still be ignored without spuriously
/// invalidating the current dump.
#[test]
fn dump_ignores_stale_multi_chunks_from_prior_sequence_20226() {
    let store = IpsecSaStore::new();
    let dump_seq = 88u32;
    let stale_seq = 87u32;
    let mut entries = FastMap::default();
    let mut invalid = false;

    let stale_chunk = build_nlmsg(XFRM_MSG_NEWSA, NLM_F_MULTI, stale_seq, &[]);
    assert_eq!(
        consume_dump_datagram(&store, &mut entries, dump_seq, &stale_chunk, &mut invalid),
        DumpStep::NeedMore
    );
    assert!(
        !invalid,
        "stale NLM_F_MULTI dump chunk from prior seq must not invalidate current dump"
    );

    let stale_done = build_nlmsg(NLMSG_DONE, 0, stale_seq, &[]);
    assert_eq!(
        consume_dump_datagram(&store, &mut entries, dump_seq, &stale_done, &mut invalid),
        DumpStep::NeedMore
    );
    assert!(!invalid);

    let done = build_nlmsg(NLMSG_DONE, NLM_F_MULTI, dump_seq, &[]);
    assert_eq!(
        consume_dump_datagram(&store, &mut entries, dump_seq, &done, &mut invalid),
        DumpStep::Complete
    );
}

/// #20226: an interleaved multicast SA notification whose `msg_seq` collides
/// with the active dump's `seq` (`msg_seq == dump_seq`) MUST STILL invalidate
/// the dump instead of falling past `if msg_seq != seq` and being swallowed.
#[test]
fn dump_invalidates_on_same_seq_interleaved_sa_notifications_20226() {
    let retained = sample_key(0x3333_4444);
    for (label, msg_type) in [
        ("NEWSA", XFRM_MSG_NEWSA),
        ("UPDSA", XFRM_MSG_UPDSA),
        ("DELSA", XFRM_MSG_DELSA),
        ("EXPIRE", XFRM_MSG_EXPIRE),
        ("FLUSHSA", XFRM_MSG_FLUSHSA),
    ] {
        let store = IpsecSaStore::new();
        let mut baseline = FastMap::default();
        baseline.insert(
            retained,
            IpsecSaEpoch {
                generation: 1,
                incarnation: 0,
            },
        );
        store.publish_full_dump(baseline);

        let dump_seq = 77u32;
        let mut entries = FastMap::default();
        let mut invalid = false;

        let event = build_nlmsg(msg_type, 0, dump_seq, &[]);
        assert_eq!(
            consume_dump_datagram(&store, &mut entries, dump_seq, &event, &mut invalid),
            DumpStep::NeedMore,
            "{label}: same-seq interleaved SA event must drain through NLMSG_DONE"
        );
        assert!(
            invalid,
            "{label}: same-seq interleaved SA event must mark dump_invalid (#20226)"
        );

        let done = build_nlmsg(NLMSG_DONE, NLM_F_MULTI, dump_seq, &[]);
        assert_eq!(
            consume_dump_datagram(&store, &mut entries, dump_seq, &done, &mut invalid),
            DumpStep::Failed,
            "{label}: invalidated dump must return Failed on NLMSG_DONE"
        );
        assert_eq!(store.lookup(retained), IpsecSaLookup::Hit);
    }
}
