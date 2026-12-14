package userspace

// TailscaleControlRequest is carried in ControlRequest.Tailscale for the
// additive `tailscale_claim`, `tailscale_sync_peers`, `tailscale_drain_punt`,
// `tailscale_inject_derp`, and `tailscale_status` control-socket verbs (#19578, #19619).
type TailscaleControlRequest struct {
	Claim        *TailscaleClaimRequest      `json:"claim,omitempty"`
	PeerSync     *TailscalePeerSyncRequest   `json:"peer_sync,omitempty"`
	DERPInject   *TailscaleDerpInjectRequest `json:"derp_inject,omitempty"`
	MaxPuntDrain uint32                      `json:"max_punt_drain,omitempty"`
}

// TailscaleDerpInjectRequest delivers an inbound DERP-relayed WireGuard
// handshake or transport payload from the Go controller into `userspace-dp` (#19619).
type TailscaleDerpInjectRequest struct {
	FromPubHex string `json:"from_pub_hex"`
	PayloadHex string `json:"payload_hex"`
}

// TailscaleClaimRequest claims/updates the Tailscale UDP transport port and
// AF_XDP fast-path runtime state in `xpf-userspace-dp`.
type TailscaleClaimRequest struct {
	Interface                string `json:"interface"`
	ListenPort               uint16 `json:"listen_port"`
	TransportAddr            string `json:"transport_addr"`
	TransportAddr6           string `json:"transport_addr6"`
	Zone                     string `json:"zone"`
	RoutingInstance          string `json:"routing_instance"`
	NoTransportChecksum      bool   `json:"no_transport_checksum"`
	HARGID                   int32  `json:"ha_rg_id"`
	HAActive                 bool   `json:"ha_active"`
	DERPBulkShed             bool   `json:"derp_bulk_shed"`
	PuntQueueCapacity        uint32 `json:"punt_queue_capacity"`
	LogicalIfindex           int32  `json:"logical_ifindex"`
	Release                  bool   `json:"release"`
	TailscaleLocalPrivkeyHex string `json:"tailscale_local_privkey_hex,omitempty"`
}

// TailscalePeerSyncRequest syncs Tailscale peers, AllowedIPs, endpoints, and
// pre-negotiated WireGuard session keys into `#19592`'s lock-free `WgEngine`.
type TailscalePeerSyncRequest struct {
	Interface string              `json:"interface"`
	Peers     []TailscalePeerWire `json:"peers"`
}

// TailscalePeerWire describes one Tailscale peer pushed to `userspace-dp`.
type TailscalePeerWire struct {
	PublicKeyHex        string   `json:"public_key_hex"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowed_ips"`
	DERPRegion          uint16   `json:"derp_region"`
	LocalIndex          uint32   `json:"local_index"`
	PeerIndex           uint32   `json:"peer_index"`
	TailscaleSendKeyHex string   `json:"tailscale_send_key_hex,omitempty"`
	TailscaleRecvKeyHex string   `json:"tailscale_recv_key_hex,omitempty"`
	Initiator           bool     `json:"initiator"`
	Remove              bool     `json:"remove"`
}

// TailscaleControlResponse is carried in ControlResponse.Tailscale.
type TailscaleControlResponse struct {
	Status *TailscaleStatusWire      `json:"status,omitempty"`
	Punted []TailscalePuntPacketWire `json:"punted,omitempty"`
}

// TailscalePuntPacketWire is one control/DISCO/STUN/handshake frame punted
// from AF_XDP to the Go `pkg/tailscale` controller.
type TailscalePuntPacketWire struct {
	Interface  string `json:"interface"`
	SrcIP      string `json:"src_ip"`
	SrcPort    uint16 `json:"src_port"`
	DstIP      string `json:"dst_ip"`
	DstPort    uint16 `json:"dst_port"`
	Kind       string `json:"kind"`
	PayloadHex string `json:"payload_hex"`
}

// TailscaleStatusWire reports live Tailscale AF_XDP fast-path state and counters.
type TailscaleStatusWire struct {
	Claimed             bool                      `json:"claimed"`
	Interface           string                    `json:"interface"`
	ListenPort          uint16                    `json:"listen_port"`
	Zone                string                    `json:"zone"`
	RoutingInstance     string                    `json:"routing_instance"`
	HARGID              int32                     `json:"ha_rg_id"`
	HAActive            bool                      `json:"ha_active"`
	NoTransportChecksum bool                      `json:"no_transport_checksum"`
	DERPBulkShed        bool                      `json:"derp_bulk_shed"`
	PeerCount           uint32                    `json:"peer_count"`
	WgFastPathRxPackets uint64                    `json:"wg_fastpath_rx_packets"`
	WgFastPathRxBytes   uint64                    `json:"wg_fastpath_rx_bytes"`
	WgFastPathTxPackets uint64                    `json:"wg_fastpath_tx_packets"`
	WgFastPathTxBytes   uint64                    `json:"wg_fastpath_tx_bytes"`
	WgFastPathDrops     uint64                    `json:"wg_fastpath_drops"`
	DiscoAdmitted       uint64                    `json:"disco_admitted"`
	DiscoEvictions      uint64                    `json:"disco_evictions"`
	StunPunted          uint64                    `json:"stun_punted"`
	HandshakePunted     uint64                    `json:"handshake_punted"`
	DERPShed            uint64                    `json:"derp_shed"`
	PuntQueueDepth      uint32                    `json:"punt_queue_depth"`
	PuntQueueDrops      uint64                    `json:"punt_queue_drops"`
	HAStandbyDrops      uint64                    `json:"ha_standby_drops"`
	Peers               []TailscalePeerStatusWire `json:"peers"`
}

// TailscalePeerStatusWire is one per-peer dataplane status row.
type TailscalePeerStatusWire struct {
	PublicKeyHex string   `json:"public_key_hex"`
	Endpoint     string   `json:"endpoint"`
	AllowedIPs   []string `json:"allowed_ips"`
	DERPRegion   uint16   `json:"derp_region"`
	HasSession   bool     `json:"has_session"`
	RxPackets    uint64   `json:"rx_packets"`
	TxPackets    uint64   `json:"tx_packets"`
}
