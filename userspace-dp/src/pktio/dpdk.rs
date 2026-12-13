//! Optional DPDK PMD packet I/O driver seam (`--features dpdk`).
//!
//! Default builds compile with ZERO `libdpdk` / EAL dynamic dependencies
//! (`make check-userspace-dt-needed` stays completely clean) and return a
//! typed `PktIoError::DriverUnavailable` if DPDK is requested at runtime.
//! Under `--features dpdk` in Phase 1, `open`/`rx_batch`/`tx_batch` also fail
//! closed with `DriverUnavailable` rather than silently dropping packets until
//! real EAL/ethdev FFI bindings are linked.

use crate::pktio::{HwOffloadCaps, PktBuf, PktIo, PktIoError, PktIoStats};

/// Configuration for a DPDK PMD port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DpdkConfig {
    pub(crate) pci_addr: String,
    pub(crate) port_id: u16,
    pub(crate) queue_id: u16,
    pub(crate) rx_descriptors: u16,
    pub(crate) tx_descriptors: u16,
    pub(crate) promisc: bool,
    pub(crate) eal_args: Vec<String>,
}

impl DpdkConfig {
    pub(crate) fn validate(&self) -> Result<(), PktIoError> {
        if self.pci_addr.is_empty() {
            return Err(PktIoError::InvalidConfig(
                "dpdk pci_addr must not be empty".into(),
            ));
        }
        if self.rx_descriptors == 0 || !self.rx_descriptors.is_power_of_two() {
            return Err(PktIoError::InvalidConfig(
                "dpdk rx_descriptors must be a non-zero power of two".into(),
            ));
        }
        if self.tx_descriptors == 0 || !self.tx_descriptors.is_power_of_two() {
            return Err(PktIoError::InvalidConfig(
                "dpdk tx_descriptors must be a non-zero power of two".into(),
            ));
        }
        Ok(())
    }
}

/// DPDK PMD `PktIo` driver handle (Phase-1 compile-time seam).
pub(crate) struct DpdkPktIo {
    cfg: DpdkConfig,
    stats: PktIoStats,
}

impl DpdkPktIo {
    pub(crate) fn is_compiled() -> bool {
        cfg!(feature = "dpdk")
    }

    pub(crate) fn open(cfg: DpdkConfig) -> Result<Self, PktIoError> {
        cfg.validate()?;
        let _ = cfg;
        #[cfg(not(feature = "dpdk"))]
        {
            Err(PktIoError::DriverUnavailable {
                driver: "dpdk",
                feature_hint: "rebuild with --features dpdk",
            })
        }
        #[cfg(feature = "dpdk")]
        {
            Err(PktIoError::DriverUnavailable {
                driver: "dpdk",
                feature_hint: "DPDK EAL/ethdev FFI bindings not yet linked in Phase 1",
            })
        }
    }

    pub(crate) fn pci_addr(&self) -> &str {
        &self.cfg.pci_addr
    }
}

impl PktIo for DpdkPktIo {
    #[inline]
    fn driver_name(&self) -> &'static str {
        "dpdk"
    }

    #[inline]
    fn hw_offload_caps(&self) -> HwOffloadCaps {
        HwOffloadCaps {
            rx_csum: true,
            tx_csum: true,
            tcp_gso_v4: true,
            tcp_gso_v6: true,
            udp_uso: true,
            vnet_hdr: false,
            vlan_offload: true,
            zero_copy: true,
            scatter_gather: true,
        }
    }

    fn rx_batch(&mut self, _out: &mut [PktBuf]) -> Result<usize, PktIoError> {
        Err(PktIoError::DriverUnavailable {
            driver: "dpdk",
            feature_hint: "DPDK EAL/ethdev FFI bindings not linked",
        })
    }

    fn tx_batch(&mut self, _pkts: &[PktBuf]) -> Result<usize, PktIoError> {
        Err(PktIoError::DriverUnavailable {
            driver: "dpdk",
            feature_hint: "DPDK EAL/ethdev FFI bindings not linked",
        })
    }

    #[inline]
    fn stats(&self) -> PktIoStats {
        self.stats
    }

    #[inline]
    fn link_up(&self) -> bool {
        false
    }
}
