//! Optional direct Mellanox/NVIDIA `mlx5` rdma-core verbs packet I/O seam
//! (`--features mlx5`).
//!
//! Default builds compile with ZERO `libibverbs` / `libmlx5` dynamic
//! dependencies (`make check-userspace-dt-needed` stays clean) and return
//! `PktIoError::DriverUnavailable` if `mlx5` is requested at runtime.
//! Under `--features mlx5` in Phase 1, `open`/`rx_batch`/`tx_batch` also fail
//! closed with `DriverUnavailable` rather than silently blackholing packets
//! until real `rdma-core` verbs SQ/RQ FFI bindings are linked.

use crate::pktio::{HwOffloadCaps, PktBuf, PktIo, PktIoError, PktIoStats};

/// Configuration for a direct `mlx5` verbs queue pair (`ibv_qp` raw packet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mlx5Config {
    pub(crate) ib_dev_name: String,
    pub(crate) ib_port: u8,
    pub(crate) queue_id: u16,
    pub(crate) rq_depth: u16,
    pub(crate) sq_depth: u16,
    pub(crate) enable_mpwqe: bool,
    pub(crate) inline_max_bytes: u16,
}

impl Mlx5Config {
    pub(crate) fn validate(&self) -> Result<(), PktIoError> {
        if self.ib_dev_name.is_empty() {
            return Err(PktIoError::InvalidConfig(
                "mlx5 ib_dev_name must not be empty".into(),
            ));
        }
        if self.ib_port == 0 {
            return Err(PktIoError::InvalidConfig(
                "mlx5 ib_port must be >= 1".into(),
            ));
        }
        if self.rq_depth == 0 || !self.rq_depth.is_power_of_two() {
            return Err(PktIoError::InvalidConfig(
                "mlx5 rq_depth must be a non-zero power of two".into(),
            ));
        }
        if self.sq_depth == 0 || !self.sq_depth.is_power_of_two() {
            return Err(PktIoError::InvalidConfig(
                "mlx5 sq_depth must be a non-zero power of two".into(),
            ));
        }
        Ok(())
    }
}

/// Direct `mlx5` verbs `PktIo` driver handle (Phase-1 compile-time seam).
pub(crate) struct Mlx5PktIo {
    cfg: Mlx5Config,
    stats: PktIoStats,
}

impl Mlx5PktIo {
    pub(crate) fn is_compiled() -> bool {
        cfg!(feature = "mlx5")
    }

    pub(crate) fn open(cfg: Mlx5Config) -> Result<Self, PktIoError> {
        cfg.validate()?;
        let _ = cfg;
        #[cfg(not(feature = "mlx5"))]
        {
            Err(PktIoError::DriverUnavailable {
                driver: "mlx5",
                feature_hint: "rebuild with --features mlx5",
            })
        }
        #[cfg(feature = "mlx5")]
        {
            Err(PktIoError::DriverUnavailable {
                driver: "mlx5",
                feature_hint: "rdma-core mlx5 verbs FFI bindings not yet linked in Phase 1",
            })
        }
    }

    pub(crate) fn ib_dev_name(&self) -> &str {
        &self.cfg.ib_dev_name
    }
}

impl PktIo for Mlx5PktIo {
    #[inline]
    fn driver_name(&self) -> &'static str {
        "mlx5"
    }

    #[inline]
    fn hw_offload_caps(&self) -> HwOffloadCaps {
        HwOffloadCaps {
            rx_csum: true,
            tx_csum: true,
            tcp_gso_v4: true,
            tcp_gso_v6: true,
            udp_uso: false,
            vnet_hdr: false,
            vlan_offload: true,
            zero_copy: true,
            scatter_gather: true,
        }
    }

    fn rx_batch(&mut self, _out: &mut [PktBuf]) -> Result<usize, PktIoError> {
        Err(PktIoError::DriverUnavailable {
            driver: "mlx5",
            feature_hint: "rdma-core mlx5 verbs FFI bindings not linked",
        })
    }

    fn tx_batch(&mut self, _pkts: &[PktBuf]) -> Result<usize, PktIoError> {
        Err(PktIoError::DriverUnavailable {
            driver: "mlx5",
            feature_hint: "rdma-core mlx5 verbs FFI bindings not linked",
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
