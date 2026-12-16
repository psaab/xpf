//! Library facade exposing untrusted-wire parser fuzz harnesses for
//! `userspace-dp/fuzz` (`cargo-fuzz`).
//!
//! Kept empty unless `--features fuzz-harness` is enabled so normal
//! `xpf-userspace-dp` release and unit-test builds do not double-compile
//! crate modules or perturb `userspace-dp/lint-baseline.tsv`.

#![cfg_attr(not(feature = "fuzz-harness"), allow(unused))]
#![cfg_attr(feature = "fuzz-harness", allow(dead_code, unused_imports, unused_variables))]

#[cfg(feature = "fuzz-harness")]
#[path = "../src/afxdp/mod.rs"]
mod afxdp;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/dpi/mod.rs"]
mod dpi;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/event_stream/mod.rs"]
mod event_stream;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/pktio/mod.rs"]
mod pktio;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/filter/mod.rs"]
mod filter;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/forwarding_groups/mod.rs"]
mod forwarding_groups;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/geoip/mod.rs"]
mod geoip;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/fragment_assoc/mod.rs"]
mod fragment_assoc;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/fragment_overlap/mod.rs"]
mod fragment_overlap;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/hot_hash_seed.rs"]
mod hot_hash_seed;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/io_uring_write.rs"]
mod io_uring_write;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/ip_proto.rs"]
mod ip_proto;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/l2/mod.rs"]
mod l2;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/lb/mod.rs"]
mod lb;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/mpls/mod.rs"]
mod mpls;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/nat/mod.rs"]
mod nat;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/nat64/mod.rs"]
mod nat64;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/nptv6.rs"]
mod nptv6;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/policy.rs"]
mod policy;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/policy_geo.rs"]
mod policy_geo;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/policy_dpi.rs"]
mod policy_dpi;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/prefix.rs"]
mod prefix;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/prefix_set.rs"]
mod prefix_set;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/protocol/mod.rs"]
mod protocol;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/screen/mod.rs"]
mod screen;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/server/mod.rs"]
mod server;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/session/mod.rs"]
mod session;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/sharded.rs"]
mod sharded;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/slowpath.rs"]
mod slowpath;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/slowpath_reinject_9506.rs"]
mod slowpath_reinject_9506;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/state_writer.rs"]
mod state_writer;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/sync_util.rs"]
mod sync_util;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/tcp_flags.rs"]
mod tcp_flags;
#[cfg(feature = "fuzz-harness")]
#[path = "../src/xsk_ffi.rs"]
mod xsk_ffi;

#[cfg(feature = "fuzz-harness")]
pub(crate) use protocol::*;
#[cfg(feature = "fuzz-harness")]
pub(crate) use server::{Args, PollMode, ServerState, SocketMode, handle_stream};
#[cfg(feature = "fuzz-harness")]
use server::helpers::*;

#[cfg(feature = "fuzz-harness")]
use chrono::Utc;
#[cfg(feature = "fuzz-harness")]
use state_writer::StateWriter;
#[cfg(feature = "fuzz-harness")]
use std::env;
#[cfg(feature = "fuzz-harness")]
use std::fs;
#[cfg(feature = "fuzz-harness")]
use std::os::unix::net::UnixListener;
#[cfg(feature = "fuzz-harness")]
use std::path::Path;
#[cfg(feature = "fuzz-harness")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "fuzz-harness")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "fuzz-harness")]
use std::thread;
#[cfg(feature = "fuzz-harness")]
use std::time::Duration;

#[cfg(feature = "fuzz-harness")]
#[path = "../src/fuzz_targets.rs"]
pub mod fuzz_targets;
