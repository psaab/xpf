//! Control-socket wire shapes for intent-based weighted forwarding groups
//! and BGP/BMP eligibility sync (#19579).

use serde::{Deserialize, Serialize};

use super::null_tolerant_vec;

/// Payload for the `forwarding_groups_install` control verb.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingGroupsInstallRequest {
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub groups: Vec<ForwardingGroupWire>,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub policies: Vec<ForwardingPolicyWire>,
}

/// Wire representation of one named forwarding group.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingGroupWire {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub fallback_drop: bool,
    #[serde(default)]
    pub gated: bool,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub members: Vec<ForwardingGroupMemberWire>,
}

/// Wire representation of one forwarding-group egress member.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingGroupMemberWire {
    #[serde(default)]
    pub id: u16,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub next_hop: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(default)]
    pub weight: u16,
    #[serde(default)]
    pub live: bool,
    #[serde(default)]
    pub eligible: bool,
    #[serde(default)]
    pub elig_tab: u8,
    #[serde(default)]
    pub elig_bit: u32,
}

/// Wire representation of one forwarding policy attached to ingress interfaces.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingPolicyWire {
    #[serde(default)]
    pub name: String,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub interfaces: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub terms: Vec<ForwardingPolicyTermWire>,
}

/// Wire representation of one forwarding policy term.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingPolicyTermWire {
    #[serde(default)]
    pub name: String,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub src_prefixes: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub dst_prefixes: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub protocols: Vec<u8>,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub src_ports: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub dst_ports: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub app_ids: Vec<u32>,
    #[serde(default)]
    pub group_index: i32,
}

/// Payload for the `forwarding_groups_elig` control verb.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingGroupsEligRequest {
    #[serde(default)]
    pub table_id: u8,
    #[serde(default)]
    pub state: String,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub entries: Vec<ForwardingGroupEligEntryWire>,
}

/// One prefix -> 31-bit peer eligibility mask entry.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingGroupEligEntryWire {
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub mask: u32,
}

/// Payload returned by the `forwarding_groups_stats` control verb.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingGroupsStatsResponse {
    #[serde(default)]
    pub redecided: u64,
    #[serde(default)]
    pub app_resteered: u64,
    #[serde(default)]
    pub app_rewalks: u64,
    #[serde(default)]
    pub no_member_drops: u64,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub groups: Vec<ForwardingGroupStatsWire>,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub members: Vec<ForwardingGroupMemberStatsWire>,
    #[serde(
        default,
        deserialize_with = "null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub terms: Vec<ForwardingGroupTermStatsWire>,
}

/// Per-group counter snapshot.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingGroupStatsWire {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub hits: u64,
    #[serde(default)]
    pub fallbacks: u64,
    #[serde(default)]
    pub drops: u64,
}

/// Per-member counter snapshot.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingGroupMemberStatsWire {
    #[serde(default)]
    pub id: u16,
    #[serde(default)]
    pub pkts: u64,
    #[serde(default)]
    pub bytes: u64,
}

/// Per-policy-term counter snapshot (#20273).
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub(crate) struct ForwardingGroupTermStatsWire {
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub term: String,
    #[serde(default)]
    pub hits: u64,
}
