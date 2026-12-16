//! #19584: Policy rule GeoIP country & ASN matching helpers split out of
//! `policy.rs` to keep `policy.rs` modular.

use crate::geoip::{
    asn_constraint_matches_for_action, country_constraint_matches_for_action, pack_country_code,
    GeoTableHandle,
};
use crate::policy::SnapshotIntegrityError;
use crate::PolicyRuleSnapshot;
use smallvec::SmallVec;
use std::net::IpAddr;

/// Compiled GeoIP country (packed `u16`) and 32-bit ASN criteria for one
/// `PolicyRule`. `enabled` guards the hot path so rules without GeoIP criteria
/// perform zero atomic loads or trie accesses.
#[derive(Clone, Debug, Default)]
pub(crate) struct PolicyGeoMatch {
    pub(crate) enabled: bool,
    pub(crate) source_country_constrained: bool,
    pub(crate) source_country_excluded: bool,
    pub(crate) source_countries: SmallVec<[u16; 8]>,
    pub(crate) destination_country_constrained: bool,
    pub(crate) destination_country_excluded: bool,
    pub(crate) destination_countries: SmallVec<[u16; 8]>,
    pub(crate) source_asn_constrained: bool,
    pub(crate) source_asn_excluded: bool,
    pub(crate) source_asns: SmallVec<[u32; 8]>,
    pub(crate) destination_asn_constrained: bool,
    pub(crate) destination_asn_excluded: bool,
    pub(crate) destination_asns: SmallVec<[u32; 8]>,
}

impl PolicyGeoMatch {
    /// Build a `PolicyGeoMatch` from a wire `PolicyRuleSnapshot`.
    ///
    /// Fail-closed invariants:
    /// - Malformed country tokens (not 2 ASCII letters) or zero ASNs reject
    ///   the whole snapshot via `SnapshotIntegrityError::InvalidGeoIPMatch`
    ///   rather than silently dropping tokens.
    /// - An orphan `*-excluded` flag with an empty set marks that dimension
    ///   `constrained = true` with an empty slice, which `country_constraint_matches`
    ///   / `asn_constraint_matches` unconditionally evaluate to `false` (fail closed).
    pub(crate) fn from_snapshot(
        rule_id: &str,
        snap: &PolicyRuleSnapshot,
    ) -> Result<Self, SnapshotIntegrityError> {
        let source_countries =
            parse_country_list(rule_id, "source_countries", &snap.source_countries)?;
        let destination_countries = parse_country_list(
            rule_id,
            "destination_countries",
            &snap.destination_countries,
        )?;
        let source_asns = parse_asn_list(rule_id, "source_asns", &snap.source_asns)?;
        let destination_asns = parse_asn_list(rule_id, "destination_asns", &snap.destination_asns)?;

        let source_country_constrained =
            !source_countries.is_empty() || snap.source_country_excluded;
        let destination_country_constrained =
            !destination_countries.is_empty() || snap.destination_country_excluded;
        let source_asn_constrained = !source_asns.is_empty() || snap.source_asn_excluded;
        let destination_asn_constrained =
            !destination_asns.is_empty() || snap.destination_asn_excluded;

        let enabled = source_country_constrained
            || destination_country_constrained
            || source_asn_constrained
            || destination_asn_constrained;

        Ok(Self {
            enabled,
            source_country_constrained,
            source_country_excluded: snap.source_country_excluded,
            source_countries,
            destination_country_constrained,
            destination_country_excluded: snap.destination_country_excluded,
            destination_countries,
            source_asn_constrained,
            source_asn_excluded: snap.source_asn_excluded,
            source_asns,
            destination_asn_constrained,
            destination_asn_excluded: snap.destination_asn_excluded,
            destination_asns,
        })
    }

    #[inline]
    pub(crate) fn matches_for_action(
        &self,
        geo_handle: &GeoTableHandle,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        fail_closed_match: bool,
    ) -> bool {
        let geo = geo_handle.load();
        if self.source_country_constrained {
            let cc = geo.country(src_ip);
            if !country_constraint_matches_for_action(
                geo.has_country_for(src_ip),
                true,
                self.source_country_excluded,
                &self.source_countries,
                cc,
                fail_closed_match,
            ) {
                return false;
            }
        }
        if self.destination_country_constrained {
            let cc = geo.country(dst_ip);
            if !country_constraint_matches_for_action(
                geo.has_country_for(dst_ip),
                true,
                self.destination_country_excluded,
                &self.destination_countries,
                cc,
                fail_closed_match,
            ) {
                return false;
            }
        }
        if self.source_asn_constrained {
            let asn = geo.asn(src_ip);
            if !asn_constraint_matches_for_action(
                geo.has_asn_for(src_ip),
                true,
                self.source_asn_excluded,
                &self.source_asns,
                asn,
                fail_closed_match,
            ) {
                return false;
            }
        }
        if self.destination_asn_constrained {
            let asn = geo.asn(dst_ip);
            if !asn_constraint_matches_for_action(
                geo.has_asn_for(dst_ip),
                true,
                self.destination_asn_excluded,
                &self.destination_asns,
                asn,
                fail_closed_match,
            ) {
                return false;
            }
        }
        true
    }
}

fn parse_country_list(
    rule_id: &str,
    field: &str,
    raw: &[String],
) -> Result<SmallVec<[u16; 8]>, SnapshotIntegrityError> {
    let mut out = SmallVec::with_capacity(raw.len());
    for tok in raw {
        let Some(cc) = pack_country_code(tok) else {
            return Err(SnapshotIntegrityError::InvalidGeoIPMatch {
                context: format!("policy rule {rule_id:?} {field}"),
                reason: format!("invalid country code {tok:?}"),
            });
        };
        out.push(cc);
    }
    Ok(out)
}

fn parse_asn_list(
    rule_id: &str,
    field: &str,
    raw: &[u32],
) -> Result<SmallVec<[u32; 8]>, SnapshotIntegrityError> {
    let mut out = SmallVec::with_capacity(raw.len());
    for &asn in raw {
        if asn == 0 {
            return Err(SnapshotIntegrityError::InvalidGeoIPMatch {
                context: format!("policy rule {rule_id:?} {field}"),
                reason: "ASN 0 is invalid".to_string(),
            });
        }
        out.push(asn);
    }
    Ok(out)
}
