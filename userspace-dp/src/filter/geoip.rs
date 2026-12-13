//! #19584: Firewall filter term GeoIP compiler helper split out of
//! `filter/compiler.rs`.

use super::{FirewallTermSnapshot, SnapshotIntegrityError, TermGeoMatch, TermMatchExtra};

/// Attach a loaded `GeoTable` guard to `TermMatchExtra` without duplicating
/// match boilerplate across filter evaluators (#19584).
#[inline(always)]
pub(in crate::filter) fn with_filter_geo<'a, 'b>(
    extra: TermMatchExtra<'a>,
    geo: Option<&'b std::sync::Arc<crate::geoip::GeoTable>>,
) -> TermMatchExtra<'b>
where
    'a: 'b,
{
    match geo {
        Some(g) => extra.with_geo(g),
        None => extra,
    }
}

/// Compile a firewall filter term's GeoIP country & ASN match sets.
/// Fails the snapshot closed on malformed country codes or zero ASNs rather
/// than silently dropping invalid tokens.
pub(super) fn build_term_geo_match(
    family: &str,
    filter_name: &str,
    snap: &FirewallTermSnapshot,
) -> Result<TermGeoMatch, SnapshotIntegrityError> {
    let term_ctx = |field: &str| {
        format!(
            "firewall family {family} filter {filter_name:?} term {:?} {field}",
            snap.name
        )
    };

    let (source_country_constrained, source_country_except, src_cc_raw, src_cc_field) =
        if !snap.source_countries.is_empty() {
            (
                true,
                false,
                snap.source_countries.as_slice(),
                "source_countries",
            )
        } else if !snap.source_countries_except.is_empty() {
            (
                true,
                true,
                snap.source_countries_except.as_slice(),
                "source_countries_except",
            )
        } else {
            (false, false, &[][..], "")
        };
    let source_countries = parse_term_countries(&term_ctx(src_cc_field), src_cc_raw)?;

    let (dest_country_constrained, dest_country_except, dst_cc_raw, dst_cc_field) =
        if !snap.destination_countries.is_empty() {
            (
                true,
                false,
                snap.destination_countries.as_slice(),
                "destination_countries",
            )
        } else if !snap.destination_countries_except.is_empty() {
            (
                true,
                true,
                snap.destination_countries_except.as_slice(),
                "destination_countries_except",
            )
        } else {
            (false, false, &[][..], "")
        };
    let dest_countries = parse_term_countries(&term_ctx(dst_cc_field), dst_cc_raw)?;

    let (source_asn_constrained, source_asn_except, src_asn_raw, src_asn_field) =
        if !snap.source_asns.is_empty() {
            (true, false, snap.source_asns.as_slice(), "source_asns")
        } else if !snap.source_asns_except.is_empty() {
            (
                true,
                true,
                snap.source_asns_except.as_slice(),
                "source_asns_except",
            )
        } else {
            (false, false, &[][..], "")
        };
    let source_asns = parse_term_asns(&term_ctx(src_asn_field), src_asn_raw)?;

    let (dest_asn_constrained, dest_asn_except, dst_asn_raw, dst_asn_field) =
        if !snap.destination_asns.is_empty() {
            (
                true,
                false,
                snap.destination_asns.as_slice(),
                "destination_asns",
            )
        } else if !snap.destination_asns_except.is_empty() {
            (
                true,
                true,
                snap.destination_asns_except.as_slice(),
                "destination_asns_except",
            )
        } else {
            (false, false, &[][..], "")
        };
    let dest_asns = parse_term_asns(&term_ctx(dst_asn_field), dst_asn_raw)?;

    let enabled = source_country_constrained
        || dest_country_constrained
        || source_asn_constrained
        || dest_asn_constrained;

    Ok(TermGeoMatch {
        enabled,
        source_country_constrained,
        source_country_except,
        source_countries,
        dest_country_constrained,
        dest_country_except,
        dest_countries,
        source_asn_constrained,
        source_asn_except,
        source_asns,
        dest_asn_constrained,
        dest_asn_except,
        dest_asns,
    })
}

fn parse_term_countries(
    ctx: &str,
    raw: &[String],
) -> Result<smallvec::SmallVec<[u16; 8]>, SnapshotIntegrityError> {
    let mut out = smallvec::SmallVec::with_capacity(raw.len());
    for tok in raw {
        let Some(cc) = crate::geoip::pack_country_code(tok) else {
            return Err(SnapshotIntegrityError::InvalidGeoIPMatch {
                context: ctx.to_string(),
                reason: format!("invalid country code {tok:?}"),
            });
        };
        out.push(cc);
    }
    Ok(out)
}

fn parse_term_asns(
    ctx: &str,
    raw: &[u32],
) -> Result<smallvec::SmallVec<[u32; 8]>, SnapshotIntegrityError> {
    let mut out = smallvec::SmallVec::with_capacity(raw.len());
    for &asn in raw {
        if asn == 0 {
            return Err(SnapshotIntegrityError::InvalidGeoIPMatch {
                context: ctx.to_string(),
                reason: "ASN 0 is invalid".to_string(),
            });
        }
        out.push(asn);
    }
    Ok(out)
}
