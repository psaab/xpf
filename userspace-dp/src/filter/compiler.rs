// Snapshot/AST → typed Filter compiler extracted from filter.rs (#1049 P2 structural split).
// #6434: `parse_filter_state_with_three_color_preserving` and `parse_term`
// are decomposed into single-responsibility phase helpers (policer template
// loading / term-scoped runtime materialization / filter-table build /
// interface assignment / aggregate recompute / lo0 resolution; marker
// preflight / value-range preflight / address / protocol / cross-field / port /
// action / flex lowering + term assembly). #11333 gives each term its own bucket.

use super::*;
struct PolicerRuntimeTemplate {
    /// Preserve the historical name-derived ID for unreferenced definitions.
    runtime_id: u32,
    id_namespace: &'static [u8],
    state: ThreeColorPolicerState,
}


/// Build the complete FilterState from snapshot data.
///
/// #2505: returns `Err(SnapshotIntegrityError)` when a filter term carries a
/// NON-EMPTY `from protocol` list with a token `ip_proto::proto_number` cannot
/// resolve. Silently dropping it (the pre-fix `filter_map`) was a fail-WIDE
/// security bug — an all-dropped list disabled the protocol match so the term
/// matched every protocol.
pub(crate) fn parse_filter_state(
    filters: &[FirewallFilterSnapshot],
    policers: &[PolicerSnapshot],
    interfaces: &[crate::InterfaceSnapshot],
    lo0_filter_v4: &str,
    lo0_filter_v6: &str,
) -> Result<FilterState, SnapshotIntegrityError> {
    parse_filter_state_with_three_color(
        filters,
        policers,
        &[],
        interfaces,
        lo0_filter_v4,
        lo0_filter_v6,
    )
}

/// Build the complete FilterState from snapshot data, including term-scoped
/// three-color policer runtimes.
pub(crate) fn parse_filter_state_with_three_color(
    filters: &[FirewallFilterSnapshot],
    policers: &[PolicerSnapshot],
    three_color_policers: &[ThreeColorPolicerSnapshot],
    interfaces: &[crate::InterfaceSnapshot],
    lo0_filter_v4: &str,
    lo0_filter_v6: &str,
) -> Result<FilterState, SnapshotIntegrityError> {
    parse_filter_state_with_three_color_preserving(
        filters,
        policers,
        three_color_policers,
        interfaces,
        lo0_filter_v4,
        lo0_filter_v6,
        None,
    )
}

/// Build the complete FilterState while preserving compatible policer
/// token/counter state across snapshot refreshes.
pub(crate) fn parse_filter_state_with_three_color_preserving(
    filters: &[FirewallFilterSnapshot],
    policers: &[PolicerSnapshot],
    three_color_policers: &[ThreeColorPolicerSnapshot],
    interfaces: &[crate::InterfaceSnapshot],
    lo0_filter_v4: &str,
    lo0_filter_v6: &str,
    previous: Option<&FilterState>,
) -> Result<FilterState, SnapshotIntegrityError> {
    parse_filter_state_with_three_color_preserving_and_geo(
        filters,
        policers,
        three_color_policers,
        interfaces,
        lo0_filter_v4,
        lo0_filter_v6,
        previous,
        crate::geoip::GeoTableHandle::new(),
    )
}

/// #19584: build the complete FilterState bound to a shared lock-free
/// [`GeoTableHandle`](crate::geoip::GeoTableHandle) so live GeoIP DB reloads
/// are immediately visible to every compiled filter without rebuilding state.
#[expect(clippy::too_many_arguments, reason = "#19584: matches filter compiler entrypoint shape")]
pub(crate) fn parse_filter_state_with_three_color_preserving_and_geo(
    filters: &[FirewallFilterSnapshot],
    policers: &[PolicerSnapshot],
    three_color_policers: &[ThreeColorPolicerSnapshot],
    interfaces: &[crate::InterfaceSnapshot],
    lo0_filter_v4: &str,
    lo0_filter_v6: &str,
    previous: Option<&FilterState>,
    geo_table: crate::geoip::GeoTableHandle,
) -> Result<FilterState, SnapshotIntegrityError> {
    let mut state = FilterState {
        geo_table,
        ..FilterState::default()
    };
    let mut templates = rustc_hash::FxHashMap::default();
    let mut template_ids = rustc_hash::FxHashSet::default();
    load_three_color_policer_templates(
        &mut templates,
        three_color_policers,
        &mut template_ids,
    );
    lower_single_rate_policer_templates(&mut templates, policers, &mut template_ids);

    // #6540: definedness comes from both wire collections, not runtime
    // presence. A degenerate zero-rate single-rate meter-only policer is
    // deliberately omitted during template lowering, but remains defined.
    let defined_policers: rustc_hash::FxHashSet<&str> = policers
        .iter()
        .map(|p| p.name.as_str())
        .chain(three_color_policers.iter().map(|p| p.name.as_str()))
        .collect();
    let mut used_runtime_ids = rustc_hash::FxHashSet::default();
    build_term_scoped_policer_runtimes(
        &mut state,
        filters,
        &templates,
        previous,
        &mut used_runtime_ids,
    );
    parse_filter_table(&mut state, filters, &defined_policers, previous)?;
    assign_interface_filters(&mut state, interfaces)?;
    recompute_fast_map_aggregates(&mut state);
    state.lo0_filter_v4_fast = resolve_lo0_filter(&state.filters, "inet", lo0_filter_v4)?;
    state.lo0_filter_v6_fast = resolve_lo0_filter(&state.filters, "inet6", lo0_filter_v6)?;

    Ok(state)
}

/// Lower definitions in stable name order into temporary immutable shapes.
/// Term-specific live token buckets are materialized after all definitions are
/// resolved.
fn load_three_color_policer_templates(
    templates: &mut rustc_hash::FxHashMap<String, PolicerRuntimeTemplate>,
    three_color_policers: &[ThreeColorPolicerSnapshot],
    used_runtime_ids: &mut rustc_hash::FxHashSet<u32>,
) {
    let mut three_color = three_color_policers.iter().collect::<Vec<_>>();
    three_color.sort_by(|a, b| a.name.cmp(&b.name));
    for snap in three_color {
        let runtime_id = unique_three_color_policer_runtime_id(&snap.name, used_runtime_ids);
        let state = build_three_color_policer_state(snap)
            .unwrap_or_else(|| ThreeColorPolicerState::fail_closed(snap.color_blind));
        templates.insert(
            snap.name.clone(),
            PolicerRuntimeTemplate {
                runtime_id,
                id_namespace: THREE_COLOR_POLICER_RUNTIME_ID_NAMESPACE,
                state,
            },
        );
    }
}

/// #4514: lower legacy `firewall policer` definitions into the same runtime
/// family as three-color policers. Three-color definitions take precedence for
/// duplicate names. Sorted IDs keep unreferenced status runtimes stable.
fn lower_single_rate_policer_templates(
    templates: &mut rustc_hash::FxHashMap<String, PolicerRuntimeTemplate>,
    policers: &[PolicerSnapshot],
    used_runtime_ids: &mut rustc_hash::FxHashSet<u32>,
) {
    let mut single_rate = policers.iter().collect::<Vec<_>>();
    single_rate.sort_by(|a, b| a.name.cmp(&b.name));
    for snap in single_rate {
        if templates.contains_key(&snap.name) {
            continue;
        }
        let runtime_id = unique_runtime_id(
            single_rate_policer_runtime_id(&snap.name),
            used_runtime_ids,
        );
        let state = match build_single_rate_policer_state(snap) {
            Some(state) => state,
            // A discard or DSCP-remark policer with zero/invalid rate/burst fails
            // closed. A meter-only policer with that shape has no action to enforce,
            // so it remains defined but creates no runtime.
            None if snap.discard_excess || snap.then_action.starts_with("dscp ") => {
                ThreeColorPolicerState::fail_closed(true)
            }
            None => continue,
        };
        templates.insert(
            snap.name.clone(),
            PolicerRuntimeTemplate {
                runtime_id,
                id_namespace: SINGLE_RATE_POLICER_RUNTIME_ID_NAMESPACE,
                state,
            },
        );
    }
}

/// #19447: scope-family key for term-scoped policer runtimes.
/// A `firewall family any filter` compiles into paired `inet` and `inet6`
/// snapshot arms with `origin_family == "any"`. Keying both arms under
/// `"any"` binds them to the exact same `Arc<ThreeColorPolicerRuntime>`
/// so dual-stack traffic shares one configured CIR/CBS bucket (1x
/// aggregate) instead of minting independent per-family buckets (2x).
/// Separately authored `family inet` and `family inet6` filters carry an
/// empty `origin_family` and stay isolated under `"inet"` and `"inet6"`.
fn policer_scope_family(filter: &FirewallFilterSnapshot) -> &str {
    if filter.origin_family == "any" {
        "any"
    } else {
        filter.family.as_str()
    }
}

/// Materialize one runtime per referenced filter term. Existing runtimes are
/// reused only when their scope-derived ID and immutable policer shape match.
/// Definitions with no term reference retain one name-scoped runtime for
/// status compatibility.
fn build_term_scoped_policer_runtimes(
    state: &mut FilterState,
    filters: &[FirewallFilterSnapshot],
    templates: &rustc_hash::FxHashMap<String, PolicerRuntimeTemplate>,
    previous: Option<&FilterState>,
    used_runtime_ids: &mut rustc_hash::FxHashSet<u32>,
) {
    let mut scopes = Vec::new();
    let mut referenced_names = rustc_hash::FxHashSet::<&str>::default();
    for filter in filters {
        let scope_family = policer_scope_family(filter);
        for term in &filter.terms {
            if term.policer.is_empty() {
                continue;
            }
            referenced_names.insert(term.policer.as_str());
            scopes.push(PolicerRuntimeScope::for_term(
                scope_family,
                &filter.name,
                &term.name,
                &term.policer,
            ));
        }
    }
    scopes.sort();
    scopes.dedup();
    for scope in scopes {
        let Some(template) = templates.get(scope.policer_name()) else {
            continue;
        };
        let id = unique_runtime_id(
            term_scoped_policer_runtime_id(template.id_namespace, &scope),
            used_runtime_ids,
        );
        let reused = previous
            .and_then(|previous| previous.three_color_policer_by_scope.get(&scope))
            .filter(|runtime| runtime.reusable_for(id, &template.state))
            .cloned();
        let runtime = reused.unwrap_or_else(|| {
            Arc::new(ThreeColorPolicerRuntime::new_scoped(
                id,
                scope.clone(),
                template.state.fresh_instance(),
            ))
        });
        state
            .three_color_policer_by_scope
            .insert(scope, runtime.clone());
        state.three_color_policers.push(runtime);
    }

    let mut unreferenced = templates
        .iter()
        .filter(|(name, _)| !referenced_names.contains(name.as_str()))
        .collect::<Vec<_>>();
    unreferenced.sort_by(|a, b| a.0.cmp(b.0));
    for (name, template) in unreferenced {
        let scope = PolicerRuntimeScope::unreferenced(name);
        let id = unique_runtime_id(template.runtime_id, used_runtime_ids);
        let reused = previous
            .and_then(|previous| previous.three_color_policer_by_scope.get(&scope))
            .filter(|runtime| runtime.reusable_for(id, &template.state))
            .cloned();
        let runtime = reused.unwrap_or_else(|| {
            Arc::new(ThreeColorPolicerRuntime::new_scoped(
                id,
                scope.clone(),
                template.state.fresh_instance(),
            ))
        });
        state
            .three_color_policer_by_scope
            .insert(scope, runtime.clone());
        state.three_color_policers.push(runtime);
    }
    state.three_color_policers.sort_by_key(|runtime| runtime.id);
}

/// Parse every filter snapshot into a compiled `Filter` keyed by
/// `family:name`. Term compilation fails closed (see `parse_term`), so one
/// unrepresentable term rejects the whole snapshot.
///
/// #15108: `previous` carries the prior compiled state so a term whose
/// (family, filter, ordinal) identity (#16460) and compiled shape are
/// unchanged reuses its `Arc<FilterTermCounter>` instead of minting a
/// fresh zeroed one.
fn parse_filter_table(
    state: &mut FilterState,
    filters: &[FirewallFilterSnapshot],
    defined_policers: &rustc_hash::FxHashSet<&str>,
    previous: Option<&FilterState>,
) -> Result<(), SnapshotIntegrityError> {
    for (filter_idx, snap) in filters.iter().enumerate() {
        let key = qualify_filter_key(&snap.family, &snap.name);
        let scope_family = policer_scope_family(snap);
        let terms = snap
            .terms
            .iter()
            .enumerate()
            .map(|(term_idx, t)| {
                parse_term(
                    t,
                    term_idx as u32,
                    &snap.family,
                    scope_family,
                    &snap.name,
                    &state.three_color_policer_by_scope,
                    defined_policers,
                    previous,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let tss = if terms.len() > tss::DEFAULT_TSS_THRESHOLD {
            Some(Arc::new(tss::TssClassifier::build(&terms, &snap.family)))
        } else {
            None
        };
        let filter = Filter {
            id: filter_idx as u32,
            name: snap.name.clone(),
            family: snap.family.clone(),
            affects_tx_selection: terms
                .iter()
                .any(|term| !term.forwarding_class.is_empty() || term.dscp_rewrite.is_some()),
            affects_route_lookup: terms.iter().any(|term| !term.routing_instance.is_empty()),
            has_counter_terms: terms.iter().any(|term| term.has_count),
            has_log_terms: terms.iter().any(|term| term.log),
            has_terminal_action_terms: terms.iter().any(|term| term.action != FilterAction::Accept),
            has_dscp_match_terms: terms.iter().any(|term| term.dscp_match_enabled),
            has_per_packet_l4_match_terms: terms.iter().any(|term| term.has_per_packet_l4_match()),
            has_three_color_policer_terms: terms
                .iter()
                .any(|term| term.three_color_policer.is_some()),
            tss,
            has_geo_match_terms: terms.iter().any(|term| term.geo.enabled),
            geo_table: state.geo_table.clone(),
            terms,
        };
        state.filters.insert(key, Arc::new(filter));
    }
    Ok(())
}

/// Build per-interface filter assignments: each of the four hooks
/// (inet/inet6 x input/output) resolves its named filter against the
/// compiled table and installs it into the per-ifindex fast map.
///
/// #16059: the fast maps are keyed by `i32` ifindex alone, so two logical
/// units sharing one kernel ifindex (the WireGuard/GRE interface-level
/// tunnel fan-out: `wg0.0`/`wg0.1` resolve to one `wg0` netdev, pinned by
/// `TunnelNameMap`) that name DIFFERENT filters for the same
/// family+direction would silently last-win — the loser's filter never
/// evaluates a packet, order-dependently. Reject the snapshot instead,
/// mirroring the CoS duplicate-unit gate (#11429). Identical names are
/// unambiguous and stay valid; a base-interface row (`is_unit ==
/// Some(false)`) carries no filter fields in the Go snapshot (only unit
/// rows populate them), so it cannot conflict. Unknown-unit rows
/// (`is_unit != Some(false)`, i.e. `Some(true)` or legacy `None`) are
/// included so a legacy snapshot cannot smuggle a conflict past the gate.
/// The per-unit keying alternative was rejected: the hot path keys every
/// filter lookup by bare ifindex (inner unit identity is not carried
/// per-packet for WG/output), so per-unit maps would be dead state.
///
/// #16847: a single claimant is NOT unambiguous. When wg0.1 alone names
/// F2 and wg0.0 names nothing, installing ifindex(wg0)->F2 evaluates
/// every wg0.0 packet through F2 — the sibling that configured no filter
/// is policed/VRF-steered/discarded by a filter it never named, with no
/// warning. Junos binds a filter per-unit; the ifindex-keyed fast map
/// cannot, so a hook is disputed whenever more than one unit row shares
/// its (ifindex, family, direction) and they do not ALL name the same
/// filter, counting an empty name as a claim (rendered `<none>` in the
/// error so the unfiltered sibling is visible). Refuse, mirroring the
/// #16063 shared-tunnel-unit refusal and the #16061 contested-name
/// withdrawal on the identical shape. Exactly one unit row on the
/// ifindex (single-unit device) is unaffected.
///
/// EXCLUSION — GRE input (#10816): GRE decap attributes a shared tunnel
/// identity to the FIRST row in snapshot order BY DESIGN (pinned by
/// `gre_decap_attributes_shared_identity_to_first_sibling_row_10816`).
/// Inheriting GRE units are defined to share one decap identity, so
/// their input filter being shadowed is a decided model with a
/// commit-time advisory (`gre_unit_filter_shadow_10816.go`), NOT an
/// ambiguity this gate may refuse — rejecting it would brick configs
/// #10816 deliberately admits. The discriminator is the snapshot's
/// `tunnel_mode` (threaded from the Go builder at protocol v65: unit
/// stanza mode, else inherited interface mode) — NEVER name shape,
/// because WireGuard is legally configured on `gr-0/0/0` names. For the
/// exempt class the assignment is FIRST-wins (see
/// `resolve_interface_filter`), matching the #10816 winner. Every
/// other arm — WG input/output, GRE output, and non-tunnel shared
/// ifindexes — has no designed winner, so it refuses.
fn assign_interface_filters(
    state: &mut FilterState,
    interfaces: &[crate::InterfaceSnapshot],
) -> Result<(), SnapshotIntegrityError> {
    // #10816 (fold 2): GRE input keeps first-sorting-wins. The
    // discriminator is the snapshot's tunnel MODE — never name shape:
    // WireGuard is legally configured on `gr-0/0/0` names, so a `gr-`
    // prefix test would exempt WG rows (the bug this fold fixes).
    // `tunnel_mode` is the mode the Go builder decided (unit stanza,
    // else inherited interface mode); "" (absent/old) is not GRE, so
    // the gate refuses — fail-closed. First-wins is implemented in
    // `resolve_interface_filter` via `first_wins` below: the assignment
    // loop's later insert must not overwrite the first row's filter.
    let is_gre_input = |iface: &crate::InterfaceSnapshot, direction: &str| {
        direction == "input" && matches!(iface.tunnel_mode.as_str(), "gre" | "ip6gre")
    };
    // (ifindex, family, direction) -> rows seen on that hook, in snapshot
    // order. #16847: every non-base, non-GRE-input row counts, even one
    // naming no filter — an empty name on a shared ifindex is a claim
    // that the unit is unfiltered, which the ifindex-keyed fast map
    // cannot honour alongside a sibling's filter.
    let mut rows_by_hook: rustc_hash::FxHashMap<
        (i32, &'static str, &'static str),
        Vec<(&str, &str)>,
    > = rustc_hash::FxHashMap::default();
    for iface in interfaces {
        if iface.ifindex <= 0 {
            continue;
        }
        let hooks: [(&'static str, &'static str, &str); 4] = [
            ("inet", "input", &iface.filter_input_v4),
            ("inet", "output", &iface.filter_output_v4),
            ("inet6", "input", &iface.filter_input_v6),
            ("inet6", "output", &iface.filter_output_v6),
        ];
        for (family, direction, filter_name) in hooks {
            if iface.is_unit == Some(false) || is_gre_input(iface, direction) {
                continue;
            }
            rows_by_hook
                .entry((iface.ifindex, family, direction))
                .or_default()
                .push((iface.name.as_str(), filter_name));
        }
    }
    // Deterministic refusal: report the disputed hook whose first row
    // appears first in snapshot order (FxHashMap iteration is unordered).
    let mut disputed: Option<(
        usize,
        i32,
        &'static str,
        &'static str,
        (&str, &str),
        (&str, &str),
    )> = None;
    for ((ifindex, family, direction), rows) in &rows_by_hook {
        if rows.len() < 2 || rows.iter().all(|&(_, name)| name == rows[0].1) {
            continue;
        }
        // First row vs the first row that disagrees with it (an empty
        // name disagrees with a named filter and vice versa, #16847).
        let second = rows
            .iter()
            .copied()
            .find(|&(_, name)| name != rows[0].1)
            .expect("disputed hook has a disagreeing row");
        // Snapshot position of the first row, for stable ordering.
        let pos = interfaces
            .iter()
            .position(|i| i.name == rows[0].0)
            .unwrap_or(usize::MAX);
        let candidate = (pos, *ifindex, *family, *direction, rows[0], second);
        if disputed.as_ref().is_none_or(|d| candidate.0 < d.0) {
            disputed = Some(candidate);
        }
    }
    if let Some((_, ifindex, family, direction, first, second)) = disputed {
        let render = |name: &str| {
            if name.is_empty() {
                "<none>".to_string()
            } else {
                name.to_string()
            }
        };
        return Err(
            SnapshotIntegrityError::InterfaceFilterSharedIfindexConflict {
                ifindex,
                family: family.to_string(),
                direction: direction.to_string(),
                first_interface: first.0.to_string(),
                first_filter: render(first.1),
                second_interface: second.0.to_string(),
                second_filter: render(second.1),
            },
        );
    }
    for iface in interfaces {
        if iface.ifindex <= 0 {
            continue;
        }
        if !iface.filter_input_v4.is_empty() {
            resolve_interface_filter(
                &state.filters,
                &mut state.iface_filter_v4_fast,
                iface,
                "inet",
                "input",
                &iface.filter_input_v4,
                is_gre_input(iface, "input"),
            )?;
        }
        if !iface.filter_output_v4.is_empty() {
            resolve_interface_filter(
                &state.filters,
                &mut state.iface_filter_out_v4_fast,
                iface,
                "inet",
                "output",
                &iface.filter_output_v4,
                false,
            )?;
        }
        if !iface.filter_input_v6.is_empty() {
            resolve_interface_filter(
                &state.filters,
                &mut state.iface_filter_v6_fast,
                iface,
                "inet6",
                "input",
                &iface.filter_input_v6,
                is_gre_input(iface, "input"),
            )?;
        }
        if !iface.filter_output_v6.is_empty() {
            resolve_interface_filter(
                &state.filters,
                &mut state.iface_filter_out_v6_fast,
                iface,
                "inet6",
                "output",
                &iface.filter_output_v6,
                false,
            )?;
        }
    }
    Ok(())
}

/// Resolve one interface filter hook into its fast map.
///
/// #3296: the hook may name a filter that is not in the compiled table.
/// Leaving no _fast entry would fall through to the default Accept (and, for
/// an output hook, skip the TX evaluator entirely — no _fast entry AND no
/// needs_tx_eval flag) — a fail-open on a typo'd security hook. Refuse the
/// snapshot instead (the reconcile preflight preserves prior good state).
///
/// #6236 PR-2A: the family-wide aggregates
/// (has_input_tx_selection_v4 / has_input_three_color_policer_v4 /
/// has_output_needs_tx_eval_*) are recomputed from the FINAL fast maps by
/// `recompute_fast_map_aggregates` after the assignment loop, so a
/// duplicate-ifindex last-wins overwrite cannot strand a stale-true
/// aggregate. Do not OR them in here.
///
/// #6236 PR-2B: the per-interface capability sets
/// (affects_route_lookup / has_dscp_match / has_per_packet_l4_match /
/// iface_filter_out_*_needs_tx_eval) are gone — the accessors read the flag
/// off the fast map entry (`Filter::needs_tx_eval()` for the output hooks),
/// so populating the fast map here is the only per-interface work.
fn resolve_interface_filter(
    filters: &rustc_hash::FxHashMap<String, Arc<Filter>>,
    fast_map: &mut rustc_hash::FxHashMap<i32, Arc<Filter>>,
    iface: &crate::InterfaceSnapshot,
    family: &'static str,
    direction: &'static str,
    filter_name: &str,
    first_wins: bool,
) -> Result<(), SnapshotIntegrityError> {
    let key = qualify_filter_key(family, filter_name);
    if let Some(filter) = filters.get(&key) {
        // #16059 fold 2 (#10816): GRE-input rows are first-wins — the
        // first row in snapshot order owns the shared key; a later
        // sibling must not overwrite it (plain insert was last-wins,
        // which silently reversed the #10816 winner).
        if first_wins {
            fast_map.entry(iface.ifindex).or_insert_with(|| filter.clone());
        } else {
            fast_map.insert(iface.ifindex, filter.clone());
        }
        return Ok(());
    }
    Err(SnapshotIntegrityError::MissingFilterRef {
        interface: iface.name.clone(),
        family: family.to_string(),
        direction: direction.to_string(),
        filter: filter_name.to_string(),
    })
}

/// #6236 PR-2A: recompute the family-wide aggregates from the FINAL fast
/// maps, NOT monotonically inside the assignment loop. The fast maps
/// overwrite last-wins on a duplicate ifindex, so a positive filter followed
/// by a non-sensitive filter at the same ifindex must NOT leave a stale-true
/// aggregate. Deriving every aggregate from `values().any(..)` over the final
/// map makes it agree with the filter the hot path actually evaluates (the
/// last-wins entry). For the common unique-ifindex case this is bit-identical
/// to the old in-loop OR. `has_output_needs_tx_eval_*` is the aggregate that
/// subsumes both `has_output_tx_selection_*` and the
/// `iface_filter_out_*_needs_tx_eval` set non-emptiness for the global gate.
fn recompute_fast_map_aggregates(state: &mut FilterState) {
    state.has_input_tx_selection_v4 = state
        .iface_filter_v4_fast
        .values()
        .any(|f| f.affects_tx_selection);
    state.has_input_tx_selection_v6 = state
        .iface_filter_v6_fast
        .values()
        .any(|f| f.affects_tx_selection);
    state.has_input_three_color_policer_v4 = state
        .iface_filter_v4_fast
        .values()
        .any(|f| f.has_three_color_policer_terms);
    state.has_input_three_color_policer_v6 = state
        .iface_filter_v6_fast
        .values()
        .any(|f| f.has_three_color_policer_terms);
    // #6236 PR-2B: `has_output_tx_selection_v*` is deleted — the global TX gate
    // reads only `has_output_needs_tx_eval_*` (which is a superset), so the
    // `affects_tx_selection`-only aggregate is no longer computed.
    state.has_output_needs_tx_eval_v4 = state
        .iface_filter_out_v4_fast
        .values()
        .any(|f| f.needs_tx_eval());
    state.has_output_needs_tx_eval_v6 = state
        .iface_filter_out_v6_fast
        .values()
        .any(|f| f.needs_tx_eval());
}

/// Resolve one lo0 host-bound input filter hook. Returns `Ok(None)` when the
/// hook is unconfigured.
///
/// #3296: a configured hook that names a filter not in the table is refused.
/// Falling through to the default Accept would leave the routing-engine
/// protect filter unarmed (the canonical lo0 lockout hook) — fail-open.
///
/// #6236 PR-1: the qualified lo0 key is a compiler intermediate only — it
/// exists solely to resolve the fast filter and was never read on the packet
/// path, so it stays a local here; the struct retains only the fast
/// Option<Arc<Filter>>.
fn resolve_lo0_filter(
    filters: &rustc_hash::FxHashMap<String, Arc<Filter>>,
    family: &'static str,
    filter_name: &str,
) -> Result<Option<Arc<Filter>>, SnapshotIntegrityError> {
    if filter_name.is_empty() {
        return Ok(None);
    }
    let key = qualify_filter_key(family, filter_name);
    if let Some(filter) = filters.get(&key) {
        return Ok(Some(filter.clone()));
    }
    Err(SnapshotIntegrityError::MissingFilterRef {
        interface: "lo0".to_string(),
        family: family.to_string(),
        direction: "input".to_string(),
        filter: filter_name.to_string(),
    })
}


fn unique_three_color_policer_runtime_id(
    name: &str,
    used_ids: &mut rustc_hash::FxHashSet<u32>,
) -> u32 {
    unique_runtime_id(three_color_policer_runtime_id(name), used_ids)
}

/// Ensure `id` is not already taken in `used_ids`, probing forward (skipping 0)
/// until a free slot is found, then reserving it. Shared by template and
/// term-scoped runtime lowering loops.
fn unique_runtime_id(mut id: u32, used_ids: &mut rustc_hash::FxHashSet<u32>) -> u32 {
    while !used_ids.insert(id) {
        id = id.wrapping_add(1);
        if id == 0 {
            id = 1;
        }
    }
    id
}

const THREE_COLOR_POLICER_RUNTIME_ID_NAMESPACE: &[u8] = b"xpf-three-color-policer-v1:";
const SINGLE_RATE_POLICER_RUNTIME_ID_NAMESPACE: &[u8] = b"xpf-single-rate-policer-v1:";

fn fnv_runtime_id(namespace: &[u8], name: &str) -> u32 {
    const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;
    const FNV_PRIME: u32 = 0x0100_0193;

    let mut hash = FNV_OFFSET_BASIS;
    for byte in namespace.iter().chain(name.as_bytes()) {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    if hash == 0 { 1 } else { hash }
}

fn fnv_runtime_id_parts(namespace: &[u8], parts: &[&str]) -> u32 {
    const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;
    const FNV_PRIME: u32 = 0x0100_0193;

    let mut hash = FNV_OFFSET_BASIS;
    for byte in namespace {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    for part in parts {
        for byte in (part.len() as u64)
            .to_le_bytes()
            .iter()
            .chain(part.as_bytes())
        {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    if hash == 0 { 1 } else { hash }
}

fn term_scoped_policer_runtime_id(namespace: &[u8], scope: &PolicerRuntimeScope) -> u32 {
    match scope {
        PolicerRuntimeScope::Term {
            family,
            filter,
            term,
            policer,
        } => fnv_runtime_id_parts(
            namespace,
            &[
                family.as_str(),
                filter.as_str(),
                term.as_str(),
                policer.as_str(),
            ],
        ),
        PolicerRuntimeScope::Unreferenced { .. } => {
            unreachable!("unreferenced policers use their name-derived template ID")
        }
    }
}

pub(crate) fn three_color_policer_runtime_id(name: &str) -> u32 {
    fnv_runtime_id(THREE_COLOR_POLICER_RUNTIME_ID_NAMESPACE, name)
}

/// #4514: single-rate policers live in a DISTINCT ID namespace from
/// three-color policers so a same-named policer of each kind (only reachable via
/// snapshot drift) cannot alias to one runtime handle.
fn single_rate_policer_runtime_id(name: &str) -> u32 {
    fnv_runtime_id(SINGLE_RATE_POLICER_RUNTIME_ID_NAMESPACE, name)
}

/// #4514: map a legacy single-rate token-bucket policer to an srTCM state.
///
/// `bandwidth-limit` is bits/sec (the pre-#4514 `PolicerState` bits/sec
/// constructor contract); the srTCM committed bucket is bytes/sec, so divide by
/// 8. The committed bucket (CIR=bandwidth, CBS=burst) IS the single-rate token
/// bucket. For `then discard`, only in-rate GREEN packets pass — YELLOW and RED
/// both drop, so the (required, non-zero) excess bucket is irrelevant to the
/// pass/drop decision and CBS is reused as EBS. `color-blind` is always true: a
/// single-rate policer has no notion of inherited packet color.
///
/// A non-discard policer (`then loss-priority` / `then forwarding-class`) is
/// METERED but not acted upon — the marking action is not wired here (same
/// limitation as three-color `then loss-priority`, documented in the module
/// README). Returns `None` for a zero rate/burst so the caller can fail-closed
/// (discard) or skip (meter-only).
fn parse_policer_dscp_rewrite(then_action: &str) -> Option<u8> {
    let rest = then_action.strip_prefix("dscp ")?.trim();
    if let Ok(v) = rest.parse::<u8>() {
        return (v <= 63).then_some(v);
    }
    match rest.to_ascii_lowercase().as_str() {
        "ef" => Some(46),
        "cs0" | "be" => Some(0),
        "cs1" => Some(8),
        "cs2" => Some(16),
        "cs3" => Some(24),
        "cs4" => Some(32),
        "cs5" => Some(40),
        "cs6" => Some(48),
        "cs7" => Some(56),
        "af11" => Some(10),
        "af12" => Some(12),
        "af13" => Some(14),
        "af21" => Some(18),
        "af22" => Some(20),
        "af23" => Some(22),
        "af31" => Some(26),
        "af32" => Some(28),
        "af33" => Some(30),
        "af41" => Some(34),
        "af42" => Some(36),
        "af43" => Some(38),
        _ => None,
    }
}

fn build_single_rate_policer_state(snap: &PolicerSnapshot) -> Option<ThreeColorPolicerState> {
    let has_pps = snap.pps_limit > 0 || snap.burst_packets > 0;
    let has_byte = snap.bandwidth_bps > 0 || snap.burst_bytes > 0;
    // #19585: fail closed if both PPS and byte-rate fields are set on wire.
    if has_pps && has_byte {
        return Some(ThreeColorPolicerState::fail_closed(true));
    }
    let treatments = if snap.discard_excess {
        ThreeColorTreatments {
            green: ColorTreatment::default(),
            yellow: ColorTreatment::drop(),
            red: ColorTreatment::drop(),
        }
    } else if snap.then_action.starts_with("dscp ") {
        // #19585: fail closed on unresolvable `then dscp <val>` instead of
        // degrading to a meter-only no-op.
        let Some(dscp) = parse_policer_dscp_rewrite(&snap.then_action) else {
            return Some(ThreeColorPolicerState::fail_closed(true));
        };
        let remark = ColorTreatment {
            dscp_rewrite: Some(dscp),
            drop: false,
        };
        ThreeColorTreatments {
            green: ColorTreatment::default(),
            yellow: remark,
            red: remark,
        }
    } else {
        ThreeColorTreatments::default()
    };
    // #19585: per-packet (PPS) policer mode when pps_limit or burst_packets is configured.
    if has_pps {
        if snap.pps_limit == 0 || snap.burst_packets == 0 {
            return None;
        }
        return ThreeColorPolicerState::pps_with_treatments(
            snap.pps_limit,
            snap.burst_packets,
            treatments,
        )
        .ok();
    }
    let committed_rate_bytes_per_sec = snap.bandwidth_bps / 8;
    let burst_bytes = snap.burst_bytes;
    if committed_rate_bytes_per_sec == 0 || burst_bytes == 0 {
        return None;
    }
    ThreeColorPolicerState::sr_tcm_with_treatments(
        committed_rate_bytes_per_sec,
        burst_bytes,
        burst_bytes,
        true,
        treatments,
    )
    .ok()
}

fn build_three_color_policer_state(
    snap: &ThreeColorPolicerSnapshot,
) -> Option<ThreeColorPolicerState> {
    if !snapshot_three_color_shape_supported(snap) {
        return None;
    }

    let treatments = treatments_from_then_action(&snap.then_action);
    match snap.mode.as_str() {
        "single-rate" => ThreeColorPolicerState::sr_tcm_with_treatments(
            snap.committed_rate_bytes_per_sec,
            snap.committed_burst_bytes,
            snap.peak_or_excess_burst_bytes,
            snap.color_blind,
            treatments,
        )
        .ok(),
        "two-rate" => ThreeColorPolicerState::tr_tcm_with_treatments(
            snap.committed_rate_bytes_per_sec,
            snap.committed_burst_bytes,
            snap.peak_or_excess_rate_bytes_per_sec,
            snap.peak_or_excess_burst_bytes,
            snap.color_blind,
            treatments,
        )
        .ok(),
        _ => None,
    }
}

/// #9503: `loss-priority <level>` is admitted as METER-ONLY:
/// `treatments_from_then_action` gives it the no-drop default, the same
/// posture a plain policer's marking action has. Refusing it here failed the
/// referencing terms closed (every packet dropped), and on the Go side the
/// matching capability refusal disarmed forwarding on every binding. An
/// action neither side knows still fails closed, as a drift guard; the Go
/// mirror is `threeColorThenActionSupported`.
/// #9882: `forwarding-class <class>` is admitted identically — the second
/// marking spelling, same no-drop default from `treatments_from_then_action`.
fn snapshot_three_color_shape_supported(snap: &ThreeColorPolicerSnapshot) -> bool {
    snap.color_blind
        && (snap.then_action.is_empty()
            || snap.then_action == "discard"
            || snap.then_action.starts_with("loss-priority ")
            || snap.then_action.starts_with("forwarding-class "))
}

fn treatments_from_then_action(action: &str) -> ThreeColorTreatments {
    if action.is_empty() || action == "discard" {
        return ThreeColorTreatments {
            red: ColorTreatment::drop(),
            ..ThreeColorTreatments::default()
        };
    }
    ThreeColorTreatments::default()
}

fn qualify_filter_key(family: &str, filter_name: &str) -> String {
    format!("{family}:{filter_name}")
}

/// #6540 fail-closed backstop for `then policer <name>`: reject the whole
/// snapshot when a term references a policer the snapshot never defines, rather
/// than resolving it to `None` and silently forwarding unpoliced. See
/// `SnapshotIntegrityError::MissingPolicerRef` for why this asks about
/// DEFINEDNESS and not about the compiled runtime map.
fn preflight_term_policer_ref(
    snap: &FirewallTermSnapshot,
    filter_family: &str,
    filter_name: &str,
    defined_policers: &rustc_hash::FxHashSet<&str>,
) -> Result<(), SnapshotIntegrityError> {
    if snap.policer.is_empty() || defined_policers.contains(snap.policer.as_str()) {
        return Ok(());
    }
    Err(SnapshotIntegrityError::MissingPolicerRef {
        family: filter_family.to_string(),
        filter: filter_name.to_string(),
        term: snap.name.clone(),
        policer: snap.policer.clone(),
    })
}

fn parse_term(
    snap: &FirewallTermSnapshot,
    id: u32,
    filter_family: &str,
    policer_scope_family: &str,
    filter_name: &str,
    three_color_policers: &rustc_hash::FxHashMap<
        PolicerRuntimeScope,
        Arc<ThreeColorPolicerRuntime>,
    >,
    defined_policers: &rustc_hash::FxHashSet<&str>,
    previous: Option<&FilterState>,
) -> Result<FilterTerm, SnapshotIntegrityError> {
    // Non-mutating preflight first: every guard rejects the WHOLE snapshot
    // (the reconcile preflight keeps the previous good filter state), so all
    // of them run before any lowering begins.
    preflight_term_markers(snap, filter_family, filter_name)?;
    preflight_term_value_ranges(snap, filter_family, filter_name)?;
    preflight_term_policer_ref(snap, filter_family, filter_name, defined_policers)?;
    let addresses = parse_term_addresses(snap);
    preflight_term_cross_family_addresses(&addresses, filter_family, filter_name, snap)?;
    let protocols = resolve_term_protocols(snap, filter_family, filter_name)?;
    check_cross_field_satisfiability(snap, &protocols, filter_family, filter_name)?;
    let ports = parse_term_ports(snap);
    let geo = super::geoip::build_term_geo_match(filter_family, filter_name, snap)?;
    let action = resolve_term_action(snap);
    let policer_runtime = if snap.policer.is_empty() {
        None
    } else {
        let scope = PolicerRuntimeScope::for_term(
            policer_scope_family,
            filter_name,
            &snap.name,
            &snap.policer,
        );
        three_color_policers.get(&scope).cloned()
    };
    let mut term = build_filter_term(
        snap,
        id,
        action,
        addresses,
        protocols,
        ports,
        geo,
        policer_runtime,
    );
    // #15108: carry the counter forward only when the previous term at the
    // same (family, filter, ordinal) identity has the same compiled shape.
    // Any match/action/modifier/policer change (including a counter-name
    // change or a policer shape change, which already mints a fresh
    // runtime Arc) starts from zero so hits never leak across a different
    // contract. The id is excluded (positional); the counter itself is
    // excluded (it is the handle being carried).
    // #16460: the positional id IS the identity discriminator for
    // same-named terms: matching by name alone found instance 1 for every
    // instance, so instance 2+ never carried its counter (shape mismatch)
    // or aliased instance 1's (shape match). Matching name AND ordinal
    // keeps each instance's own counter and still rejects a renamed term
    // at the same position (renamed_term_does_not_inherit_counter_15108).
    if let Some(previous_term) = previous
        .and_then(|state| state.filters.get(&qualify_filter_key(filter_family, filter_name)))
        .and_then(|filter| {
            filter
                .terms
                .iter()
                .find(|term| term.id == id && term.name == snap.name)
        })
    {
        if super::engine::filter_term_counter_shape_matches(previous_term, &term) {
            term.counter = previous_term.counter.clone();
        }
    }
    Ok(term)
}

/// Fail-closed preflight over the Go control plane's "unrepresentable" wire
/// markers. Each marker means the builder could not resolve a match token but
/// still emitted the term; the pre-fix compiler dropped the bad token (or
/// left the field absent), which the matcher reads as "no constraint" —
/// silently WIDENING a `then discard`/`reject` term, or enforcing a NARROWER
/// set than the operator wrote with the remainder falling through to the
/// implicit accept. Every guard rejects the whole snapshot, mirroring the
/// #2505 UnrepresentableFilterProtocol backstop. Checked first so the
/// preflight stays non-mutating.
fn preflight_term_markers(
    snap: &FirewallTermSnapshot,
    filter_family: &str,
    filter_name: &str,
) -> Result<(), SnapshotIntegrityError> {
    // #3367: the Go control plane sets `tcp_flags_unparseable` when it could not
    // parse the term's tcp-flags expression into required/forbidden masks. Leaving
    // the masks None (the pre-fix behavior) makes the matcher treat the term as
    // having NO tcp-flags constraint — silently widening a `then discard`/`reject`
    // term to match every TCP segment (fail-WIDE). Fail the whole snapshot closed
    // instead, mirroring the #2505 UnrepresentableFilterProtocol backstop. Checked
    // first so the preflight stays non-mutating.
    if snap.tcp_flags_unparseable {
        return Err(SnapshotIntegrityError::UnrepresentableFilterTCPFlags {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
        });
    }
    // #3406: the Go control plane sets these markers when it could not resolve a
    // `from icmp-type`/`icmp-code` token to a byte in 0..255, or a `from dscp`
    // match token to a code-point/0..63. The pre-fix builder dropped the bad token
    // and emitted only the resolved values; an all-unresolvable list emitted an
    // EMPTY vector, which the matcher reads as "no constraint" — silently widening
    // the term (fail-WIDE for a `then discard`/`reject`). Fail the whole snapshot
    // closed instead, mirroring the #2505/#3367 backstops. Checked before any
    // mutation so the preflight stays non-mutating.
    if snap.icmp_type_unrepresentable {
        return Err(SnapshotIntegrityError::UnrepresentableFilterICMP {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
            dimension: "icmp-type",
        });
    }
    if snap.icmp_code_unrepresentable {
        return Err(SnapshotIntegrityError::UnrepresentableFilterICMP {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
            dimension: "icmp-code",
        });
    }
    if snap.dscp_match_unrepresentable {
        return Err(SnapshotIntegrityError::UnrepresentableFilterDSCP {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
        });
    }
    // #6459: the Go control plane sets `ports_unrepresentable` when a
    // `from {source,destination}-port[-except]` token could not be resolved to
    // a number (an unknown service name, a malformed range, or a non-canonical
    // token such as "+80" — recorded on term.UnknownPorts; the strict commit
    // gate validateFilterMatchValuesStrict rejects it, so a committed config
    // never sets this). The token is kept VERBATIM in the wire port lists, and
    // the pre-fix compiler dropped it PER-TOKEN below
    // (`filter_map(parse_port_spec)`): a PARTIALLY-unresolvable list then built
    // a matcher over only the surviving subset, so a `then discard`/`reject`
    // term silently enforced a NARROWER port set than the operator wrote — the
    // traffic meant for the dropped ports fell through to the implicit accept
    // (fail-OPEN). (An ALL-unresolvable list already failed closed at
    // match-time via `constrained && PortMatcher::Any`, #2400/#3205.) Fail the
    // whole snapshot closed instead, mirroring the #2505/#3367/#3406
    // backstops. Checked before any mutation so the preflight stays
    // non-mutating.
    if snap.ports_unrepresentable {
        return Err(SnapshotIntegrityError::UnrepresentableFilterPorts {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
        });
    }
    // #19585: fail closed if Go flagged an unparseable packet-length token, or
    // if a hand-built snapshot carries an unparseable non-empty packet-length.
    if snap.packet_length_unrepresentable
        || snap
            .packet_lengths
            .iter()
            .any(|p| !p.trim().is_empty() && parse_packet_length_spec(p).is_none())
    {
        return Err(SnapshotIntegrityError::UnrepresentableFilterPacketLength {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
        });
    }
    // #6463: the Go control plane sets `address_unrepresentable` when a
    // literal `from source-address` / `destination-address` token is not a
    // parseable IP/CIDR (classifyFilterAddrFamily rejects it; the strict
    // commit gate validateFilterAddressLiteralsStrict rejects it, so a
    // committed config never sets this). The pre-fix `parse_address` dropped
    // such a token PER-TOKEN (its `Err(_)` arm pushed nothing): a
    // PARTIALLY-malformed list then matched only the surviving prefixes, so a
    // `then discard`/`reject` term silently enforced a NARROWER address set
    // than the operator wrote — a host in the dropped range was accepted by
    // fall-through (fail-OPEN). (An ALL-malformed direction already failed
    // closed at match-time via `constrained && empty`, #2400.) Fail the whole
    // snapshot closed instead, same shape as the port marker above.
    if snap.address_unrepresentable {
        return Err(SnapshotIntegrityError::UnrepresentableFilterAddress {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
        });
    }
    // #9875/#11334/#11896/#14132: the Go control plane sets
    // `from_unrepresentable` when the term has an unenforced `from`
    // constraint (term.UnknownFrom, #3307/#11334, or term.ValuelessFrom,
    // #8480), ANY unresolved prefix-list reference (except #11451,
    // positive #14132), OR conflicting terminal actions (#11896). The
    // strict commit gates reject these; tolerant load / peer-sync warns
    // and retains discard internally for a conflict, but must not install
    // that as a fresh drop. Reject the whole candidate snapshot: the
    // reconcile preflight keeps the previous good filter state. Whole-
    // snapshot refusal is action-agnostic; term poisoning to match-nothing
    // would let discard/reject traffic fall through to implicit accept.
    // Checked before any mutation so the preflight stays non-mutating.
    if snap.from_unrepresentable {
        return Err(SnapshotIntegrityError::UnrepresentableFilterFrom {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
        });
    }
    // #16849: a hand-built / version-drifted flex_match whose match_start is
    // not layer-3/layer-4 (the Go builder's "unrepresentable" sentinel, or
    // any other unsupported base) must refuse the WHOLE snapshot — per-term
    // match-nothing would let a discard/reject term's traffic fall through
    // to later terms or the implicit accept. Compiled configs also set
    // from_unrepresentable for FlexMatchValid failures; this arm catches
    // hand-built snapshots that carry only the sentinel flex_match.
    if let Some(fm) = snap.flex_match.as_ref() {
        if !matches!(fm.match_start.as_str(), "" | "layer-3" | "layer-4") {
            return Err(SnapshotIntegrityError::UnrepresentableFilterFlexMatchStart {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                match_start: fm.match_start.clone(),
            });
        }
    }
    Ok(())
}

/// Fail-closed preflight over raw wire VALUES the Go gates already bound: a
/// value outside the representable range can only arrive from a corrupt /
/// hand-built / version-drifted snapshot. Checked before any mutation so the
/// preflight stays non-mutating.
fn preflight_term_value_ranges(
    snap: &FirewallTermSnapshot,
    filter_family: &str,
    filter_name: &str,
) -> Result<(), SnapshotIntegrityError> {
    // #3715: DSCP is a 6-bit field (0..=63). A raw wire value >= 64 can only
    // arrive from a corrupt / hand-built / version-drifted snapshot — the Go
    // commit gate (validateFilterDSCPStrict) and the snapshot builder both bound
    // DSCP to a code-point name or 0..63. A `dscp_values` entry >= 64 is silently
    // SKIPPED by build_u6_match_bitmap (its `value < 64` guard) while
    // dscp_match_enabled stays true — the term then matches only the in-range
    // subset (fail-WIDE / silently-wrong); a `dscp_rewrite` >= 64 was MASKED with
    // & 0x3f below, turning e.g. 110 into 46 (EF) and marking traffic with a code
    // point the operator never authored. Range-check both here, in the
    // non-mutating preflight, and fail the snapshot closed (the reconcile preflight
    // keeps the previous good filter state), mirroring the #3406 flex_match length
    // check above.
    if let Some(&value) = snap.dscp_values.iter().find(|&&v| v > 63) {
        return Err(SnapshotIntegrityError::FilterDSCPOutOfRange {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
            dimension: "match",
            value,
        });
    }
    if let Some(value) = snap.dscp_rewrite {
        if value > 63 {
            return Err(SnapshotIntegrityError::FilterDSCPOutOfRange {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                dimension: "rewrite",
                value,
            });
        }
    }
    // #3406: a present flex_match whose byte length is outside 1..=4 is
    // unrepresentable (the value/mask wire fields are u32). The pre-fix Go builder
    // capped an oversized width to 4 and still emitted the term, so only the
    // truncated window was compared and the match BROADENED (fail-open); the
    // matcher's `flex_enabled` derivation below would also silently disable an
    // out-of-range flex (no constraint = match-any). Fail the snapshot closed.
    if let Some(fm) = snap.flex_match.as_ref() {
        if !(1..=4).contains(&fm.length) {
            return Err(SnapshotIntegrityError::UnrepresentableFilterFlexMatch {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                length: fm.length,
            });
        }
    }
    Ok(())
}

/// The address half of a term's match scope: per-family prefix vectors plus
/// the per-direction constrained flags (#2400/#2506).
struct TermAddressMatch {
    source_v4: Vec<PrefixV4>,
    source_v6: Vec<PrefixV6>,
    dest_v4: Vec<PrefixV4>,
    dest_v6: Vec<PrefixV6>,
    source_constrained: bool,
    dest_constrained: bool,
}

/// Lower the snapshot's `from {source,destination}-address` lists into
/// per-family prefix vectors and derive the per-direction constrained flags.
///
/// #2400 (032-18): a term is ADDRESS-CONSTRAINED when it has at least one
/// REAL `from { source-address / destination-address }` entry — `addr_is_real`
/// EXCLUDES the empty string and the literal `any` (the placeholders
/// `parse_address` already drops), so an explicit `from { source-address
/// any; }` stays UNCONSTRAINED (match-any) rather than degrading to
/// fail-closed. When the term is constrained but every real entry failed to
/// parse, the per-family vecs are empty and the matcher fails closed (see
/// engine/matching.rs).
///
/// #2506 (Copilot): OR in the EXPLICIT `source_constrained` /
/// `destination_constrained` snapshot signal. The address-length derivation
/// alone is insufficient for prefix-list scopes that resolve EMPTY: a `from
/// source-prefix-list X` whose X is defined-but-empty or lenient-unresolved
/// produces an empty `source_addresses` list, so the length test yields
/// `false` and the direction would wrongly collapse to match-any. The Go side
/// sets the explicit flag whenever the term wrote ANY scope (literal address
/// OR prefix-list ref), so the OR makes the matcher fail closed (positive) /
/// match-all (except) per the Junos empty-set semantics. An older Go control
/// plane that omits the flag (false) falls back to the length derivation —
/// unchanged for the non-prefix-list cases that have no empty-resolution gap.
/// #14446: reject a constrained direction whose scope carries only the
/// other family's prefixes. Both-vecs-empty is the #2400/#2506 empty-set
/// semantic and passes; mixed lists pass; `any`/unknown families skip
/// (Go #4426 owns `family any`, dual-compiled pools are checked per family).
fn preflight_term_cross_family_addresses(
    addresses: &TermAddressMatch,
    filter_family: &str,
    filter_name: &str,
    snap: &FirewallTermSnapshot,
) -> Result<(), SnapshotIntegrityError> {
    let check = |constrained: bool,
                 this_empty: bool,
                 other_empty: bool,
                 direction: &'static str|
     -> Result<(), SnapshotIntegrityError> {
        if constrained && this_empty && !other_empty {
            return Err(SnapshotIntegrityError::CrossFamilyFilterAddressScope {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                direction,
            });
        }
        Ok(())
    };
    match filter_family {
        "inet" => {
            check(
                addresses.source_constrained,
                addresses.source_v4.is_empty(),
                addresses.source_v6.is_empty(),
                "source",
            )?;
            check(
                addresses.dest_constrained,
                addresses.dest_v4.is_empty(),
                addresses.dest_v6.is_empty(),
                "destination",
            )?;
        }
        "inet6" => {
            check(
                addresses.source_constrained,
                addresses.source_v6.is_empty(),
                addresses.source_v4.is_empty(),
                "source",
            )?;
            check(
                addresses.dest_constrained,
                addresses.dest_v6.is_empty(),
                addresses.dest_v4.is_empty(),
                "destination",
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn parse_term_addresses(snap: &FirewallTermSnapshot) -> TermAddressMatch {
    let mut source_v4 = Vec::new();
    let mut source_v6 = Vec::new();
    for addr in &snap.source_addresses {
        parse_address(addr, &mut source_v4, &mut source_v6);
    }
    let mut dest_v4 = Vec::new();
    let mut dest_v6 = Vec::new();
    for addr in &snap.destination_addresses {
        parse_address(addr, &mut dest_v4, &mut dest_v6);
    }
    TermAddressMatch {
        source_v4,
        source_v6,
        dest_v4,
        dest_v6,
        source_constrained: snap.source_constrained
            || snap.source_addresses.iter().any(|a| addr_is_real(a)),
        dest_constrained: snap.destination_constrained
            || snap.destination_addresses.iter().any(|a| addr_is_real(a)),
    }
}

/// Resolve every `from protocol` token to its IANA number.
///
/// #2505: resolve via the SHARED, normalizing resolver
/// `ip_proto::proto_number` (trim + lowercase + the full
/// appid.ProtocolNumber acceptance set: esp/ah/sctp/vrrp/igmp/pim/egp +
/// the junos-* aliases), NOT the stale local parser this function used to
/// carry (tcp/udp/icmp/icmpv6/gre/ospf/ipip + bare numeric, no
/// normalization). An EMPTY input list is the legitimate "no protocol
/// constraint" case -> empty `protocols` -> `protocol_match_enabled` false
/// (match-any, preserved by the caller). A NON-EMPTY list with any
/// UNRESOLVABLE token is a snapshot-integrity error: silently dropping it
/// (the pre-fix `filter_map`) collapses the list to empty and disables the
/// protocol match, so a `from protocol esp; then discard` term would match
/// EVERY protocol (fail-WIDE). Fail closed by rejecting the whole snapshot —
/// the reconcile preflight keeps the previous good filter state.
fn resolve_term_protocols(
    snap: &FirewallTermSnapshot,
    filter_family: &str,
    filter_name: &str,
) -> Result<Vec<u8>, SnapshotIntegrityError> {
    let mut protocols: Vec<u8> = Vec::with_capacity(snap.protocols.len());
    for token in &snap.protocols {
        // An empty / whitespace-only entry is a placeholder, never a real
        // constraint (the Go side only emits `protocols` when `term.Protocol
        // != ""`); treat it as "no protocol" rather than an integrity error,
        // mirroring the pre-fix `parse_protocol("")` -> None drop.
        if token.trim().is_empty() {
            continue;
        }
        match proto_number(token) {
            Some(n) => protocols.push(n),
            None => {
                return Err(SnapshotIntegrityError::UnrepresentableFilterProtocol {
                    family: filter_family.to_string(),
                    filter: filter_name.to_string(),
                    term: snap.name.clone(),
                    token: token.clone(),
                });
            }
        }
    }
    Ok(protocols)
}

/// #3723: cross-field satisfiability backstop. A term whose resolved protocol
/// constraint is PRESENT but INCOMPATIBLE with a co-configured L4 predicate is
/// a NEVER-MATCH: the matcher (engine/matching.rs) keys ports on the extracted
/// L4 port (0 for a non-port protocol — only TCP/UDP carry ports per
/// ip_proto::has_l4_ports), gates tcp-flags on protocol==TCP, and gates
/// icmp-type/code on ICMP/ICMPv6. Because a filter falls through to the implicit
/// ACCEPT on no-match, a `then discard`/`reject` term over such a pair silently
/// fails OPEN. The Go commit gate (validateFilterCrossFieldStrict, #3723) is the
/// primary defense — a committed config never carries such a term — so this is
/// the helper-boundary backstop for a corrupt / hand-built / version-drifted or
/// leniently-loaded snapshot, consistent with the #2505/#3367/#3406 fail-closed
/// family. Rejecting the whole snapshot (the reconcile preflight keeps the
/// previous good filter state) is action-agnostic.
///
/// #14445 (DR19-H1): an EMPTY protocol list is NOT always legitimate. A single
/// port / tcp-flags / icmp predicate with no protocol is enforceable (the
/// matcher matches the port on whatever port-bearing packet arrives, and the
/// tcp-flags/icmp arms self-gate on the packet protocol), but a term combining
/// predicates from DISJOINT families — ports (TCP/UDP) or tcp-flags (TCP)
/// together with icmp-type/code (ICMP/ICMPv6) — ANDs arms no single packet can
/// satisfy, so it is a never-match even with no protocol. That shape must fail
/// the snapshot closed here (predicate "port+icmp-type/code" /
/// "tcp-flags+icmp-type/code") instead of compiling. Ports + tcp-flags together
/// are NOT disjoint (one TCP packet satisfies both) and stay accepted, as do
/// all explicit-protocol combinations handled by the #3723 arms below.
fn check_cross_field_satisfiability(
    snap: &FirewallTermSnapshot,
    protocols: &[u8],
    filter_family: &str,
    filter_name: &str,
) -> Result<(), SnapshotIntegrityError> {
    let ports_present = snap.source_ports.iter().any(|p| port_is_real(p))
        || snap.destination_ports.iter().any(|p| port_is_real(p))
        || snap.source_ports_except.iter().any(|p| port_is_real(p))
        || snap.destination_ports_except.iter().any(|p| port_is_real(p));
    let tcp_flags_present =
        snap.tcp_flags.is_some_and(|m| m != 0) || snap.tcp_flags_forbidden.is_some_and(|m| m != 0);
    let icmp_present = !snap.icmp_types.is_empty() || !snap.icmp_codes.is_empty();
    // #15258 (A89-01): `is_fragment` since #14631 matches only trailing
    // fragments (offset != 0), which carry no L4 header — ports fail on
    // `is_fragment && !l4_present` and tcp-flags/icmp require
    // `l4_present`. So is-fragment + any L4 predicate is a never-match
    // with or without a protocol. is-fragment alone, or with only a
    // protocol, stays legitimate.
    if snap.is_fragment && (ports_present || tcp_flags_present || icmp_present) {
        return Err(SnapshotIntegrityError::UnsatisfiableFilterCrossField {
            family: filter_family.to_string(),
            filter: filter_name.to_string(),
            term: snap.name.clone(),
            predicate: "is-fragment+l4",
            protocol: protocols.first().copied().unwrap_or(0),
        });
    }
    // #14445 (DR19-H1): a no-protocol term combining disjoint families is a
    // never-match. `protocol: 0` is a sentinel only (not a real protocol);
    // no field is widened because predicate names the combined shape.
    if protocols.is_empty() && icmp_present {
        if ports_present {
            return Err(SnapshotIntegrityError::UnsatisfiableFilterCrossField {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                predicate: "port+icmp-type/code",
                protocol: 0,
            });
        }
        if tcp_flags_present {
            return Err(SnapshotIntegrityError::UnsatisfiableFilterCrossField {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                predicate: "tcp-flags+icmp-type/code",
                protocol: 0,
            });
        }
        return Ok(());
    }
    if protocols.is_empty() {
        return Ok(());
    }
    // #14633: an inet6 term carrying an extension-header protocol value
    // (0/43/44/51/60/135/139/140/253/254 — the walk-traversed set) can
    // never match: the extension-header walk resolves the chain to its
    // terminal protocol before matching. The Go strict gate rejects it
    // at commit; a leniently-loaded snapshot fails closed here.
    if filter_family == "inet6" {
        if let Some(&proto) = protocols.iter().find(|&&p| {
            matches!(p, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140 | 253 | 254)
        }) {
            return Err(SnapshotIntegrityError::UnsatisfiableFilterCrossField {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                predicate: "next-header-extension",
                protocol: proto,
            });
        }
    }
    if ports_present {
        if let Some(&proto) = protocols
            .iter()
            .find(|&&p| !crate::ip_proto::has_l4_ports(p))
        {
            return Err(SnapshotIntegrityError::UnsatisfiableFilterCrossField {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                predicate: "port",
                protocol: proto,
            });
        }
    }
    if tcp_flags_present {
        if let Some(&proto) = protocols
            .iter()
            .find(|&&p| p != crate::ip_proto::PROTO_TCP)
        {
            return Err(SnapshotIntegrityError::UnsatisfiableFilterCrossField {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                predicate: "tcp-flags",
                protocol: proto,
            });
        }
    }
    if icmp_present {
        // #15045 (A05-01): the ICMP protocol must be THIS family's. An inet
        // term carrying 58 (or inet6 carrying 1) can never match — the
        // packet's protocol in that family is the other value, and Go
        // resolves icmp-type names with the family table. Unknown families
        // keep the #3723 either-ICMP verdict.
        let expected = match filter_family {
            "inet" => Some(crate::ip_proto::PROTO_ICMP),
            "inet6" => Some(crate::ip_proto::PROTO_ICMPV6),
            _ => None,
        };
        if let Some(&proto) = protocols.iter().find(|&&p| match expected {
            Some(want) => p != want,
            None => p != crate::ip_proto::PROTO_ICMP && p != crate::ip_proto::PROTO_ICMPV6,
        }) {
            return Err(SnapshotIntegrityError::UnsatisfiableFilterCrossField {
                family: filter_family.to_string(),
                filter: filter_name.to_string(),
                term: snap.name.clone(),
                predicate: "icmp-type/code",
                protocol: proto,
            });
        }
    }
    Ok(())
}

/// The port half of a term's match scope: per-direction range vectors plus
/// the except-inversion and constrained flags (#2400/#2622/#3716).
struct TermPortMatch {
    source_ports: Vec<PortRange>,
    dest_ports: Vec<PortRange>,
    source_except: bool,
    dest_except: bool,
    source_constrained: bool,
    dest_constrained: bool,
}

/// Lower the snapshot's port lists into per-direction range vectors.
///
/// #2622: a direction's port scope is either the positive `source-port` /
/// `destination-port` list OR the negated `source-port-except` /
/// `destination-port-except` list (Junos treats them as mutually exclusive,
/// and the Go commit gate `validateFilterPortExceptStrict` — #3297 — rejects
/// a term that carries both). Build ONE range set per direction from
/// whichever list carries entries, and set `*_except` when the except list is
/// the source.
///
/// #3716 positive-wins boundary contract: because #3297 rejects both-present
/// at commit, this only fires for a hand-built / version-drifted / leniently
/// loaded snapshot. When it does, the positive list builds the matcher and
/// the except list is IGNORED (positive wins) — the except flag stays false
/// so the positive set is honored verbatim. That is a deliberate NARROWING
/// (the term matches only the positive ports, strictly tighter than the
/// operator-authored except would have been), never a widening, so it is
/// fail-safe at the Rust boundary even without a SnapshotIntegrityError. The
/// status is pinned by `port_both_positive_and_except_positive_wins_3716` in
/// tests.rs so a future change to this selection is caught.
///
/// #2400 (032-19): mirror of the address constraint for the port match sets.
/// `port_is_real` ignores the empty-string placeholder (which `parse_port_spec`
/// treats as "no port range") so an empty entry never trips fail-closed. A
/// constrained port set whose entries ALL failed to parse yields zero ranges
/// -> `PortMatcher::Any`; the `*_constrained` flag lets the matcher tell
/// that apart from a genuinely unscoped term and fail closed. The constraint
/// is derived from the SELECTED spec list (positive or except), so an
/// except-only term is correctly constrained (#2622).
fn parse_term_ports(snap: &FirewallTermSnapshot) -> TermPortMatch {
    let source_except = snap.source_ports.iter().all(|p| !port_is_real(p))
        && snap.source_ports_except.iter().any(|p| port_is_real(p));
    let dest_except = snap.destination_ports.iter().all(|p| !port_is_real(p))
        && snap.destination_ports_except.iter().any(|p| port_is_real(p));
    let source_specs: &[String] = if source_except {
        &snap.source_ports_except
    } else {
        &snap.source_ports
    };
    let dest_specs: &[String] = if dest_except {
        &snap.destination_ports_except
    } else {
        &snap.destination_ports
    };
    TermPortMatch {
        source_ports: source_specs
            .iter()
            .filter_map(|p| parse_port_spec(p))
            .flatten()
            .collect(),
        dest_ports: dest_specs
            .iter()
            .filter_map(|p| parse_port_spec(p))
            .flatten()
            .collect(),
        source_except,
        dest_except,
        source_constrained: source_specs.iter().any(|p| port_is_real(p)),
        dest_constrained: dest_specs.iter().any(|p| port_is_real(p)),
    }
}

/// Map the snapshot action string to a `FilterAction`.
///
/// #2399 (032-16) / #14632: an EMPTY action is the legitimate "no
/// terminating action" case — the term carries only modifiers
/// (count/log/forwarding-class/policer/dscp). Map it to Accept: that IS
/// the Junos implicit accept a nonterminating-action term terminates with
/// (the action field is returned when the term terminates — see
/// `continue_term` in `build_filter_term`, which is true only for an
/// authored `next term`, in which case the term never returns here on a
/// match). A
/// NON-EMPTY but unrecognized action string can only arrive from a
/// mixed-version snapshot (the Go commit gate validateFilterActionsStrict
/// rejects an unknown `then` token before it is persisted). For a FIREWALL
/// FILTER an unknown terminating action must fail CLOSED, never silently
/// permit — map it to Discard rather than Accept.
#[cfg(test)]
pub(crate) fn resolve_term_action_for_test(snap: &FirewallTermSnapshot) -> FilterAction {
    resolve_term_action(snap)
}

fn resolve_term_action(snap: &FirewallTermSnapshot) -> FilterAction {
    match snap.action.as_str() {
        "accept" => FilterAction::Accept,
        "reject" => FilterAction::Reject(super::resolve_reject_message(&snap.reject_message_type)),
        "discard" => FilterAction::Discard,
        "" => FilterAction::Accept,
        other => {
            eprintln!(
                "xpf-filter: term {:?} carries an unknown action {:?}; \
                 failing closed (discard) — snapshot/version drift",
                snap.name, other
            );
            FilterAction::Discard
        }
    }
}

/// The lowered flexible-match-range fields of a term (#3077/#3232).
struct TermFlexMatch {
    enabled: bool,
    offset: u8,
    length: u8,
    value: u32,
    mask: u32,
    match_start: FlexMatchStart,
}

/// #3077 flexible-match-range. Lower the wire snapshot into the per-term
/// match fields. A flex match is only enabled when the length is a sane
/// 1..=4 bytes (the wire value is a u32); a 0 or out-of-range length is
/// treated as "no constraint" rather than a degenerate always-fail match,
/// mirroring the Go side which already caps length to 4 and drops 0. The
/// value is pre-masked by the Go control plane; we re-AND defensively so
/// a hand-built snapshot with value bits outside the mask cannot match.
///
/// #3232: the match-start base. "" / "layer-3" => L3 base (the #3077
/// default); "layer-4" => transport-header base. The Go control plane
/// rejects payload/unknown at commit, but the tolerant peer-sync path
/// could still deliver one, so an unrecognized value lowers to
/// Unsupported and the matcher fails the term closed (never the
/// pre-#3232 silent L3-base mis-match).
fn lower_flex_match(flex_match: Option<&FlexMatchSnapshot>) -> TermFlexMatch {
    TermFlexMatch {
        enabled: flex_match.is_some_and(|f| (1..=4).contains(&f.length)),
        offset: flex_match.map_or(0, |f| f.offset),
        length: flex_match.map_or(0, |f| f.length),
        value: flex_match.map_or(0, |f| f.value & f.mask),
        mask: flex_match.map_or(0, |f| f.mask),
        match_start: match flex_match.map(|f| f.match_start.as_str()) {
            None | Some("") | Some("layer-3") => FlexMatchStart::Layer3,
            Some("layer-4") => FlexMatchStart::Layer4,
            Some(_) => FlexMatchStart::Unsupported,
        },
    }
}

/// Assemble the `FilterTerm` from the lowered match scope, action, and
/// modifiers. Pure construction — every fail-closed validation already ran
/// in the preflight helpers above.
#[expect(clippy::too_many_arguments, reason = "#19584: carries compiled geo match into pure term assembly")]
fn build_filter_term(
    snap: &FirewallTermSnapshot,
    id: u32,
    action: FilterAction,
    addresses: TermAddressMatch,
    protocols: Vec<u8>,
    ports: TermPortMatch,
    geo: TermGeoMatch,
    three_color_policer: Option<Arc<ThreeColorPolicerRuntime>>,
) -> FilterTerm {
    let flex = lower_flex_match(snap.flex_match.as_ref());
    let (packet_lengths, packet_length_constrained) = parse_term_packet_lengths(snap);
    // #3715: no `& 0x3f` mask — the preflight already rejected any
    // dscp_rewrite >= 64, so the value is a valid 0..=63 code point verbatim.
    // Masking would silently turn a corrupt byte (e.g. 110) into a DIFFERENT
    // valid code point (46 = EF).
    let dscp_rewrite = snap.dscp_rewrite;
    FilterTerm {
        id,
        name: snap.name.clone(),
        source_v4: addresses.source_v4,
        source_v6: addresses.source_v6,
        dest_v4: addresses.dest_v4,
        dest_v6: addresses.dest_v6,
        source_addr_constrained: addresses.source_constrained,
        dest_addr_constrained: addresses.dest_constrained,
        // #2506: carry the per-direction `except` inversion flag from the
        // snapshot. The Go control plane only sets it when the address set is an
        // `except` prefix-list (the inversion is meaningful only against a
        // non-empty constrained set; see resolvePrefixListAddrs).
        source_except: snap.source_except,
        dest_except: snap.destination_except,
        protocol_bitmap: build_u8_match_bitmap(&protocols),
        protocol_match_enabled: !protocols.is_empty(),
        source_ports: build_port_matcher(ports.source_ports),
        dest_ports: build_port_matcher(ports.dest_ports),
        source_port_constrained: ports.source_constrained,
        dest_port_constrained: ports.dest_constrained,
        // #2622: carry the negated-port inversion flag (Junos `*-port-except`).
        source_port_except: ports.source_except,
        dest_port_except: ports.dest_except,
        dscp_bitmap: build_u6_match_bitmap(&snap.dscp_values),
        dscp_match_enabled: !snap.dscp_values.is_empty(),
        // #2362 per-packet L4 match conditions. A zero tcp_flags mask means
        // "no constraint" (would match every packet), so fold it to None — the
        // Go side already omits a 0 mask; this is a guard against a
        // hand-crafted snapshot.
        tcp_flags_mask: snap.tcp_flags.filter(|&m| m != 0),
        // #3076 forbidden-bits mask (negated tcp-flags operands). Same 0->None
        // fold as the required mask: a 0 forbidden mask is "no constraint", and
        // the Go side already omits a 0; this guards a hand-crafted snapshot.
        tcp_flags_forbidden: snap.tcp_flags_forbidden.filter(|&m| m != 0),
        is_fragment: snap.is_fragment,
        // #2545: icmp-type / icmp-code are SET membership (match-ANY). An empty
        // list = no constraint (`*_match_enabled` false → match any), preserving
        // the prior scalar-None behavior.
        icmp_type_bitmap: build_u8_match_bitmap(&snap.icmp_types),
        icmp_type_match_enabled: !snap.icmp_types.is_empty(),
        icmp_code_bitmap: build_u8_match_bitmap(&snap.icmp_codes),
        icmp_code_match_enabled: !snap.icmp_codes.is_empty(),
        flex_enabled: flex.enabled,
        flex_offset: flex.offset,
        flex_length: flex.length,
        flex_value: flex.value,
        flex_mask: flex.mask,
        flex_match_start: flex.match_start,
        packet_lengths,
        packet_length_constrained,
        geo,
        dynamic_app: crate::filter::FilterDynamicAppMatch::from_snapshot(
            &snap.dynamic_applications,
            &snap.application_categories,
        ),
        action,
        // #14632: this term falls through (applies modifiers, continues to
        // the next term) ONLY on the authored `then next term` bit. Junos
        // nonterminating actions (count/log/forwarding-class/policer/dscp
        // with no terminating action) "carry with them an implicit accept
        // action": a modifier-only term (empty action, next_term false)
        // applies its modifiers and TERMINATES as Accept (the placeholder
        // `resolve_term_action` maps "" to Accept). It must NOT reach a
        // later discard. A routing-instance (PBR) term takes its own
        // routing decision and is NOT a fall-through even with next_term.
        //
        // #5142 (fail-CLOSED): a term that carries a REAL terminating action
        // (accept/reject/discard) MUST terminate and apply that action, EVEN
        // IF next_term is also set. `then discard; next term;` is a
        // contradiction: the deny is a terminal, and a fall-through bit must
        // NEVER suppress it. The Go commit gate
        // (validateFilterTerminalConflictStrict) rejects that contradiction,
        // but the tolerant peer-sync path could still deliver one, so the
        // runtime fails closed on its own: fall through ONLY when the action
        // is empty AND next_term was authored AND no routing-instance is set.
        // Mixed-version note: an older Go peer synthesizes next_term=true
        // for modifier-only terms, so its terms keep falling through until
        // it upgrades; a new Go peer sends next_term=false there and this
        // helper terminates them as implicit Accept. The reverse
        // (new Go, old Rust) also keeps falling through: the old Rust
        // ignores next_term and treats every empty action as fall-through,
        // so implicit accept requires BOTH upgrades together.
        continue_term: snap.next_term
            && snap.action.is_empty()
            && snap.routing_instance.is_empty(),
        count: snap.count.clone(),
        has_count: !snap.count.is_empty(),
        log: snap.log,
        // #5444: intern the modifier strings into `Arc<str>` once at compile
        // time (mirrors `forwarding_class`) so per-packet propagation into the
        // FilterResult accumulator is a refcount bump, not a String heap copy.
        policer_name: Arc::<str>::from(snap.policer.as_str()),
        three_color_policer,
        routing_instance: Arc::<str>::from(snap.routing_instance.as_str()),
        forwarding_class: Arc::<str>::from(snap.forwarding_class.as_str()),
        dscp_rewrite,
        counter: Arc::new(FilterTermCounter::default()),
    }
}

/// #2400: whether an address entry imposes a real scope. `parse_address` drops
/// the empty string and the literal `any` as "no constraint" placeholders, so
/// they must NOT make a term address-constrained (otherwise `from {
/// source-address any; }` would fail closed). Every other entry — valid OR
/// malformed — is a real scope; an all-malformed list is exactly the fail-open
/// case #2400 closes.
fn addr_is_real(entry: &str) -> bool {
    !entry.is_empty() && entry != "any"
}

/// #2400: whether a port entry imposes a real scope. `parse_port_spec` treats
/// the empty string as "no port range", so an empty placeholder must NOT make a
/// term port-constrained. Every other entry — valid OR malformed — is a real
/// scope.
fn port_is_real(entry: &str) -> bool {
    !entry.is_empty()
}

fn parse_address(prefix: &str, out_v4: &mut Vec<PrefixV4>, out_v6: &mut Vec<PrefixV6>) {
    if prefix.is_empty() || prefix == "any" {
        return;
    }
    match prefix.parse::<IpNet>() {
        Ok(IpNet::V4(net)) => out_v4.push(PrefixV4::from_net(net)),
        Ok(IpNet::V6(net)) => out_v6.push(PrefixV6::from_net(net)),
        Err(_) => {
            if let Ok(ip) = prefix.parse::<Ipv4Addr>() {
                out_v4.push(PrefixV4::from_net(
                    ipnet::Ipv4Net::new(ip, 32).expect("v4 /32"),
                ));
            } else if let Ok(ip) = prefix.parse::<Ipv6Addr>() {
                out_v6.push(PrefixV6::from_net(
                    ipnet::Ipv6Net::new(ip, 128).expect("v6 /128"),
                ));
            }
        }
    }
}

fn parse_port_spec(spec: &str) -> Option<Vec<PortRange>> {
    if spec.is_empty() {
        return Some(Vec::new());
    }
    let normalized = match spec {
        "http" => "80",
        "https" => "443",
        "ssh" => "22",
        "telnet" => "23",
        "ftp" => "21",
        "ftp-data" => "20",
        "smtp" => "25",
        "dns" => "53",
        "pop3" => "110",
        "imap" => "143",
        "snmp" => "161",
        "ntp" => "123",
        "bgp" => "179",
        "ldap" => "389",
        "syslog" => "514",
        other => other,
    };
    if let Some((low, high)) = normalized.split_once('-') {
        // #6477: route through the SHARED digit-only `parse_port_u16`
        // (policy.rs, #3606) — Rust's u16 FromStr accepts a leading '+'
        // ("+80" -> Ok(80)), which the Go commit gate and the policy-side
        // parser both reject. This parser accepting "+80" while the other
        // three reject it is the #3606 agreement-invariant residual: a
        // tolerant-path `from destination-port +80` survived verbatim and was
        // enforced as port 80 HERE only. One helper keeps all four parsers in
        // agreement.
        let low = crate::policy::parse_port_u16(low)?;
        let high = crate::policy::parse_port_u16(high)?;
        if low == 0 || low > high {
            return None;
        }
        return Some(vec![PortRange { low, high }]);
    }
    let port = crate::policy::parse_port_u16(normalized)?;
    if port == 0 {
        return None;
    }
    Some(vec![PortRange {
        low: port,
        high: port,
    }])
}

fn build_port_matcher(mut ranges: Vec<PortRange>) -> PortMatcher {
    match ranges.len() {
        0 => PortMatcher::Any,
        1 => {
            let range = ranges.pop().expect("single range");
            if range.low == range.high {
                PortMatcher::Single(range.low)
            } else {
                PortMatcher::Range(range)
            }
        }
        _ => PortMatcher::Set(ranges.into_boxed_slice()),
    }
}

fn parse_packet_length_u16(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: u16 = s.parse().ok()?;
    Some(u32::from(v))
}

fn parse_packet_length_spec(spec: &str) -> Option<PacketLengthRange> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((low_s, high_s)) = trimmed.split_once('-') {
        let low = parse_packet_length_u16(low_s)?;
        let high = parse_packet_length_u16(high_s)?;
        if low > high {
            return None;
        }
        return Some(PacketLengthRange { low, high });
    }
    let val = parse_packet_length_u16(trimmed)?;
    Some(PacketLengthRange { low: val, high: val })
}

fn parse_term_packet_lengths(snap: &FirewallTermSnapshot) -> (PacketLengthMatcher, bool) {
    let constrained = snap.packet_lengths.iter().any(|s| !s.trim().is_empty());
    let mut ranges: Vec<PacketLengthRange> = snap
        .packet_lengths
        .iter()
        .filter_map(|s| parse_packet_length_spec(s))
        .collect();
    let matcher = match ranges.len() {
        0 => PacketLengthMatcher::Any,
        1 => {
            let r = ranges.pop().expect("single range");
            if r.low == r.high {
                PacketLengthMatcher::Single(r.low)
            } else {
                PacketLengthMatcher::Range(r)
            }
        }
        _ => PacketLengthMatcher::Set(ranges.into_boxed_slice()),
    };
    (matcher, constrained)
}

fn build_u8_match_bitmap(values: &[u8]) -> [u64; 4] {
    let mut bitmap = [0u64; 4];
    for value in values {
        bitmap[(value / 64) as usize] |= 1u64 << (value % 64);
    }
    bitmap
}

fn build_u6_match_bitmap(values: &[u8]) -> u64 {
    let mut bitmap = 0u64;
    for value in values {
        if *value < 64 {
            bitmap |= 1u64 << value;
        }
    }
    bitmap
}
