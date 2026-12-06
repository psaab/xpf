"""Hermetic cells for rg_move_soak.py (#18583, matrix row H11).

Each verdict rule has a cell that fails when the rule is reverted, and the
orchestration is driven end to end by a fake cluster — including the exact
shape the operator hit on 2026-10-31: every move to the peer fails fabric auth
on clock skew, every move back prints "already primary".
"""

import ipaddress
import json
import os
import re
import subprocess
import tempfile
import time
import signal
import threading
import unittest
from unittest import mock

import rg_move_soak as soak


def status_text(owner: dict, me: int, fwd_extra: str = "", dup: bool = False, manual: dict = None) -> str:
    """Render node `me`'s own `show chassis cluster status` for {rg: owner}."""
    out = ["Cluster ID: 22", f"Node name: node{me}", "",
           "Node   Priority Status         Preempt  Manual   Monitor-failures", ""]
    manual = manual or {}
    for rg in sorted(owner):
        out.append(f"Redundancy group: {rg} , Failover count: 3")
        for node in (0, 1):
            is_manual = bool(manual.get((me, rg))) if node == me else False
            if owner[rg] == node:
                role = "primary"
            else:
                role = "secondary-hold" if is_manual else "secondary"
            man_str = "yes" if is_manual else "no"
            out.append(f"node{node}  {200 - 100 * node}      {role:<14} no       {man_str:<8} None")
            if node == me:
                act = "active" if owner[rg] == node else "inactive"
                out.append(f"  Forwarding: rg-active={act} vrrp-master=none{fwd_extra}")
                if dup:
                    out.append(f"  Forwarding: rg-active={act} vrrp-master=none")
        out.append("")
    return "\n".join(out)


def views(owner, extra0="", extra1=""):
    return soak.parse_status(status_text(owner, 0, extra0)), soak.parse_status(status_text(owner, 1, extra1))


class StatusOwnership(unittest.TestCase):
    def test_clean_owner_each_way(self):
        for owner in (0, 1):
            v0, v1 = views({2: owner})
            own = soak.rg_ownership(2, v0, v1)
            self.assertEqual(own.owner, owner, own.detail)
            self.assertFalse(own.dual_active)

    def test_secondary_hold_is_a_non_owner(self):
        v0, v1 = views({2: 1})
        v0[2].roles[0] = "secondary-hold"
        self.assertEqual(soak.rg_ownership(2, v0, v1).owner, 1)

    def test_dual_primary_in_own_views_is_dual_active(self):
        # Each node claims the RG in its OWN view: node0's view alone would
        # score this healthy (the #18503 rule).
        v0, _ = views({2: 0})
        _, v1 = views({2: 1})
        own = soak.rg_ownership(2, v0, v1)
        self.assertTrue(own.dual_active)
        self.assertIsNone(own.owner)

    def test_dual_primary_by_role_alone_is_dual_active(self):
        # node1 claims primary in its OWN view but has not applied it yet;
        # node0's view still lists node1 as secondary. Only node1's own row
        # shows the second claimant.
        v0, _ = views({2: 0})
        _, v1 = views({2: 1})
        v1[2].forwarding = "inactive"
        own = soak.rg_ownership(2, v0, v1)
        self.assertTrue(own.dual_active, own.detail)

    def test_both_forwarding_active_is_dual_active(self):
        v0, v1 = views({2: 0})
        v1[2].forwarding = "active"
        self.assertTrue(soak.rg_ownership(2, v0, v1).dual_active)

    def test_divergence_suffix_is_not_owned(self):
        v0, v1 = views({2: 0}, extra0=" -- DIVERGENCE: VRRP master on only some member interfaces")
        own = soak.rg_ownership(2, v0, v1)
        self.assertIsNone(own.owner)
        self.assertIn("DIVERGENCE", own.detail)

    def test_forwarding_must_follow_role(self):
        v0, v1 = views({2: 0})
        v0[2].forwarding = "inactive"  # node0 primary but not applied
        self.assertIsNone(soak.rg_ownership(2, v0, v1).owner)

    def test_rg10_header_is_not_rg1(self):
        v = soak.parse_status(status_text({10: 1}, 0))
        self.assertNotIn(1, v)
        self.assertIn(10, v)

    def test_duplicate_rows_are_unreadable(self):
        v0 = soak.parse_status(status_text({2: 0}, 0, dup=True))
        v1 = soak.parse_status(status_text({2: 0}, 1))
        self.assertIsNone(soak.rg_ownership(2, v0, v1).owner)

    def test_missing_view_is_unowned(self):
        v0, _ = views({2: 0})
        self.assertIsNone(soak.rg_ownership(2, v0, {}).owner)

    def test_real_loss_status_parses(self):
        text = """Redundancy group: 2 , Failover count: 0
node0  200      primary        no       no       None
  Takeover ready: yes
  Transfer ready: yes
  Forwarding: rg-active=active vrrp-master=none
node1  100      secondary      no       no       None
"""
        v = soak.parse_status(text)
        self.assertEqual(v[2].roles, {0: "primary", 1: "secondary"})
        self.assertEqual(v[2].forwarding, "active")


USER_ERROR = ("error: rpc error: code = Unavailable desc = cannot connect to peer on any fabric address: "
              "rpc error: code = Unauthenticated desc = fabric RPC authentication failed: invalid auth token "
              "(the token authenticates under an accepted key at a window 60s ahead of ours, so the PSK is "
              "correct; ... Synchronise NTP on both nodes)")


class CLIClassify(unittest.TestCase):
    def test_ok(self):
        self.assertEqual(soak.classify_cli(0, "Manual failover completed for redundancy group 2 (transfer committed)\n", 2)[0],
                         soak.CLI_OK)

    def test_ok_for_another_rg_is_not_ok(self):
        self.assertEqual(soak.classify_cli(0, "Manual failover completed for redundancy group 1 (transfer committed)", 2)[0],
                         soak.CLI_OTHER)

    def test_error_text_with_rc_zero_is_error(self):
        # The CLI can print `error:` and exit 0; the text decides.
        cls, first = soak.classify_cli(0, USER_ERROR, 2)
        self.assertEqual(cls, soak.CLI_ERROR)
        self.assertIn("fabric RPC authentication failed", first)

    def test_nonzero_rc_is_error_whatever_the_text(self):
        self.assertEqual(soak.classify_cli(1, "Manual failover completed for redundancy group 2 (transfer committed)", 2)[0],
                         soak.CLI_ERROR)

    def test_already_primary(self):
        self.assertEqual(soak.classify_cli(0, "Redundancy group 2 is already primary on node 0", 2)[0], soak.CLI_ALREADY)

    def test_unknown_text_is_other(self):
        self.assertEqual(soak.classify_cli(0, "Manual failover triggered for redundancy group 2", 2)[0], soak.CLI_OTHER)

    def test_fallback_reply_is_its_own_class_18559(self):
        text = "Manual failover triggered for redundancy group 2 (peer unreachable; resigned locally, break-before-make)"
        self.assertEqual(soak.classify_cli(0, text, 2, untargeted=True)[0], soak.CLI_FALLBACK)
        self.assertEqual(soak.classify_cli(0, text, 2)[0], soak.CLI_OTHER)

    def test_no_longer_primary_reply_is_a_fallback_18559(self):
        # clusterfailover.UntargetedNoLongerPrimaryMessage:
        # - peer-owned shape is OK, but the group left by election rather than
        #   by the transfer: VOID like the other fallbacks, never "unexpected
        #   CLI output" (docs/ha-rg-move-correctness.md troubleshooting row).
        # - ownerless shape ("no node reports it primary yet") returns
        #   codes.Unknown since #19033, so the CLI emits an rpc error and the
        #   soak classifies it as CLI_ERROR.
        peer_owned = ("Redundancy group 2 is no longer primary on this node (now secondary); node 1 reports it "
                      "primary. Nothing to resign: the group already left this node during the request")
        self.assertEqual(soak.classify_cli(0, peer_owned, 2, untargeted=True)[0], soak.CLI_FALLBACK)
        self.assertEqual(soak.classify_cli(0, peer_owned, 1, untargeted=True)[0], soak.CLI_OTHER)
        self.assertEqual(soak.classify_cli(0, peer_owned, 2)[0], soak.CLI_OTHER)

        ownerless = ("error: rpc error: code = Unknown desc = Redundancy group 2 is no longer primary on this node "
                     "(now secondary); no node reports it primary yet (an election is in progress). Nothing to "
                     "resign: the group already left this node during the request. Check `show chassis cluster "
                     "status` before retrying")
        for rc in (0, 1):
            self.assertEqual(soak.classify_cli(rc, ownerless, 2, untargeted=True)[0], soak.CLI_ERROR)
            self.assertEqual(soak.classify_cli(rc, ownerless, 2)[0], soak.CLI_ERROR)

    def test_dual_active_reply_is_a_fallback_18559(self):
        # clusterfailover.ResignNoteDualActive; the Go cell
        # TestSoakReplyNotesMatchGo18559 keeps the two texts in sync.
        text = "Manual failover triggered for redundancy group 2 (the peer is also primary; resigned locally)"
        self.assertEqual(soak.classify_cli(0, text, 2, untargeted=True)[0], soak.CLI_FALLBACK)
        self.assertEqual(soak.classify_cli(0, text, 2)[0], soak.CLI_OTHER)

    def test_triggered_is_accepted_only_for_an_untargeted_move_18559(self):
        text = "Manual failover triggered for redundancy group 2"
        self.assertEqual(soak.classify_cli(0, text, 2, untargeted=True)[0], soak.CLI_TRIGGERED)
        self.assertEqual(soak.classify_cli(0, text, 1, untargeted=True)[0], soak.CLI_OTHER)
        self.assertEqual(soak.classify_cli(0, text + " (superseded)", 2, untargeted=True)[0], soak.CLI_OTHER)
        self.assertEqual(soak.classify_cli(0, "Manual failover completed for redundancy group 2 (transfer committed)",
                                           2, untargeted=True)[0], soak.CLI_OK)


class MoveCommand(unittest.TestCase):
    def test_targeted_form_names_every_target(self):
        for target in (0, 1):
            self.assertEqual(soak.move_command(2, target, 0, soak.FORM_TARGETED),
                             (f"request chassis cluster failover redundancy-group 2 node {target}", False))

    def test_untargeted_away_names_no_node_only_away_from_the_issuer_18559(self):
        self.assertEqual(soak.move_command(1, 1, 0, soak.FORM_UNTARGETED_AWAY),
                         ("request chassis cluster failover redundancy-group 1", True))
        self.assertEqual(soak.move_command(1, 0, 0, soak.FORM_UNTARGETED_AWAY),
                         ("request chassis cluster failover redundancy-group 1 node 0", False))
        self.assertEqual(soak.move_command(2, 0, 1, soak.FORM_UNTARGETED_AWAY),
                         ("request chassis cluster failover redundancy-group 2", True))

    def test_skew_hint(self):
        self.assertIn("clock skew", soak.cli_error_hint(USER_ERROR))
        self.assertEqual(soak.cli_error_hint("error: something else"), "")


def rgres(rg=2, target=1, pre=0, cli=soak.CLI_OK, landed=0.8, dual=False, helper=None):
    if helper is None and landed is not None:
        helper = {target: True, 1 - target: False}
    return soak.RGMoveResult(rg, target, pre, "pre", cli, "first line", 0, 0.7, landed, "last", dual, helper)


GOOD_TRAFFIC = {"ping_lost": 3, "ping_max_gap_ms": 40.0, "ping_tail_replies": 95, "worst_stall_ms": 200.0,
                "worst_stall_stream": 5, "died_streams": [], "stalled_streams": [], "agg_zero_ms": 0.0, "tail_gbps": 20.0,
                "ping_covered": True, "iperf_covered": True}


def rec(rgs, traffic=None, v6=None):
    r = soak.MoveRecord(1, rgs[0].target, 0, 100.0, 105.0, rgs)
    r.traffic = {"v4": dict(GOOD_TRAFFIC) if traffic is None else traffic}
    if v6 is not None:
        r.traffic["v6"] = v6
    return r


class MoveVerdict(unittest.TestCase):
    B = soak.Budget()

    def verdict(self, r, traffic=True):
        return soak.move_verdict(r, self.B, traffic)

    def test_healthy_move_passes(self):
        self.assertEqual(self.verdict(rec([rgres()])), (soak.PASS, []))


    def test_udp_void_is_per_move_void_when_other_evidence_is_clean(self):
        r = rec([rgres()])
        r.udp_probe = {"status": soak.VOID, "detail": "missing synced UDP session"}
        self.assertEqual(self.verdict(r), (soak.VOID, ["missing synced UDP session"]))

    def test_udp_void_does_not_mask_an_independent_move_failure(self):
        r = rec([rgres(cli=soak.CLI_ERROR)])
        r.udp_probe = {"status": soak.VOID, "detail": "UDP post-move session unavailable"}
        verdict, reasons = self.verdict(r)
        self.assertEqual(verdict, soak.FAIL)
        self.assertTrue(any("CLI error" in reason for reason in reasons))
        self.assertTrue(any("UDP probe evidence VOID" in reason for reason in reasons))
    def test_precondition_failure_is_void_not_fail(self):
        # The cascade after a failed move: the RG is still on the target, the
        # CLI says "already primary". That is ONE VOID, not a second FAIL.
        v, why = self.verdict(rec([rgres(target=0, pre=0, cli=soak.CLI_ALREADY, landed=0.1)]))
        self.assertEqual(v, soak.VOID)
        self.assertIn("precondition", why[0])

    def test_unreadable_precondition_is_void(self):
        self.assertEqual(self.verdict(rec([rgres(pre=None)]))[0], soak.VOID)

    def test_already_primary_when_precondition_held_fails(self):
        v, why = self.verdict(rec([rgres(cli=soak.CLI_ALREADY)]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("already", why[0])

    def test_cli_error_fails(self):
        r = rgres(cli=soak.CLI_ERROR, landed=None)
        r.cli_first = USER_ERROR
        v, why = self.verdict(rec([r]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("clock skew", why[0])

    def test_fail_fast_refusal_is_a_cli_error_naming_the_clock(self):
        r = rgres(cli=soak.CLI_ERROR, landed=None)
        r.cli_first = ("error: rpc error: code = FailedPrecondition desc = cross-node request not sent: node1's wall "
                       "clock is 1m14.9s behind this node (measured 100ms ago over authenticated heartbeats), and "
                       "fabric RPC authentication fails past 1m0s of skew; fix time sync")
        v, why = self.verdict(rec([r]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("clock skew", why[0])

    def test_unexpected_cli_text_fails(self):
        self.assertEqual(self.verdict(rec([rgres(cli=soak.CLI_OTHER)]))[0], soak.FAIL)

    def test_move_that_did_not_land_fails(self):
        # CLI said committed, but the views never agreed: the move did not happen.
        v, why = self.verdict(rec([rgres(landed=None)]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("did not land", why[0])

    def test_dual_active_sample_fails(self):
        v, why = self.verdict(rec([rgres(dual=True)]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("dual-active", why[0])

    def test_revert_after_landing_fails(self):
        r = rgres()
        r.reverted = "node0=primary/active node1=secondary/inactive"
        v, why = self.verdict(rec([r]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("after landing", why[0])

    def test_helper_disagreeing_fails(self):
        v, why = self.verdict(rec([rgres(helper={1: False, 0: True})]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("helper", why[0])

    def test_helper_unreadable_fails(self):
        v, why = self.verdict(rec([rgres(helper={1: None, 0: False})]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("unreadable", why[0])

    def test_member_counters_on_the_old_node_fail(self):
        # Status and helper flipped; the RETH members that carried the packets
        # are still the old node's: the traffic did not move (review B1).
        r = rgres()
        r.follow_expected = True
        r.member_delta = {0: 90000, 1: 12}
        v, why = self.verdict(rec([r]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("did not follow to node1", why[0])
        r.member_delta = {0: 30, 1: 90000}
        self.assertEqual(self.verdict(rec([r]))[0], soak.PASS)
        r.member_delta = {0: None, 1: 90000}
        self.assertIn("unmeasured", self.verdict(rec([r]))[1][0])

    def test_member_counter_bounds_are_pinned(self):
        # The other node may carry at most 10 % of the target's packets (on
        # the WAN RG this is the only guard against a split path), and the
        # target at least follow_min_pkts (500).
        r = rgres()
        r.follow_expected = True
        for delta, want in (({0: 1500, 1: 10000}, soak.FAIL),   # 15 % on the old node
                            ({0: 900, 1: 10000}, soak.PASS),    # 9 %
                            ({0: 0, 1: 499}, soak.FAIL),        # under the minimum
                            ({0: 0, 1: 500}, soak.PASS)):
            r.member_delta = delta
            self.assertEqual(self.verdict(rec([r]))[0], want, delta)

    def test_lan_neighbour_on_the_old_node_fails(self):
        r = rgres()
        r.neigh_node = {"v4": 0}
        v, why = self.verdict(rec([r]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("neighbour entry", why[0])
        r.neigh_node = {"v4": 1, "v6": None}  # unresolved mid-run: unmeasured, not a pass
        v, why = self.verdict(rec([r]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("unmeasured", why[0])
        r.neigh_node = {"v4": 1, "v6": 0}
        v, why = self.verdict(rec([r]))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("v6 neighbour entry", why[0])

    def test_ping_gap_over_budget_fails(self):
        # Seat AF: COST must not absorb "the traffic stopped". A ping gap over
        # budget is a FAIL however the move landed.
        t = dict(GOOD_TRAFFIC, ping_max_gap_ms=1500.0, ping_lost=149)
        v, why = self.verdict(rec([rgres()], t))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("ping gap", why[0])

    def test_aggregate_outage_over_budget_fails(self):
        t = dict(GOOD_TRAFFIC, agg_worst_ms=1200.0)
        v, why = self.verdict(rec([rgres()], t))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("aggregate outage", why[0])

    def test_several_streams_stalling_is_not_a_cost(self):
        # Seat AF probe6: 7 of 8 streams stall 3 s with ping clean and one
        # stream alive. That is not one stream backing off.
        def window(dead):
            ivs = []
            for i in range(60):
                st = {sid: (0.0 if sid in dead and 1.0 <= i * 0.1 < 4.0 else 1.4e9)
                      for sid in (5, 7, 9, 11, 13, 15, 17, 19)}
                ivs.append((i * 0.1, (i + 1) * 0.1, st, sum(st.values())))
            replies = [(i * 0.01, i + 1) for i in range(600)]
            stalls, agg = soak.stream_stalls(ivs, 1e6)
            return soak.traffic_for_window(0.0, 6.0, soak.ping_gaps(replies), replies, stalls, agg, ivs, soak.Budget())
        self.assertEqual(self.verdict(rec([rgres()], window({5})))[0], soak.COST)
        for dead in ({5, 7}, {5, 7, 9, 11, 13, 15, 17}):
            v, why = self.verdict(rec([rgres()], window(dead)))
            self.assertEqual(v, soak.FAIL, dead)
            self.assertIn(f"{len(dead)} streams", why[0])

    def test_recovered_single_stream_stall_is_a_cost(self):
        t = dict(GOOD_TRAFFIC, worst_stall_ms=2500.0, stalled_streams=[5])
        v, why = self.verdict(rec([rgres()], t))
        self.assertEqual(v, soak.COST)
        self.assertIn("recovered", why[0])

    def test_stall_past_the_cost_cap_fails(self):
        v, why = self.verdict(rec([rgres()], dict(GOOD_TRAFFIC, worst_stall_ms=10500.0, stalled_streams=[5])))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("COST cap", why[0])
        self.assertEqual(self.verdict(rec([rgres()], dict(GOOD_TRAFFIC, worst_stall_ms=9900.0, stalled_streams=[5])))[0], soak.COST)

    def test_stream_that_never_recovers_fails(self):
        t = dict(GOOD_TRAFFIC, worst_stall_ms=9000.0, died_streams=[7])
        v, why = self.verdict(rec([rgres()], t))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("never recovered", why[0])

    def test_cost_does_not_hide_a_fail(self):
        t = dict(GOOD_TRAFFIC, worst_stall_ms=2500.0, stalled_streams=[5])
        v, why = self.verdict(rec([rgres(dual=True)], t))
        self.assertEqual(v, soak.FAIL)
        self.assertTrue(any("stalled" in w for w in why))

    def test_traffic_not_following_fails(self):
        # The RG moved in both views but nothing answers afterwards.
        t = dict(GOOD_TRAFFIC, ping_tail_replies=0)
        v, why = self.verdict(rec([rgres()], t))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("did not follow", " ".join(why))
        t = dict(GOOD_TRAFFIC, tail_gbps=0.0)
        self.assertEqual(self.verdict(rec([rgres()], t))[0], soak.FAIL)

    def test_ipv6_is_scored_too(self):
        v, why = self.verdict(rec([rgres()], v6=dict(GOOD_TRAFFIC, ping_tail_replies=0)))
        self.assertEqual(v, soak.FAIL)
        self.assertIn("v6", why[0])

    def test_traffic_ended_by_the_harness_is_void(self):
        # #19054: the run's planned end (or the soak's watchdog) left the
        # window unobserved: VOID, with the reason. So did a generator that
        # had stopped by itself in an EARLIER move, charged there.
        for kind in ("iperf", "ping"):
            for by, cause in (("harness", "the traffic run's planned end came before this window closed"),
                              ("after", "stopped by itself in move 2, which scored FAIL")):
                with self.subTest(kind=kind, by=by):
                    v, why = self.verdict(rec([rgres()], dict(GOOD_TRAFFIC, **{
                        f"{kind}_covered": False, f"{kind}_uncovered_by": by,
                        f"{kind}_uncovered_cause": cause})))
                    self.assertEqual(v, soak.VOID, why)
                    self.assertTrue(any("did not cover the move window" in w and cause in w for w in why), why)

    def test_traffic_generator_death_fails(self):
        # A generator that stopped by itself, before its planned end and not
        # by the soak, is a FAIL of the move (#19054 review), as is one whose
        # cause was not recorded.
        for kind in ("iperf", "ping"):
            for by in ("self", None):
                with self.subTest(kind=kind, by=by):
                    t = dict(GOOD_TRAFFIC, **{f"{kind}_covered": False})
                    if by:
                        t[f"{kind}_uncovered_by"] = by
                        t[f"{kind}_uncovered_cause"] = "it was last seen running 3.0 s before this window closed"
                    v, why = self.verdict(rec([rgres()], t))
                    self.assertEqual(v, soak.FAIL, why)
                    self.assertTrue(any("did not cover the move window" in w and "the move it stopped in" in w
                                        for w in why), why)

    def test_traffic_ignored_when_disabled(self):
        self.assertEqual(self.verdict(rec([rgres()], {}), traffic=False)[0], soak.PASS)

    def test_multi_rg_any_failure_fails(self):
        v, _ = self.verdict(rec([rgres(rg=1), rgres(rg=2, landed=None)]))
        self.assertEqual(v, soak.FAIL)


REAL_HELPER_STATUS = '{"status": {"ha_groups": [{"rg_id": 0, "active": false, "watchdog_timestamp": 45382, "forwarding_active": false, "lease_state": "inactive"}, {"rg_id": 1, "active": false, "watchdog_timestamp": 45382, "forwarding_active": false, "lease_state": "inactive"}, {"rg_id": 2, "active": false, "watchdog_timestamp": 45381, "forwarding_active": false, "lease_state": "inactive"}], "bindings": [{"interface": "ge-7-0-2", "queue_id": 0, "ifindex": 6, "rx_packets": 265995, "tx_packets": 70289003, "bound": true}, {"interface": "ge-7-0-1", "queue_id": 0, "ifindex": 5, "rx_packets": 78561686, "tx_packets": 562721, "bound": true}, {"interface": "ge-7-0-0", "queue_id": 0, "ifindex": 4, "rx_packets": 299380, "tx_packets": 8272509, "bound": true}, {"interface": "ge-7-0-2", "queue_id": 1, "ifindex": 6, "rx_packets": 2983317, "tx_packets": 12, "bound": true}, {"interface": "ge-7-0-1", "queue_id": 1, "ifindex": 5, "rx_packets": 14482103, "tx_packets": 3431739, "bound": true}, {"interface": "ge-7-0-0", "queue_id": 1, "ifindex": 4, "rx_packets": 451028, "tx_packets": 14482066, "bound": true}]}}'


class HelperSummary(unittest.TestCase):
    """HELPER_SNIPPET's parsing, against a real helper `status` reply
    (tcp fw1, 2026-10-31, trimmed). The `interface`/`ifname` key bug was
    found live only; this is the hermetic cell it lacked."""

    def test_real_status_reply(self):
        got = soak.helper_summary(json.loads(REAL_HELPER_STATUS))
        self.assertEqual(got["ha"], {"0": False, "1": False, "2": False})
        self.assertEqual(got["if"]["ge-7-0-1"], 78561686 + 562721 + 14482103 + 3431739)
        self.assertEqual(set(got["if"]), {"ge-7-0-0", "ge-7-0-1", "ge-7-0-2"})

    def test_forwarding_active_wins_over_active(self):
        r = {"status": {"ha_groups": [{"rg_id": 2, "active": True, "forwarding_active": False}],
                        "bindings": []}}
        self.assertEqual(soak.helper_summary(r)["ha"], {"2": False})
        r = {"status": {"ha_groups": [{"rg_id": 2, "active": True}], "bindings": []}}
        self.assertEqual(soak.helper_summary(r)["ha"], {"2": True})  # older helper

    def test_snippet_ships_the_same_parser(self):
        self.assertIn("def helper_summary(r):", soak.HELPER_SNIPPET)
        compile(soak.HELPER_SNIPPET, "<helper-snippet>", "exec")


class Summary(unittest.TestCase):
    def _moves(self, verdicts):
        out = []
        for i, v in enumerate(verdicts):
            m = rec([rgres()])
            m.index, m.verdict = i, v
            out.append(m)
        return out

    def test_exit_codes(self):
        s = soak.summarize
        self.assertEqual(s(self._moves([soak.PASS, soak.COST]), True, [], False)["exit"], 0)
        self.assertEqual(s(self._moves([soak.PASS, soak.COST]), True, [], True)["exit"], 1)
        self.assertEqual(s(self._moves([soak.PASS, soak.FAIL]), True, [], False)["exit"], 1)
        self.assertEqual(s(self._moves([soak.PASS, soak.VOID]), True, [], False)["exit"], 2)
        # A disabled check is never scored as a full PASS.
        self.assertEqual(s(self._moves([soak.PASS]), False, ["traffic"], False)["exit"], 2)


class Membership(unittest.TestCase):
    CONFIG = "\n".join([
        "set groups node0 interfaces ge-0/0/1 gigether-options redundant-parent reth1",
        "set groups node0 interfaces ge-0/0/2 gigether-options redundant-parent reth0",
        "set groups node1 interfaces ge-7/0/1 gigether-options redundant-parent reth1",
        "set groups node1 interfaces ge-7/0/2 gigether-options redundant-parent reth0",
        "set interfaces reth0 redundant-ether-options redundancy-group 1",
        "set interfaces reth1 redundant-ether-options redundancy-group 2",
    ])

    def test_rg_members(self):
        self.assertEqual(soak.rg_members(self.CONFIG), {1: ["ge-0-0-2", "ge-7-0-2"], 2: ["ge-0-0-1", "ge-7-0-1"]})

    def test_link_macs_and_neigh(self):
        links = ("2: fxp0: <BROADCAST> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\\    link/ether 10:66:6a:cc:b8:04 brd ff:ff:ff:ff:ff:ff\n"
                 "5: ge-7-0-1: <BROADCAST> mtu 9000 qdisc mq state UP\\    link/ether 02:bf:72:17:02:03 brd ff:ff:ff:ff:ff:ff\n"
                 "9: ge-7-0-2.50@ge-7-0-2: <BROADCAST> mtu 1500\\    link/ether 02:bf:72:17:01:01 brd ff:ff:ff:ff:ff:ff\n")
        macs = soak.link_macs(links)
        self.assertEqual(macs["02:bf:72:17:02:03"], "ge-7-0-1")
        self.assertEqual(macs["02:bf:72:17:01:01"], "ge-7-0-2.50")
        self.assertEqual(soak.neigh_mac("10.0.62.1 dev eth0 lladdr 02:bf:72:17:02:02 REACHABLE"), "02:bf:72:17:02:02")
        self.assertIsNone(soak.neigh_mac("10.0.62.1 dev eth0 FAILED"))


class Traffic(unittest.TestCase):
    def test_ping_parse_unwraps_seq(self):
        text = "\n".join([
            "[1000.000000] 64 bytes from 1.2.3.4: icmp_seq=65534 ttl=63 time=0.2 ms",
            "[1000.010000] 64 bytes from 1.2.3.4: icmp_seq=65535 ttl=63 time=0.2 ms",
            "[1000.030000] 64 bytes from 1.2.3.4: icmp_seq=1 ttl=63 time=0.2 ms",
            "PING noise",
        ])
        r = soak.parse_ping(text)
        self.assertEqual([s for _, s in r], [65534, 65535, 65537])
        gaps = soak.ping_gaps(r)
        self.assertEqual(gaps[1].lost, 1)

    def _ping(self, t0, n, missing=()):
        lines = []
        for i in range(n):
            if i in missing:
                continue
            lines.append(f"[{t0 + i * 0.01:.6f}] 64 bytes from x: icmp_seq={i + 1} ttl=63 time=0.1 ms")
        return "\n".join(lines)

    def _iperf(self, anchor, n, dead=None, streams=(5, 7)):
        lines = [f"{anchor + 0.002:.6f} " + json.dumps({"event": "start", "data": {"timestamp": {
            "timesecs": int(anchor), "timemillisecs": int(round(anchor * 1000))}}})]
        for i in range(n):
            st = []
            for sid in streams:
                bps = 0.0 if dead and sid == dead[0] and dead[1] <= i < dead[2] else 2e9
                st.append({"socket": sid, "start": i * 0.1, "end": (i + 1) * 0.1, "bits_per_second": bps})
            ev = {"event": "interval", "data": {"streams": st, "sum": {
                "start": i * 0.1, "end": (i + 1) * 0.1, "bits_per_second": sum(s["bits_per_second"] for s in st),
                "omitted": False}}}
            lines.append(f"{anchor + (i + 1) * 0.1 + 0.002:.6f} {json.dumps(ev)}")
        return "\n".join(lines)

    def test_window_attribution(self):
        # 10 s of ping at 100 pps, a 300 ms hole at 4.0 s; a stream dead for
        # 0.5 s at 6.0 s. Window A = [0,5), B = [5,10).
        replies = soak.parse_ping(self._ping(0.0, 1000, missing=range(400, 430)))
        gaps = soak.ping_gaps(replies)
        intervals, _, _ = soak.parse_iperf_stream(self._iperf(0.0, 100, dead=(7, 60, 65)))
        self.assertAlmostEqual(intervals[0][0], 0.0, places=2)
        stalls, agg = soak.stream_stalls(intervals, 1e6)
        b = soak.Budget()
        a = soak.traffic_for_window(0.0, 5.0, gaps, replies, stalls, agg, intervals, b)
        bb = soak.traffic_for_window(5.0, 9.99, gaps, replies, stalls, agg, intervals, b)
        self.assertEqual(a["ping_lost"], 30)
        self.assertAlmostEqual(a["ping_max_gap_ms"], 310.0, delta=1)
        self.assertEqual(a["worst_stall_ms"], 0.0)
        self.assertEqual(bb["ping_lost"], 0)
        self.assertAlmostEqual(bb["worst_stall_ms"], 500.0, delta=1)
        self.assertEqual(bb["worst_stall_stream"], 7)
        self.assertTrue(a["iperf_covered"] and a["ping_covered"])

    def test_vanished_stream_counts_as_stalled(self):
        intervals = [(0.0, 0.1, {5: 2e9, 7: 2e9}, 4e9), (0.1, 0.2, {5: 2e9}, 2e9), (0.2, 0.3, {5: 2e9}, 2e9)]
        stalls, _ = soak.stream_stalls(intervals, 1e6)
        self.assertEqual([(s.stream, round(s.seconds, 2)) for s in stalls], [(7, 0.2)])

    def test_uncovered_window_is_flagged(self):
        replies = soak.parse_ping(self._ping(0.0, 300))  # ping died at 3 s
        intervals, _, _ = soak.parse_iperf_stream(self._iperf(0.0, 30))
        stalls, agg = soak.stream_stalls(intervals, 1e6)
        t = soak.traffic_for_window(5.0, 10.0, soak.ping_gaps(replies), replies, stalls, agg, intervals, soak.Budget())
        self.assertFalse(t["ping_covered"])
        self.assertFalse(t["iperf_covered"])




class FakeClock:
    """Fake time. Listeners see every advance, so the fake LAN host can emit
    ping replies and iperf3 intervals as time passes, exactly as the real
    generators stream them while the soak sleeps.

    Soak.views() and Soak.helpers() call into the fake from two worker
    threads. Every advance therefore holds `lock` (#19041): an unlocked
    read-modify-write of `t` raced between those threads.
    """

    def __init__(self):
        self.t = 1_000_000.0
        self.listeners = []
        self.lock = threading.RLock()

    def _to(self, t):
        with self.lock:
            while self.t < t:
                step = min(0.05, t - self.t)
                self.t += step
                for fn in self.listeners:
                    fn(self.t)

    def now(self):
        with self.lock:
            self._to(self.t + 0.001)
            return self.t

    def sleep(self, s):
        with self.lock:
            self._to(self.t + max(0.0, s))


class Proc:
    """A fake generator process. Like Popen.poll(), poll() says whether it
    still runs, from the fake generator's lifetime. The soak reads liveness
    from the generators' output (#19054 review); poll() keeps the fake
    faithful to Popen, so earlier soaks that polled run against it too."""

    def __init__(self, alive=None):
        self.alive = alive

    def poll(self):
        return None if self.alive is None or self.alive() else 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


MEMBERS = {1: {0: "ge-0-0-2", 1: "ge-7-0-2"}, 2: {0: "ge-0-0-1", 1: "ge-7-0-1"}}
MACS = {(0, 1): "02:bf:72:16:01:00", (1, 1): "02:bf:72:16:01:01",
        (0, 2): "02:bf:72:16:02:02", (1, 2): "02:bf:72:16:02:03"}

class FakeMouseTarget:
    """Mouse-target socket state for the soak's pre-traffic reset."""

    def __init__(self, stale_ports=None, reset_fail=False, reset_timeout=False):
        self.established = dict(stale_ports or {})
        self.listening = {5210, 5211}
        self.reset_fail = reset_fail
        self.reset_timeout = reset_timeout
        self.checked_ports = []
        self.restarted = []

    def prepare_iperf(self, ports):
        self.checked_ports = list(ports)
        for port in sorted(set(ports)):
            count = self.established.get(port, 0)
            if not count:
                continue
            self.restarted.append(port)
            if self.reset_fail:
                return (f"could not restart mouse-iperf3@{port}.service after finding "
                        f"{count} ESTABLISHED sockets: injected restart failure")
            if self.reset_timeout:
                return ("mouse iperf reset timed out waiting for LISTEN with zero ESTABLISHED "
                        f"sockets on port(s) {port}")
            self.established.pop(port, None)
            self.listening.add(port)
        return None



class FakeCluster:
    """A two-node cluster plus a LAN host, in fake time.

    `skew_s` breaks the cross-node (fabric) path the way a skewed wall clock
    does; the local path (sync channel) works. `stuck_traffic` keeps every
    packet on the initial owner whatever the status says (review B1's
    fixture). `revert_after_s` hands an RG back that many seconds after a
    move lands. `dual_after_land` makes both nodes claim the RG for
    DUAL_HOLD_S after landing: a real dual-active STATE, which the soak's
    immediate re-sample sees again (#19041). `faults` maps a move number to a traffic fault injected
    0.3 s after that move's CLI: "gap" (a 1.5 s outage of ping and every
    stream), "stall" (stream 7 stalls 2.5 s), "die" (stream 7 stops for good).
    """

    # A real generator starts after the soak launches it (an incus exec,
    # iperf3's connect): its output, and the -t/-w it counts, begin this
    # long after the launch (#19054 review, rounds 2-3).
    GEN_START_DELAY_S = 0.15
    # iperf3 stamps its `start` event when it connects, this long before the
    # test start its interval offsets count from.
    IPERF_CONNECT_LEAD_S = 0.01
    IPERF_SIGINT = "interrupt - the client has terminated by signal Interrupt(2)"

    def __init__(self, clock, owner, skew_s=0.0, cli_rc_on_error=0, lag_polls=0, lan_off=3.0,
                 stuck_traffic=False, revert_after_s=None, dual_after_land=False, helper_lie=False,
                 busy_iperf=False, faults=None, dual_after_s=None, stale_iperf_ports=None,
                 iperf_reset_fail=False, iperf_reset_timeout=False, untargeted_reply="transfer",
                 routed_dead=(), host_route_lag_s=0.0, host_anchor_everywhere=False,
                 host_standby_routed=False, host_anchor_dead=(),
                 host_old_owner_leak_s=0.0, host_anchor_lag_s=0.0):
        self.clock_ = clock
        # #19050: routed probes that never answer (their baseline control
        # fails), the new WAN owner's host-originated routed-path lag after
        # an RG1 landing, and an anchor both nodes reach (it cannot tell the
        # WAN owner from the standby).
        self.routed_dead = set(routed_dead)
        self.host_route_lag_s = host_route_lag_s
        self.host_anchor_everywhere = host_anchor_everywhere
        # R4 F2 / #19547: a standby whose routed ping answers (a covering route
        # resolved its default), nodes whose WAN gateway never answers, and
        # mid-run old-owner/new-owner leak timings.
        self.host_standby_routed = host_standby_routed
        self.host_anchor_dead = set(host_anchor_dead)
        self.host_old_owner_leak_s = host_old_owner_leak_s
        self.host_anchor_lag_s = host_anchor_lag_s
        self.route_files = {}  # name -> (path, interval_s)
        self.route_seq = {}
        self.host_files = {}  # (node, "anchor"|"routed") -> path
        self.host_tick = {}
        self.node_cmds = []
        # #18559: how the fake answers the UNTARGETED form issued on the owner.
        # "transfer": the fix (a make-before-break transfer, "transfer
        # committed"). "triggered": the pre-#18559 local resign, landing 0.5 s
        # later when the peer's heartbeat claims the RG. "fallback": a
        # post-#18559 build whose transfer never reached the peer.
        self.untargeted_reply = untargeted_reply
        self.owner = dict(owner)
        self.initial = dict(owner)
        self.manual = {}
        self.stuck_manual = set()
        self.skew_s = skew_s
        self.cli_rc_on_error = cli_rc_on_error
        self.lag_polls = lag_polls
        self.lan_off = lan_off
        self.stuck_traffic = stuck_traffic
        self.revert_after_s = revert_after_s
        self.dual_after_land = dual_after_land
        self.dual_after_s = dual_after_s  # a dual-active period starting this long after landing
        # ONE sample's two reads claim the RG this long after landing: each
        # node's next read renders it primary once (the pre-#19041 shape).
        self.dual_reads_after_s = None  # set by a cell (not a constructor argument: #18559 extends it)
        self.dual_reads = set()
        self.helper_lie = helper_lie
        self.busy_iperf = busy_iperf
        self.faults = faults or {}
        self.mouse_target = FakeMouseTarget(stale_iperf_ports, iperf_reset_fail, iperf_reset_timeout)
        self.target_prepared = False
        self.target_prepared_when_generators_started = None
        self.pending = {}
        self.landed_at = {}
        self.dual_until = float("-inf")  # both nodes claim every RG while clock < dual_until
        self.fw = {0: "fake:fw0", 1: "fake:fw1"}
        self.lan = "fake:lan"
        self.commands = []
        self.moves_seen = 0
        self.counters = {0: {}, 1: {}}
        self.files = {}
        self.ping_O = {}
        self.heartbeats = 0
        self.watchdog_limit_s = None
        self.watchdog_start_out = "watchdog-running"
        self.watchdog_marker = None
        self.watchdog_rc = 0
        self.gen_start = None
        self.last_emit = None
        self.udp_probe_started_at = None
        self.udp_probe_run_id = None
        self.udp_probe_identity_port = 41000
        self.udp_probe_lost_after_seq = None
        self.udp_probe_next_seq = 0
        self.udp_probe_sent = set()
        self.udp_probe_replied = set()
        self.udp_probe_boot_id = "0123456789abcdef0123456789abcdef"
        self.udp_probe_session_value = 71
        self.udp_probe_recreate_at = None
        self.udp_probe_session_queries = []
        self.udp_probe_snapshot_count = 0
        self.ping_seq = {}
        self.route_O = {}
        self.iv_index = {}
        self.gen_t0 = {}        # (kind, fam) -> when its output starts (fake clock)
        self.gen_end = {}       # (kind, fam) -> when its output stops
        self.planned_end = {}   # (kind, fam) -> when its own -t/-w runs out
        self.gen_events = set()  # (kind, fam, "start"|"end") already written
        self.killed = set()     # generators that did not reach their -t/-w
        self.reader_delay = 0.002  # the LAN-side reader's arrival-stamp delay
        self.watchdog_token = None
        self.events = []  # (lan_t0, lan_t1, kind)
        self._status_lock = threading.Lock()
        self.v6_neigh_initial = None
        self.v6_neigh_rc = 0
        self.v6_neigh_after = None
        self.v6_neigh_after_rc = 0
        self.v6_probe_resolves = True
        self.v6_probe_rc = 0
        self.v6_probe_out = "1 packets transmitted, 1 received, 0% packet loss"
        self.v6_probe_calls = []
        self.v6_owner_addrs_calls = []
        self._v6_probed = False
        self.last_v6_route_raw = ""
        self.last_neigh_rc = 0
        clock.listeners.append(self._tick)

    # -- cluster -------------------------------------------------------

    def prepare_iperf(self, ports):
        result = self.mouse_target.prepare_iperf(ports)
        self.target_prepared = result is None
        return result

    def udp_probe_start(self, run_id, target, port):
        if "udp-start-fail" in self.faults.values():
            return "fake UDP probe setup failed"
        self.udp_probe_started_at = self.clock_.t
        self.udp_probe_run_id = run_id
        self.udp_probe_identity_port = 41000
        self.udp_probe_lost_after_seq = None
        self.udp_probe_next_seq = 0
        self.udp_probe_sent = set()
        self.udp_probe_replied = set()
        self.udp_probe_session_value = 71
        self.udp_probe_recreate_at = None
        return None

    def _advance_udp_probe(self, t):
        if self.udp_probe_started_at is None:
            return
        count = max(1, int((t - self.udp_probe_started_at) /
                           soak.udp_session_probe.INTERVAL_S) + 1)
        while self.udp_probe_next_seq < count:
            seq = self.udp_probe_next_seq
            self.udp_probe_sent.add(seq)
            if self.udp_probe_lost_after_seq is None or seq < self.udp_probe_lost_after_seq:
                self.udp_probe_replied.add(seq)
            self.udp_probe_next_seq += 1

    def udp_probe_snapshot(self, run_id):
        if run_id != self.udp_probe_run_id or self.udp_probe_started_at is None:
            return None
        self.udp_probe_snapshot_count += 1
        self._advance_udp_probe(self.clock_.t)
        lines = ["BOOT " + self.udp_probe_boot_id + "\n",
                 "SOCKET 10.0.61.2 39000 203.0.113.9 6201\n"]
        for seq in sorted(self.udp_probe_sent):
            lines.append(f"SENT {seq}\n")
            if seq in self.udp_probe_replied:
                lines.append(f"REPLY {seq} 203.0.113.9 {self.udp_probe_identity_port}\n")
        return "".join(lines)

    def udp_probe_session_id(self, node, probe_snapshot):
        self.udp_probe_session_queries.append(node)
        if self.faults.get(self.moves_seen + 1) == "udp-restart-in-session-query":
            self.udp_probe_boot_id = "fedcba9876543210fedcba9876543210"
        if self.faults.get(self.moves_seen + 1) == "udp-pre-session-missing":
            return None, None
        try:
            parsed = soak.udp_session_probe.parse_log(probe_snapshot)
        except ValueError as exc:
            return None, str(exc)
        if parsed.socket_tuple is None:
            return None, "missing fake UDP socket tuple"
        return str(self.udp_probe_session_value), None

    def udp_probe_stop(self, run_id):
        self.udp_probe_started_at = None
        self.udp_probe_run_id = None

    def forwarder(self, rg):
        return self.initial.get(rg, 0) if self.stuck_traffic else self.owner.get(rg, 0)

    def _apply_time(self, t):
        for rg, (target, at) in list(self.pending.items()):
            if t >= at:
                self.owner[rg] = target
                self.landed_at[rg] = t
                del self.pending[rg]
                if self.faults.get(self.moves_seen) == "udp-lost-at-landing":
                    # The probe answers right up to the landing and never
                    # after it: only a checkpoint taken AT the landing sees
                    # the loss (one taken at the CLI return counts the
                    # replies in between).
                    self._advance_udp_probe(t)
                    self.udp_probe_lost_after_seq = self.udp_probe_next_seq
                if self.dual_after_land:
                    self.dual_until = t + self.DUAL_HOLD_S
        if self.udp_probe_recreate_at is not None and t >= self.udp_probe_recreate_at:
            self.udp_probe_session_value = 84
            self.udp_probe_recreate_at = None
        if self.dual_after_s is not None:
            for rg, at in list(self.landed_at.items()):
                if t - at >= self.dual_after_s and (rg, at) not in getattr(self, "_dual_done", set()):
                    self._dual_done = getattr(self, "_dual_done", set()) | {(rg, at)}
                    self.dual_until = t + self.DUAL_HOLD_S
        if self.dual_reads_after_s is not None:
            for rg, at in list(self.landed_at.items()):
                if t - at >= self.dual_reads_after_s and (rg, at) not in getattr(self, "_dual_reads_done", set()):
                    self._dual_reads_done = getattr(self, "_dual_reads_done", set()) | {(rg, at)}
                    self.dual_reads = {0, 1}
        if self.revert_after_s is not None:
            for rg, at in list(self.landed_at.items()):
                if t - at >= self.revert_after_s and self.owner[rg] == 1:
                    self.owner[rg] = 0
                    del self.landed_at[rg]

    def cli(self, node, cmd):
        self.commands.append((node, cmd))
        m_reset = re.match(r"request chassis cluster failover reset redundancy-group (\d+)$", cmd)
        if m_reset:
            rg = int(m_reset.group(1))
            if (node, rg) not in self.stuck_manual:
                self.manual[(node, rg)] = False
            return 0, f"Manual failover reset for redundancy group {rg}\n"
        m = re.match(r"request chassis cluster failover redundancy-group (\d+)(?: node (\d))?$", cmd)
        rg = int(m.group(1))
        untargeted = m.group(2) is None
        # The untargeted form moves the RG away from the node it runs on.
        target = 1 - node if untargeted else int(m.group(2))
        self.manual[(1 - target, rg)] = True
        self.moves_seen += 1
        lan_now = self.clock_.t + self.lan_off
        fault = self.faults.get(self.moves_seen)
        if self.udp_probe_lost_after_seq is not None and fault != "udp-lost":
            self.udp_probe_lost_after_seq = None
        if fault == "gap":
            self.events.append((lan_now + 0.3, lan_now + 1.8, "gap"))
        elif fault == "stall":
            self.events.append((lan_now + 0.3, lan_now + 2.8, "stall"))
        elif fault == "outage":
            self.events.append((lan_now + 0.3, lan_now + 3.8, "gap"))
        elif fault == "rgap":
            # #19050: routed destinations only, 3 s (the connected path is fine).
            self.events.append((lan_now + 0.3, lan_now + 3.3, "rgap"))
        elif fault == "die":
            self.events.append((lan_now + 0.3, float("inf"), "stall"))
        elif fault == "udp-recreated-after-landing":
            self.udp_probe_recreate_at = self.clock_.t + 0.9
        elif fault == "udp-lost":
            self._advance_udp_probe(self.clock_.t)
            self.udp_probe_lost_after_seq = self.udp_probe_next_seq
        elif fault == "udp-recover":
            self.udp_probe_lost_after_seq = None
        self.clock_.sleep(0.6)
        if target != node and abs(self.skew_s) > 60:
            return self.cli_rc_on_error, USER_ERROR + "\n"
        if self.owner[rg] == target:
            return 0, f"Redundancy group {rg} is already primary on node {target}\n"
        if untargeted and self.untargeted_reply == "no-longer-primary":
            # The peer claimed the group while the request ran: an OK reply,
            # and the group is the peer's by election, not by the transfer.
            self.owner[rg] = target
            self.landed_at[rg] = self.clock_.t
            return 0, (f"Redundancy group {rg} is no longer primary on this node (now secondary); node {target} "
                       f"reports it primary. Nothing to resign: the group already left this node during the "
                       f"request\n")
        if untargeted and self.untargeted_reply in ("triggered", "fallback"):
            self.pending[rg] = (target, self.clock_.t + 0.5)
            note = (" (peer unreachable; resigned locally, break-before-make)"
                    if self.untargeted_reply == "fallback" else "")
            return 0, f"Manual failover triggered for redundancy group {rg}{note}\n"
        if self.lag_polls:
            self.pending[rg] = (target, self.clock_.t + self.lag_polls * 0.5)
        else:
            self.owner[rg] = target
            self.landed_at[rg] = self.clock_.t
            if self.dual_after_land:
                self.dual_until = self.clock_.t + self.DUAL_HOLD_S
        return 0, f"Manual failover completed for redundancy group {rg} (transfer committed)\n"

    STATUS_READ_S = 0.15  # one `show chassis cluster status` read, in fake time
    DUAL_HOLD_S = 1.0     # how long a fixture's dual-active state lasts

    def status(self, node):
        """One node's own view, read at ONE instant: when this call starts.

        Each call is independent, like production's two `incus exec ... cli`
        reads. Nothing ties node0's read to node1's, so a landing between
        them shows one node's view from before it and the other's from after
        it (#19041). `_status_lock` keeps the two worker threads' updates of
        the shared fake state apart. The read's fake time is spent outside
        that lock, on the clock, which has its own lock."""
        with self._status_lock:
            self._apply_time(self.clock_.t)
            if self.clock_.t < self.dual_until or node in self.dual_reads:
                self.dual_reads.discard(node)
                view = status_text({rg: node for rg in self.owner}, node, manual=self.manual)
            else:
                view = status_text(self.owner, node, manual=self.manual)
        self.clock_.sleep(self.STATUS_READ_S)
        return view

    def helper(self, node):
        ha = {rg: (o == node) != self.helper_lie for rg, o in self.owner.items()}
        return {"ha": ha, "if": dict(self.counters[node])}

    def config_set(self, node):
        return Membership.CONFIG

    def links(self, node):
        out = []
        for (n, rg), mac in MACS.items():
            if n == node:
                out.append(f"{rg + 3}: {MEMBERS[rg][n]}: <BROADCAST> mtu 9000\\    link/ether {mac} brd ff:ff:ff:ff:ff:ff")
        return "\n".join(out)

    def neigh(self, addr, dev=""):
        if ":" in addr and self.v6_neigh_initial is not None:
            if not self._v6_probed:
                self.last_neigh_rc = self.v6_neigh_rc
                return self.v6_neigh_initial
            self.last_neigh_rc = self.v6_neigh_after_rc
            if not self.v6_probe_resolves:
                return "" if self.v6_neigh_after is None else self.v6_neigh_after
        else:
            self.last_neigh_rc = 0
        return f"{addr} dev {dev or 'eth0'} lladdr {MACS[(self.forwarder(2), 2)]} REACHABLE"

    def lan_v6_router(self):
        self.last_v6_route_raw = "default via fe80::bf72:16:2 dev eth0 proto ra metric 1024 pref medium"
        return ("fe80::bf72:16:2", "eth0")

    def probe_v6_router(self, addr, dev):
        self.v6_probe_calls.append((addr, dev))
        self._v6_probed = True
        return self.v6_probe_rc, self.v6_probe_out

    def node_v6_addrs(self, node, ifaces):
        self.v6_owner_addrs_calls.append((node, list(ifaces)))
        lines = []
        for iface in (ifaces or [MEMBERS[2][node]]):
            lines.append(
                f"5: {iface}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000\n"
                f"    inet6 fe80::bf72:16:2/64 scope link\n"
                f"       valid_lft forever preferred_lft forever"
            )
        return "\n".join(lines)

    def clock(self, ref):
        if ref == self.lan:
            return self.clock_.t + self.lan_off
        return self.clock_.t + (self.skew_s if ref == self.fw[1] else 0.0)

    def chrony(self, node):
        return "Leap status : Normal"

    # -- LAN host traffic generators -----------------------------------

    def popen_lan(self, script, outfile):
        m = re.search(r"\.route(\w+)\.pid", script)
        if m:
            name = m.group(1)
            interval = float(re.search(r" -i ([0-9.]+) ", script).group(1))
            self.route_files[name] = (outfile, interval)
            self.route_O[name] = " -O " in script
            if self.gen_start is None:
                self.gen_start = self.last_emit = self.clock_.t
            t0 = self.clock_.t + self.GEN_START_DELAY_S
            self.gen_t0[("route", name)] = t0
            mw = re.search(r" -w (\d+) ", script)
            if mw:
                self.gen_end[("route", name)] = self.planned_end[("route", name)] = t0 + int(mw.group(1))
            return Proc(alive=lambda n=name: self._gen_alive("route", n)), open(os.devnull, "w")
        kind = "iperf" if "iperf3" in script else "ping"
        fam = "v6" if " -6 " in script else "v4"
        self.files[(kind, fam)] = outfile
        if kind == "ping":
            self.ping_O[fam] = " -O " in script
        if self.gen_start is None:
            self.target_prepared_when_generators_started = self.target_prepared
            self.gen_start = self.last_emit = self.clock_.t
        t0 = self.clock_.t + self.GEN_START_DELAY_S
        self.gen_t0[(kind, fam)] = t0
        # #19054: the generator stops by itself after its own -t/-w seconds,
        # counted from its own start.
        m = re.search(r" -t (\d+) " if kind == "iperf" else r" -w (\d+) ", script)
        if m:
            self.gen_end[(kind, fam)] = self.planned_end[(kind, fam)] = t0 + int(m.group(1))
        if kind == "iperf" and self.busy_iperf:
            with open(outfile, "a") as f:
                f.write(f"{self._stamp(self.clock_.t)} " + json.dumps(
                    {"event": "error", "data": "error - the server is busy running a test. try again later"}) + "\n")
        return Proc(alive=lambda k=kind, f=fam: self._gen_alive(k, f)), open(os.devnull, "w")

    def _gen_alive(self, kind, fam):
        if self.gen_start is None or (kind == "iperf" and self.busy_iperf):
            return False
        return self.clock_.t < self.gen_end.get((kind, fam), float("inf"))

    def _stamp(self, at):
        """The LAN reader's stamp for a line written at fake time `at`: its
        wall clock (the LAN clock), then its monotonic clock (the fake clock)
        read just before and after."""
        m = at + self.reader_delay
        if not hasattr(soak, "parse_arrival"):
            return f"{m + self.lan_off:.6f}"  # the reader before the D1 correction (for RED)
        return f"{m + self.lan_off:.6f}@{m:.6f}:{m:.6f}"

    def _iperf_event(self, fam, at, event, data):
        """Write an iperf3 event that happened at fake time `at`."""
        with open(self.files[("iperf", fam)], "a") as f:
            f.write(f"{self._stamp(at)} " + json.dumps({"event": event, "data": data}) + "\n")

    def sigint(self, kinds, at):
        """The harness's SIGINT at fake time `at`: iperf3 reports it and its
        end, as iperf3 3.22 does; each listed generator's output stops."""
        for kind, fam in kinds:
            self.gen_end[(kind, fam)] = min(self.gen_end.get((kind, fam), float("inf")), at)
            self.killed.add((kind, fam))
            if kind == "iperf":
                self._iperf_event(fam, at, "error", self.IPERF_SIGINT)
                self._iperf_event(fam, at, "end", {})

    def lan_sh(self, script):
        # The soak's stop: it records which generators were running, then
        # SIGINTs them (generator_stop_script).
        self.lan_scripts = getattr(self, "lan_scripts", []) + [script]
        if self.gen_start is None:
            return 0, ""
        now = self.clock_.t
        all_gens = list(self.files) + [("route", n) for n in self.route_files]
        up = sorted((kind, fam) for kind, fam in all_gens if self._gen_alive(kind, fam))
        self.sigint(up, now)
        self.gen_start = None  # generators stopped
        return 0, f"STOPPED {now + self.lan_off:.6f}" + "".join(f" {k}{f}" for k, f in up) + "\n"

    def start_traffic_watchdog(self, run_id, limit_s, token=None):
        self.watchdog_token = token
        self.watchdog_limit_s = limit_s
        self.watchdog_started_before_generators = self.gen_start is None
        return 0, self.watchdog_start_out

    def traffic_heartbeat(self, run_id):
        self.heartbeats += 1

    def traffic_watchdog_fired(self, run_id):
        if not hasattr(soak, "parse_watchdog_marker"):
            # The soak before #19054's round-2 fold read only the marker's
            # text (its IncusCluster ignored the rc), so earlier soaks run
            # against this fake for RED, as they did against the real one.
            return self.watchdog_marker or None
        return self.watchdog_rc, self.watchdog_marker or ""

    # -- node-side host-originated probes (#19050) ----------------------

    def popen_node(self, node, script, outfile):
        kind = re.search(r"\.host(anchor|routed)\.pid", script).group(1)
        self.host_files[(node, kind)] = outfile
        self.node_cmds.append((node, script))
        return Proc(), open(os.devnull, "w")

    def node_sh(self, node, script):
        self.node_cmds.append((node, script))
        self.host_files = {}
        return 0, ""

    def _host_reaches(self, node, kind, t):
        """Does `node`'s own ping reach its target at fake time t? The WAN
        RG (RG1) owner reaches the connected anchor at once (or after
        host_anchor_lag_s) and the routed target host_route_lag_s after its
        landing; a standby reaches neither (unless host_standby_routed,
        host_old_owner_leak_s, or host_anchor_everywhere is set)."""
        wan = 1
        if kind == "anchor" and node in self.host_anchor_dead:
            return False
        landed = self.landed_at.get(wan)
        if self.forwarder(wan) != node:
            if kind == "routed":
                if self.host_standby_routed:
                    return True
                return landed is not None and 0.0 <= t - landed < self.host_old_owner_leak_s
            return kind == "anchor" and self.host_anchor_everywhere
        if kind == "anchor":
            return landed is None or t - landed >= self.host_anchor_lag_s
        return landed is None or t - landed >= self.host_route_lag_s

    def _emit_routed(self, t):
        for name, (path, interval) in list(self.route_files.items()):
            t0 = self.gen_t0.get(("route", name), self.gen_start)
            t_gen = min(t, self.gen_end.get(("route", name), t))
            seq = self.route_seq.get(name, 0)
            with open(path, "a") as f:
                while t0 + (seq + 1) * interval <= t_gen:
                    seq += 1
                    ts = t0 + seq * interval + self.lan_off
                    if name in self.routed_dead or self._in(ts, "gap") or self._in(ts, "rgap"):
                        if self.route_O.get(name):
                            f.write(f"[{ts:.6f}] no answer yet for icmp_seq={seq % 65536}\n")
                        continue
                    f.write(f"[{ts:.6f}] 64 bytes from r: icmp_seq={seq % 65536} ttl=60 time=1.0 ms\n")
            self.route_seq[name] = seq
        for (node, kind), path in list(self.host_files.items()):
            k = self.host_tick.get((node, kind), 0)
            with open(path, "a") as f:
                while self.gen_start + (k + 1) * 0.01 <= t:
                    k += 1
                    ft = self.gen_start + k * 0.01
                    ts = ft + (self.skew_s if node == 1 else 0.0)  # the node's own clock
                    if self._host_reaches(node, kind, ft):
                        f.write(f"[{ts:.6f}] 64 bytes from h: icmp_seq={k % 65536} ttl=62 time=0.5 ms\n")
                    elif k % 5 == 0:
                        f.write("ping: connect: Invalid argument\n")
            self.host_tick[(node, kind)] = k

    def _in(self, lan_t, kind):
        return any(a <= lan_t < b and (k == kind or (k == "gap" and kind != "rgap")) for a, b, k in self.events)

    def _tick(self, t):
        self._advance_udp_probe(t)
        # RETH-member counters: whoever forwards each RG carries its packets.
        for rg, by_node in MEMBERS.items():
            if rg in self.owner:
                n = self.forwarder(rg)
                name = by_node[n]
                self.counters[n][name] = self.counters[n].get(name, 0) + 500
        if self.gen_start is None:
            return
        self._emit_routed(t)
        for (kind, fam), path in list(self.files.items()):
            if kind == "iperf" and self.busy_iperf:
                continue
            t0 = self.gen_t0[(kind, fam)]
            t_gen = min(t, self.gen_end.get((kind, fam), t))
            if kind == "iperf" and t >= t0 and (kind, fam, "start") not in self.gen_events:
                self.gen_events.add((kind, fam, "start"))
                stamp = t0 - self.IPERF_CONNECT_LEAD_S + self.lan_off
                self._iperf_event(fam, t0, "start", {"timestamp": {
                    "timesecs": int(stamp), "timemillisecs": int(stamp * 1000)}})
            with open(path, "a") as f:
                if kind == "ping":
                    seq = self.ping_seq.get(fam, 0)
                    while t0 + (seq + 1) * 0.01 <= t_gen:
                        seq += 1
                        ts = t0 + seq * 0.01 + self.lan_off
                        if not self._in(ts, "gap"):
                            f.write(f"[{ts:.6f}] 64 bytes from x: icmp_seq={seq % 65536} ttl=63 time=0.1 ms\n")
                        elif self.ping_O.get(fam):  # ping -O reports each unanswered probe
                            f.write(f"[{ts:.6f}] no answer yet for icmp_seq={seq % 65536}\n")
                    self.ping_seq[fam] = seq
                else:
                    i = self.iv_index.get(fam, 0)
                    while t0 + (i + 1) * 0.1 <= t_gen + 1e-9:
                        mid = t0 + i * 0.1 + 0.05 + self.lan_off
                        gap = self._in(mid, "gap")
                        st = []
                        for sid in (5, 7, 9):
                            dead = gap or (sid == 7 and self._in(mid, "stall"))
                            st.append({"socket": sid, "start": i * 0.1, "end": (i + 1) * 0.1,
                                       "bits_per_second": 0.0 if dead else 2e9})
                        ev = {"event": "interval", "data": {"streams": st, "sum": {
                            "start": i * 0.1, "end": (i + 1) * 0.1,
                            "bits_per_second": sum(s["bits_per_second"] for s in st), "omitted": False}}}
                        f.write(f"{self._stamp(t0 + (i + 1) * 0.1)} {json.dumps(ev)}\n")
                        i += 1
                    self.iv_index[fam] = i
            end = self.planned_end.get((kind, fam))
            if (kind == "iperf" and end is not None and t >= end and (kind, fam) not in self.killed
                    and (kind, fam, "end") not in self.gen_events):
                self.gen_events.add((kind, fam, "end"))  # its -t ran out
                self._iperf_event(fam, end, "end", {})


def run_fake(cluster, clock, moves=6, rgs="2", issuer=0, sleep_s=5.0, traffic=True, helper_check=True,
             v6=False, restore=True, files=None, strict_cost=False, managed_v6=None, form=soak.FORM_TARGETED,
             expect_transfer=False, routed=None, host4=False, traffic_s=None, now_fn=None):
    with tempfile.TemporaryDirectory() as d:
        cfg = soak.Config(moves=moves, sleep_s=sleep_s, rgs=rgs, issuer=issuer, traffic=traffic, form=form,
                          helper_check=helper_check, restore=restore, strict_cost=strict_cost,
                          iperf4_on_mouse_target=True,
                          iperf6_on_mouse_target=v6 if managed_v6 is None else managed_v6,
                          budget=soak.Budget(converge_s=sleep_s, expect_transfer=expect_transfer), outdir=d, run_id="t",
                          target4="172.16.80.200", target6="2001:db8::200" if v6 else "",
                          lan_vip4="10.0.61.1", routed=list(routed or []),
                          host4_target="172.16.100.200" if host4 else "",
                          host4_anchor="172.16.50.1" if host4 else "",
                          **({"traffic_s": traffic_s} if traffic_s is not None else {}))
        logs = []
        kw = {"mono_fn": clock.now} if now_fn is not None else {}
        rc = soak.Soak(cfg, cluster, now_fn=now_fn or clock.now, sleep_fn=clock.sleep, log=logs.append, **kw).run()
        with open(os.path.join(d, "result.json")) as f:
            res = json.load(f)
        if files is not None:
            files.extend(sorted(os.listdir(d)))
    return rc, res, logs


def verdicts(res):
    return [m["verdict"] for m in res["moves"]]




class CappedFlowSessionCLI:
    """The remote `cli`'s `show security flow session` (#19038).

    cmd/cli/show_flow.go parseFlowSessionArgs defaults Limit to 100, and
    pkg/grpcapi getSessionsLegacy returns the first `limit` matching forward
    sessions in BPF hash order while counting every match into Total. The
    hash order depends on each node's map seed, so `probe_row[node]` is
    where the probe falls in that node's walk. Each new probe socket gets a
    new tuple, and with it a new row.
    """

    FILLERS = 150
    PROBE = ("10.0.61.2", 39000, "203.0.113.9", 6201, "udp")  # FakeCluster's SOCKET line

    def __init__(self, probe_row, probe_id):
        self.probe_row = dict(probe_row)
        self.probe_id = probe_id
        self.queries = []

    def table(self, node):
        rows = []
        for k in range(self.FILLERS):
            if k % 10 == 0:
                # Earlier probe sockets' lingering flows: same client, target
                # and port, different source port.
                rows.append((1000 + k, "10.0.61.2", 30000 + k, "203.0.113.9", 6201, "udp"))
            else:
                rows.append((1000 + k, f"10.0.61.{10 + k % 200}", 40000 + k, "172.16.80.202", 5211, "tcp"))
        rows.insert(self.probe_row[node], (self.probe_id(),) + self.PROBE)
        return rows

    def run(self, node, cmd):
        self.queries.append((node, cmd))
        words = cmd.split()
        if words[:4] != ["show", "security", "flow", "session"]:
            return 1, f"error: unexpected command {cmd!r}\n"
        limit, preds, args = 100, [], words[4:]
        if len(args) % 2:
            return 1, f'error: missing value for "{args[-1]}"\n'
        for key, val in zip(args[::2], args[1::2]):
            if key == "limit":
                limit = int(val)
            elif key in ("source-prefix", "destination-prefix"):
                net, col = ipaddress.ip_network(val if "/" in val else val + "/32"), 1 if key[0] == "s" else 3
                preds.append(lambda r, net=net, col=col: ipaddress.ip_address(r[col]) in net)
            elif key in ("source-port", "destination-port"):
                port, col = int(val), 2 if key[0] == "s" else 4
                preds.append(lambda r, port=port, col=col: r[col] == port)
            elif key == "protocol":
                preds.append(lambda r, proto=val.lower(): r[5] == proto)
            else:
                return 1, f'error: unknown session filter "{key}"\n'
        out = []
        for n in (node, 1 - node):  # the queried node's own section first
            matched = [r for r in self.table(n) if all(pred(r) for pred in preds)]
            out += [f"node{n}:", "-" * 74]
            for sid, src, sport, dst, dport, proto in matched[:limit]:
                out += [f"Session ID: {sid}, Policy name: allow/1, HA State: Active, Timeout: 60, "
                        "Session State: Unknown (validity not tracked)",
                        f"  In: {src}/{sport} --> {dst}/{dport};{proto}, Conn Tag: 0x0, If: reth1.0, "
                        "Zone: trust, Pkts: 9, Bytes: 900,",
                        f"  Out: {dst}/{dport} --> 172.16.80.8/{sport};{proto}, Conn Tag: 0x0, If: reth0.80, "
                        "Zone: untrust, Pkts: 9, Bytes: 900,", ""]
            out.append(f"Total sessions: {len(matched)}")
            if n == node:
                out.append("")
        return 0, "\n".join(out) + "\n"


class CappedCLICluster(FakeCluster):
    """FakeCluster whose Session ID query is the REAL IncusCluster method,
    with `incus exec <fw> -- cli -c <cmd>` answered by CappedFlowSessionCLI."""

    def __init__(self, clock, owner, probe_row, **kw):
        super().__init__(clock, owner, **kw)
        self.cli_model = CappedFlowSessionCLI(probe_row, lambda: self.udp_probe_session_value)

    def _exec(self, ref, argv, timeout=None):
        node = {name: n for n, name in self.fw.items()}[ref]
        if argv[:2] != ["cli", "-c"] or len(argv) != 3:
            return 1, f"unexpected argv {argv!r}"
        return self.cli_model.run(node, argv[2])

    def udp_probe_session_id(self, node, probe_snapshot):
        self.udp_probe_session_queries.append(node)
        return soak.IncusCluster.udp_probe_session_id(self, node, probe_snapshot)


# The four H11 runs on loss at #18559 head 3380701f5f
# (gate-18559-logs/loss-pr-1794194752/h11-untargeted-away-*): run -> (issuer,
# sleep, probe row in node0's and node1's walk). A row >= 100 is the node
# whose 20 moves VOIDed "UDP sequence probe flow was absent on synced
# standby"; a row < 100 is the node whose 20 moves SURVIVED. Each run is
# constant, and all four combinations appear, so the issuer is not the cause.
H11_ARTEFACT_SHAPES_19038 = {
    "s5-from0": (0, 5.0, {0: 120, 1: 130}),  # to node0 VOID, to node1 VOID
    "s5-from1": (1, 5.0, {0: 10, 1: 20}),    # to node0 SURVIVED, to node1 SURVIVED
    "s2-from0": (0, 2.0, {0: 120, 1: 20}),   # to node0 VOID, to node1 SURVIVED
    "s2-from1": (1, 2.0, {0: 10, 1: 130}),   # to node0 SURVIVED, to node1 VOID
}


class SessionListingCap19038(unittest.TestCase):
    """#19038: the probe's Session ID query must not depend on hash position."""

    PROBE = ("BOOT 0123456789abcdef0123456789abcdef\n"
             "SOCKET 10.0.61.2 39000 203.0.113.9 6201\nSENT 0\nREPLY 0 203.0.113.9 41000\n")
    QUERY = ("show security flow session source-prefix 10.0.61.2/32 source-port 39000 "
             "destination-prefix 203.0.113.9/32 destination-port 6201 protocol udp limit 10000")

    def test_artefact_shapes_survive_for_both_issuers_and_directions(self):
        for run, (issuer, sleep_s, probe_row) in H11_ARTEFACT_SHAPES_19038.items():
            with self.subTest(run=run):
                clock = FakeClock()
                c = CappedCLICluster(clock, {2: 0}, probe_row)
                rc, res, _ = run_fake(c, clock, moves=4, issuer=issuer, sleep_s=sleep_s)
                by_direction = {}
                for m in res["moves"]:
                    by_direction.setdefault(f"to node{m['target']}", set()).add(
                        (m["udp_probe"]["status"], m["udp_probe"]["detail"].split(";")[0]))
                self.assertEqual({d: {s for s, _ in v} for d, v in by_direction.items()},
                                 {"to node0": {"SURVIVED"}, "to node1": {"SURVIVED"}}, by_direction)
                self.assertEqual(rc, 0, res["summary"])
                self.assertEqual(verdicts(res), ["PASS"] * 4)
                # Pre-move query on the target (standby) and the final query
                # on the target (now primary), each with the tuple filter.
                self.assertEqual(len(c.cli_model.queries), 8)
                self.assertEqual({cmd for _, cmd in c.cli_model.queries}, {self.QUERY})

    def test_query_names_the_probe_tuple_and_an_explicit_limit(self):
        self.assertEqual(soak.udp_session_probe.session_query_for_probe(self.PROBE), self.QUERY)
        with self.assertRaisesRegex(ValueError, "no client SOCKET tuple"):
            soak.udp_session_probe.session_query_for_probe("BOOT 0123456789abcdef0123456789abcdef\n")

    def test_bare_listing_beyond_row_100_is_unreadable_not_absent(self):
        # The model reproduces the artefacts under the pre-fix bare query:
        # found when the probe's row is < 100, missing otherwise. A missing
        # probe in a listing whose Total exceeds its rows is not absence.
        for row in (0, 99, 100, 120):
            with self.subTest(row=row):
                model = CappedFlowSessionCLI({0: row, 1: 0}, lambda: 71)
                rc, out = model.run(0, "show security flow session")
                self.assertEqual(rc, 0)
                self.assertIn("Total sessions: 151", out)
                if row < 100:
                    self.assertEqual(soak.udp_session_probe.session_id_for_probe(self.PROBE, out), "71")
                else:
                    with self.assertRaisesRegex(ValueError, r"shows 100 rows but reports 'Total sessions: 151'"):
                        soak.udp_session_probe.session_id_for_probe(self.PROBE, out)

    def test_absence_needs_a_complete_local_section(self):
        model = CappedFlowSessionCLI({0: 0, 1: 0}, lambda: 71)
        other_port = self.QUERY.replace("source-port 39000", "source-port 39001")
        rc, complete = model.run(0, other_port)
        self.assertEqual(rc, 0)
        self.assertIn("Total sessions: 0\n", complete)
        # A complete, empty local section proves absence.
        self.assertIsNone(soak.udp_session_probe.session_id_for_probe(self.PROBE, complete))
        # The same section without its terminator (a CLI error, a cut-off
        # capture) proves nothing.
        cut = complete.replace("Total sessions: 0\n", "", 1)
        with self.assertRaisesRegex(ValueError, "no 'Total sessions:' terminator"):
            soak.udp_session_probe.session_id_for_probe(self.PROBE, cut)
        # The PEER section's terminator does not complete the local one.
        self.assertIn("node1:", cut)
        # Via the real IncusCluster method, an unreadable listing is an error
        # (the soak's "Session ID query failed" VOID), never "absent".
        cluster = soak.IncusCluster({0: "fw0", 1: "fw1"}, "lan", "target")
        cluster._exec = lambda ref, argv, timeout=None: (0, cut)
        session_id, error = cluster.udp_probe_session_id(1, self.PROBE)
        self.assertIsNone(session_id)
        self.assertRegex(error, r"could not parse flow-session capture on node1: .*no 'Total sessions:' terminator")


class IperfTargetManagedness(unittest.TestCase):
    @staticmethod
    def _fresh_cluster_env(filename):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        root = os.path.abspath(os.path.join(script_dir, "../.."))
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "PROJECT_ROOT": root,
            "BPFRX_CLUSTER_ENV": os.path.join(script_dir, filename),
            "CLUSTER_ENV_SCRIPT": os.path.join(script_dir, "cluster-env.sh"),
        }
        proc = subprocess.run(
            ["bash", "-c", 'source "$CLUSTER_ENV_SCRIPT" && env -0'],
            cwd=root, env=env, capture_output=True, check=True)
        return {entry.split(b"=", 1)[0].decode(): entry.split(b"=", 1)[1].decode()
                for entry in proc.stdout.split(b"\0") if entry}

    def _production_reset(self, env, target6):
        target4 = env["IPERF_TARGET4"]
        mouse4, mouse6 = env["MOUSE_TARGET_V4"], env["MOUSE_TARGET_V6"]
        managed4, managed6 = soak.iperf_target_managedness(
            target4, target6, mouse4, mouse6, env.get("TARGET_ALIAS_V4", ""),
            env.get("IPERF_TARGET_V4_V6_SAME_HOST", ""))
        ports = ([5211] if managed4 else []) + ([5210] if managed6 else [])
        cluster = soak.IncusCluster({0: "fw0", 1: "fw1"}, "lan", env["MOUSE_TARGET_REF"])
        calls, restarted = [], set()

        def fake_exec(ref, argv, timeout=None):
            calls.append((ref, argv))
            if argv[:2] == ["systemctl", "restart"]:
                restarted.add(int(re.search(r"@(\d+)\.service$", argv[2]).group(1)))
                return 0, ""
            match = re.search(r"state (established|listening).*:([0-9]+)", argv[2])
            self.assertIsNotNone(match, argv)
            state, port = match.group(1), int(match.group(2))
            if state == "established":
                return (0, "ESTAB stale-client") if port == 5210 and port not in restarted else (0, "")
            return 0, f"LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:*"

        cluster._exec = fake_exec
        error = cluster.prepare_iperf(ports)
        return error, calls, restarted, (managed4, managed6)

    def test_loss_split_target_and_same_host_target_mapping_18631(self):
        self.assertEqual(
            soak.iperf_target_managedness(
                "172.16.80.202", "2001:559:8585:80::201",
                "172.16.80.201", "2001:559:8585:80::201",
                "172.16.80.202", "no"),
            (True, False))
        self.assertEqual(
            soak.iperf_target_managedness(
                "172.16.80.210", "2001:559:8585:80::210",
                "172.16.80.210", "2001:559:8585:80::210", "",
                ""),
            (True, True))
        self.assertEqual(
            soak.iperf_target_managedness(
                "172.16.80.202", "2001:559:8585:80::201",
                "172.16.80.201", "2001:559:8585:80::201",
                "172.16.80.202", "unknown"),
            (True, False))
        self.assertEqual(
            soak.iperf_target_managedness(
                "172.16.80.202", "2001:559:8585:80::201",
                "172.16.80.201", "2001:559:8585:80::201",
                "172.16.80.202", ""),
            (True, False))

    def test_fresh_loss_env_exports_split_veto_even_for_equal_stale_v6_18631(self):
        env = self._fresh_cluster_env("loss-userspace-cluster.env")
        self.assertEqual(env["IPERF_TARGET_V4_V6_SAME_HOST"], "no")
        self.assertIn("IPERF_TARGET6_SPLIT_HOLDER", env)
        error, calls, restarted, managed = self._production_reset(
            env, target6=env["MOUSE_TARGET_V6"])
        self.assertIsNone(error)
        self.assertEqual(managed, (True, False))
        self.assertNotIn(5210, restarted)
        self.assertFalse(any("5210" in " ".join(argv) for _, argv in calls))

    def test_fresh_tcp_udp_equal_targets_restart_managed_5210_18631(self):
        for filename in ("tcp-userspace-cluster.env", "udp-userspace-cluster.env"):
            with self.subTest(filename=filename):
                env = self._fresh_cluster_env(filename)
                self.assertEqual(env["IPERF_TARGET4"], env["MOUSE_TARGET_V4"])
                self.assertEqual(env["IPERF_TARGET6"], env["MOUSE_TARGET_V6"])
                error, calls, restarted, managed = self._production_reset(
                    env, target6=env["IPERF_TARGET6"])
                self.assertIsNone(error)
                self.assertEqual(managed, (True, True))
                self.assertIn(5210, restarted)
                self.assertIn(
                    ["systemctl", "restart", "mouse-iperf3@5210.service"],
                    [argv for _, argv in calls])
                self.assertTrue(all(ref == env["MOUSE_TARGET_REF"] for ref, _ in calls))


class IncusTargetPreflight(unittest.TestCase):
    def test_prepare_iperf_restarts_only_stale_port_and_waits_for_ready_18631(self):
        cluster = soak.IncusCluster({0: "fw0", 1: "fw1"}, "lan", "loss:mouse-target")
        calls = []
        established_reads = {5210: 0, 5211: 0}
        listening_reads = {}

        def fake_exec(ref, argv, timeout=None):
            calls.append((ref, argv))
            if argv[:2] == ["systemctl", "restart"]:
                return 0, ""
            match = re.search(r"state (established|listening).*:([0-9]+)", argv[2])
            self.assertIsNotNone(match, argv)
            state, port = match.group(1), int(match.group(2))
            if state == "established":
                established_reads[port] += 1
                if port == 5211:
                    if established_reads[port] == 1:
                        return 0, "ESTAB stale-client-1\nESTAB stale-client-2\n"
                    if established_reads[port] < 4:
                        return 0, "ESTAB restart-drain\n"
                return 0, ""
            listening_reads[port] = listening_reads.get(port, 0) + 1
            if listening_reads[port] == 1:
                return 0, ""
            return 0, f"LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:*"

        cluster._exec = fake_exec
        with mock.patch.object(soak.time, "sleep") as sleep:
            self.assertIsNone(cluster.prepare_iperf([5211, 5210]))

        self.assertEqual([argv for ref, argv in calls if argv[:2] == ["systemctl", "restart"]],
                         [["systemctl", "restart", "mouse-iperf3@5211.service"]])
        self.assertEqual(established_reads, {5210: 1, 5211: 4})
        self.assertEqual(listening_reads, {5211: 3})
        self.assertEqual(sleep.call_count, 2)
        self.assertTrue(all(ref == "loss:mouse-target" for ref, _ in calls))


    def test_prepare_iperf_rechecks_ready_port_until_all_are_clean_18631(self):
        cluster = soak.IncusCluster({0: "fw0", 1: "fw1"}, "lan", "loss:mouse-target")
        established_reads = {5210: 0, 5211: 0}
        listening_reads = {5210: 0, 5211: 0}

        def fake_exec(ref, argv, timeout=None):
            if argv[:2] == ["systemctl", "restart"]:
                return 0, ""
            match = re.search(r"state (established|listening).*:([0-9]+)", argv[2])
            self.assertIsNotNone(match, argv)
            state, port = match.group(1), int(match.group(2))
            if state == "established":
                established_reads[port] += 1
                if established_reads[port] == 1:
                    return 0, "ESTAB stale-before-restart"
                if port == 5210 and established_reads[port] == 3:
                    return 0, "ESTAB reconnected-after-listen"
                if port == 5211 and established_reads[port] == 2:
                    return 0, "ESTAB still-draining"
                return 0, ""
            listening_reads[port] += 1
            if port == 5211 and listening_reads[port] == 1:
                return 0, ""
            return 0, f"LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:*"

        cluster._exec = fake_exec
        self.assertIsNone(cluster.prepare_iperf([5210, 5211]))
        self.assertEqual(established_reads, {5210: 4, 5211: 4})
        self.assertEqual(listening_reads, {5210: 3, 5211: 3})

    def test_prepare_iperf_readiness_timeout_18631(self):
        cluster = soak.IncusCluster({0: "fw0", 1: "fw1"}, "lan", "loss:mouse-target")
        established_reads = 0
        listening_reads = 0

        def fake_exec(ref, argv, timeout=None):
            nonlocal established_reads, listening_reads
            if argv[:2] == ["systemctl", "restart"]:
                return 0, ""
            match = re.search(r"state (established|listening).*:([0-9]+)", argv[2])
            self.assertIsNotNone(match, argv)
            state = match.group(1)
            if state == "established":
                established_reads += 1
                return (0, "ESTAB stale-client") if established_reads == 1 else (0, "")
            listening_reads += 1
            return 0, ""

        cluster._exec = fake_exec
        with mock.patch.object(soak.time, "monotonic", side_effect=[0.0, 11.0]), \
                mock.patch.object(soak.time, "sleep") as sleep:
            error = cluster.prepare_iperf([5211], timeout=10.0)

        self.assertIn("timed out", error)
        self.assertIn("5211", error)
        self.assertEqual(established_reads, 2)
        self.assertEqual(listening_reads, 1)
        sleep.assert_not_called()

    def test_prepare_iperf_reports_restart_failure_without_polling_18631(self):
        cluster = soak.IncusCluster({0: "fw0", 1: "fw1"}, "lan", "loss:mouse-target")
        commands = []

        def fake_exec(ref, argv, timeout=None):
            commands.append(argv)
            if argv[:2] == ["systemctl", "restart"]:
                return 1, "unit restart failed"
            if "5211" in argv[2]:
                return 0, "ESTAB stale-client"
            return 0, ""

        cluster._exec = fake_exec
        error = cluster.prepare_iperf([5210, 5211])
        self.assertIn("mouse-iperf3@5211.service", error)
        self.assertIn("1 ESTABLISHED sockets", error)
        self.assertIn("unit restart failed", error)
        self.assertFalse(any("state listening" in " ".join(argv) for argv in commands))


class Orchestration(unittest.TestCase):
    def test_healthy_cluster_alternates_and_passes(self):
        clock = FakeClock()
        c = FakeCluster(clock, {0: 0, 1: 0, 2: 0})
        rc, res, logs = run_fake(c, clock, moves=6)
        self.assertEqual(rc, 0, res["summary"])
        self.assertEqual(res["summary"]["counts"], {"PASS": 6, "COST": 0, "FAIL": 0, "VOID": 0})
        moves = [cmd for _, cmd in c.commands][:6]
        self.assertEqual([n for n, _ in c.commands][:6], [0] * 6)  # every move issued on node0
        self.assertEqual([cmd[-1] for cmd in moves], list("101010"))
        self.assertIn("rg-move-soak: 6 passed, 0 failed", "\n".join(logs))
        # The traffic-follow evidence was taken, on the right node, each move.
        for m in res["moves"]:
            r = m["rgs"][0]
            self.assertGreater(r["member_delta"][str(r["target"])], 500)
            self.assertEqual(r["neigh_node"]["v4"], r["target"])
        self.assertIn("end_node1_minus_node0_s", res["preflight"])
        self.assertEqual(res["preflight"]["lan_rg"], 2)
        for m in res["moves"]:
            self.assertEqual(m["udp_probe"]["status"], "SURVIVED")
        self.assertEqual(len(c.udp_probe_session_queries), 12)
        for index, m in enumerate(res["moves"]):
            self.assertEqual(c.udp_probe_session_queries[index * 2:index * 2 + 2],
                             [m["target"], m["target"]])

    def test_untargeted_away_alternates_forms_and_passes_on_the_transfer_18559(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=4, form=soak.FORM_UNTARGETED_AWAY)
        self.assertEqual(rc, 0, res["summary"])
        self.assertEqual([cmd for _, cmd in c.commands][:4], [
            "request chassis cluster failover redundancy-group 2",
            "request chassis cluster failover redundancy-group 2 node 0",
            "request chassis cluster failover redundancy-group 2",
            "request chassis cluster failover redundancy-group 2 node 0",
        ])
        self.assertTrue(all(m["udp_probe"]["status"] == "SURVIVED" for m in res["moves"]))

    def test_untargeted_local_resign_is_judged_and_udp_checkpoints_at_landing_18559(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, untargeted_reply="triggered")
        rc, res, _ = run_fake(c, clock, moves=4, form=soak.FORM_UNTARGETED_AWAY)
        self.assertEqual(rc, 0, res["summary"])
        away = [m for m in res["moves"] if m["target"] == 1]
        self.assertEqual([m["rgs"][0]["cli_class"] for m in away], [soak.CLI_TRIGGERED] * 2)
        self.assertTrue(all(m["udp_probe"]["status"] == "SURVIVED" for m in res["moves"]))
        self.assertEqual(res["summary"]["cli_classes"], {soak.CLI_TRIGGERED: 2, soak.CLI_OK: 2})

    def test_udp_checkpoint_is_taken_at_the_landing_not_the_cli_return_18559(self):
        # The probe is answered until the landing and never after. A
        # checkpoint at the landing sees the loss; one at the CLI return
        # would count the replies between return and landing as survival.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, untargeted_reply="triggered", faults={1: "udp-lost-at-landing"})
        rc, res, _ = run_fake(c, clock, moves=1, form=soak.FORM_UNTARGETED_AWAY)
        first = res["moves"][0]
        self.assertEqual(first["udp_probe"]["status"], "LOST", first["udp_probe"])
        self.assertEqual(first["verdict"], "FAIL")
        self.assertEqual(rc, 1)

    def test_fallback_away_move_is_void_not_pass_18559(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, untargeted_reply="fallback")
        rc, res, _ = run_fake(c, clock, moves=2, form=soak.FORM_UNTARGETED_AWAY)
        away, back = res["moves"][0], res["moves"][1]
        self.assertEqual(away["rgs"][0]["cli_class"], soak.CLI_FALLBACK)
        self.assertEqual(away["verdict"], "VOID")
        self.assertTrue(any("did not run the transfer" in r for r in away["reasons"]), away["reasons"])
        self.assertEqual(back["verdict"], "PASS")
        self.assertEqual(res["summary"]["cli_classes"], {soak.CLI_FALLBACK: 1, soak.CLI_OK: 1})
        self.assertEqual(rc, 2)

    def test_no_longer_primary_away_move_is_void_not_fail_18559(self):
        # The OK "no longer primary" reply (the group left by election while
        # the request ran) scores like the fallback: VOID "did not run the
        # transfer", never FAIL "unexpected CLI output", even when the build
        # is expected to run the transfer.
        for expect in (False, True):
            clock = FakeClock()
            c = FakeCluster(clock, {2: 0}, untargeted_reply="no-longer-primary")
            rc, res, _ = run_fake(c, clock, moves=2, form=soak.FORM_UNTARGETED_AWAY, expect_transfer=expect)
            away, back = res["moves"][0], res["moves"][1]
            self.assertEqual(away["rgs"][0]["cli_class"], soak.CLI_FALLBACK)
            self.assertEqual(away["verdict"], "VOID", away["reasons"])
            self.assertTrue(any("did not run the transfer" in r for r in away["reasons"]), away["reasons"])
            self.assertFalse(any("unexpected CLI output" in r for r in away["reasons"]), away["reasons"])
            self.assertEqual(back["verdict"], "PASS")
            self.assertEqual(rc, 2)

    def test_expect_transfer_fails_a_plain_local_resign_18559(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, untargeted_reply="triggered")
        rc, res, _ = run_fake(c, clock, moves=2, form=soak.FORM_UNTARGETED_AWAY, expect_transfer=True)
        self.assertEqual(res["moves"][0]["verdict"], "FAIL")
        self.assertTrue(any("SOAK_EXPECT_TRANSFER" in r for r in res["moves"][0]["reasons"]))
        self.assertEqual(rc, 1)

    def test_udp_session_identity_recreation_fails_even_with_stable_nat_tuple(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={1: "udp-recreated-after-landing"})
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 1)
        first = res["moves"][0]
        self.assertEqual(first["udp_probe"]["status"], "RECREATED")
        self.assertEqual(first["verdict"], "FAIL")
        self.assertIn("Session ID changed 71->84", first["udp_probe"]["detail"])
        self.assertEqual(res["moves"][1]["udp_probe"]["status"], "SURVIVED")
        self.assertEqual(c.udp_probe_identity_port, 41000)

    def test_udp_post_move_silence_fails_move(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={1: "udp-lost"})
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 1)
        first = res["moves"][0]
        self.assertEqual(first["udp_probe"]["status"], "LOST")
        self.assertEqual(first["verdict"], "FAIL")
        self.assertIn("received no replies", first["udp_probe"]["detail"])
        self.assertEqual(res["moves"][1]["udp_probe"]["status"], "SURVIVED")

    def test_udp_loss_before_second_rg_cannot_be_masked_by_later_recovery(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, faults={1: "udp-lost", 2: "udp-recover"})
        rc, res, _ = run_fake(c, clock, moves=1, rgs="1,2", sleep_s=1.0)
        self.assertEqual(rc, 1)
        probe = res["moves"][0]["udp_probe"]
        self.assertEqual([check["status"] for check in probe["windows"]], ["LOST", "SURVIVED"])
        self.assertEqual(probe["status"], "LOST")
        self.assertEqual(res["moves"][0]["verdict"], "FAIL")

    def test_udp_probe_start_failure_is_per_move_void_not_whole_run_preflight_void(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={1: "udp-start-fail"})
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertEqual(len(res["moves"]), 2)
        self.assertNotIn("void", res)
        self.assertTrue(all(m["udp_probe"]["status"] == "VOID" for m in res["moves"]))
        self.assertTrue(all(m["traffic"] and m["traffic"]["v4"] for m in res["moves"]))

    def test_missing_synced_standby_session_is_per_move_void(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={1: "udp-pre-session-missing"})
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertEqual(res["moves"][0]["udp_probe"]["status"], "VOID")
        self.assertIn("absent on synced standby node", res["moves"][0]["udp_probe"]["detail"])
        self.assertEqual(res["moves"][1]["udp_probe"]["status"], "SURVIVED")
        self.assertTrue(res["moves"][0]["traffic"]["v4"])

    def test_sender_restart_during_session_query_is_per_move_void(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={1: "udp-restart-in-session-query"})
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        first = res["moves"][0]["udp_probe"]
        self.assertEqual(first["status"], "VOID")
        self.assertIn("sender identity changed during Session ID query", first["detail"])
        self.assertEqual(res["moves"][1]["udp_probe"]["status"], "SURVIVED")

    def test_traffic_that_never_moved_fails(self):
        # Review B1's fixture: status and helper flip on every move, the
        # packets stay on node0. The old harness scored this 6/6 PASS.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, stuck_traffic=True)
        rc, res, _ = run_fake(c, clock, moves=4)
        self.assertEqual(rc, 1)
        to1 = [m for m in res["moves"] if m["target"] == 1]
        self.assertTrue(all(m["verdict"] == "FAIL" for m in to1))
        self.assertTrue(any("did not follow to node1" in r for r in to1[0]["reasons"]))

    def test_gap_is_attributed_to_its_own_move(self):
        # The LAN clock is 3 s ahead of the orchestrator: a sign flip or an
        # ignored offset moves the gap into the neighbouring window.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={3: "gap"})
        rc, res, _ = run_fake(c, clock, moves=5)
        self.assertEqual(verdicts(res), ["PASS", "PASS", "FAIL", "PASS", "PASS"], res["moves"][2]["reasons"])
        self.assertIn("ping gap", " ".join(res["moves"][2]["reasons"]))
        self.assertEqual(rc, 1)

    def test_recovered_stall_is_cost_and_dead_stream_fails(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={2: "stall"})
        rc, res, _ = run_fake(c, clock, moves=3)
        self.assertEqual(verdicts(res), ["PASS", "COST", "PASS"])
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={2: "die"})
        rc, res, _ = run_fake(c, clock, moves=3)
        self.assertEqual(res["moves"][1]["verdict"], "FAIL")
        self.assertIn("never recovered", " ".join(res["moves"][1]["reasons"]))
        self.assertEqual(rc, 1)

    def test_ipv6_is_measured(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        names = []
        rc, res, _ = run_fake(c, clock, moves=2, v6=True, files=names)
        # The artefact names the doc tells operators to read.
        self.assertEqual(names, ["iperf.jsonl", "iperf6.jsonl", "ping.log", "ping6.log", "result.json"])
        # And each holds what its name says.
        self.assertEqual(dict(c.files)[("ping", "v4")].rsplit("/", 1)[1], "ping.log")
        self.assertEqual(rc, 0, res["summary"])
        self.assertIn("v6", res["moves"][0]["traffic"])
        self.assertTrue(res["moves"][0]["traffic"]["v6"]["ping_covered"])

    def test_dual_active_after_landing_fails(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, dual_after_land=True)
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 1)
        self.assertIn("dual-active", res["moves"][0]["reasons"][0])

    def test_dual_active_late_in_the_window_fails(self):
        # A dual-active STATE starting 2 s after landing and lasting
        # DUAL_HOLD_S: only the rest-of-window sampling can see it (review:
        # "at any point").
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, dual_after_s=2.0)
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 1)
        self.assertIn("dual-active", " ".join(res["moves"][0]["reasons"]))

    def test_one_dual_sample_late_in_the_window_fails(self):
        # The pre-#19041 shape, kept as its own cell (#19041 review F1/F3):
        # ONE sample's two reads show both nodes primary 2 s after landing.
        # After landing nothing clears it.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.dual_reads_after_s = 2.0
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 1)
        self.assertIn("dual-active", " ".join(res["moves"][0]["reasons"]))

    def test_revert_after_landing_fails(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, revert_after_s=2.0)
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 1)
        self.assertIn("left node1 after landing", " ".join(res["moves"][0]["reasons"]))

    def test_helper_disagreement_is_read_and_fails(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, helper_lie=True)
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 1)
        self.assertIn("helper", res["moves"][0]["reasons"][0])

    def test_operator_skew_failure_is_reproduced(self):
        # fw1 71 s behind: every move to node1 errors (fabric auth), every move
        # back says "already primary". Expected: 3 FAIL + 3 VOID, exit 1, and
        # the FAIL reason names the clock.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, skew_s=-71.0)
        rc, res, logs = run_fake(c, clock, moves=6)
        self.assertEqual(rc, 1)
        self.assertEqual(res["summary"]["counts"], {"PASS": 0, "COST": 0, "FAIL": 3, "VOID": 3})
        self.assertEqual(c.udp_probe_snapshot_count, 13,
                         "a failed/already CLI result must not start a post-transition probe window")
        fails = [m for m in res["moves"] if m["verdict"] == "FAIL"]
        self.assertTrue(all(m["target"] == 1 for m in fails))
        self.assertIn("clock skew", fails[0]["reasons"][0])
        voids = [m for m in res["moves"] if m["verdict"] == "VOID"]
        self.assertTrue(all(m["rgs"][0]["cli_class"] == "already" for m in voids))
        self.assertAlmostEqual(res["preflight"]["node1_minus_node0_s"], -71.0, delta=0.5)
        self.assertTrue(any("WARNING" in line for line in logs))
        self.assertEqual(res["preflight"]["peer_clock_line"], {})  # fake status has none

    def test_moving_from_the_target_node_avoids_the_fabric(self):
        # Same skew, but every move is issued on node1: half the moves are
        # local and half cross the fabric, so it still fails half.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, skew_s=-71.0)
        rc, res, _ = run_fake(c, clock, moves=4, issuer=1)
        self.assertEqual(rc, 1)
        self.assertEqual(res["moves"][0]["verdict"], "PASS")  # node1 pulls RG2 locally
        self.assertEqual(res["moves"][1]["verdict"], "FAIL")  # node1 asks node0 over fabric

    def test_landing_bound_is_from_the_cli_return(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, lag_polls=3)  # lands 1.5 s after the CLI
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 0, res["moves"])
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, lag_polls=10)  # lands 5 s after: past a 2 s bound
        rc, res, _ = run_fake(c, clock, moves=1, sleep_s=2.0)
        self.assertEqual(rc, 1)
        self.assertIn("did not land", res["moves"][0]["reasons"][0])

    def test_restore_leaves_node0_primary(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=3)  # ends with RG2 on node1
        self.assertEqual(c.owner[2], 0)
        self.assertIn("restored", res["preflight"]["restore"])

    def test_fault_after_one_rg_before_record_restores_and_records_result_18631(self):
        class VoidOnSecondHelperRead(FakeCluster):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.helper_reads = {0: 0, 1: 0}

            def helper(self, node):
                self.helper_reads[node] += 1
                if self.helper_reads[node] > 1:
                    raise soak.VoidRun("injected fault on second helpers read")
                return super().helper(node)

        clock = FakeClock()
        c = VoidOnSecondHelperRead(clock, {2: 0})
        rc, result, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("second helpers read", result["void"])
        self.assertEqual(result["moves"], [])
        self.assertEqual(c.owner[2], 0)
        self.assertIn("restored", result["preflight"]["restore"])
        move_cmds = [cmd for _, cmd in c.commands if "failover reset " not in cmd]
        self.assertEqual([cmd.rsplit(" ", 1)[-1] for cmd in move_cmds], ["1", "0"])

    def test_restore_refreshes_owner_when_one_rg_cli_throws_after_change_18631(self):
        class ApplyThenVoid(FakeCluster):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.injected = False

            def cli(self, node, cmd):
                if not self.injected and cmd.endswith("node 1"):
                    self.injected = True
                    super().cli(node, cmd)
                    raise soak.VoidRun("injected fault after CLI changed owner")
                return super().cli(node, cmd)

        clock = FakeClock()
        c = ApplyThenVoid(clock, {2: 0})
        rc, result, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("CLI changed owner", result["void"])
        self.assertEqual(result["moves"], [])
        self.assertEqual(c.owner[2], 0)
        self.assertIn("restored", result["preflight"]["restore"])
        move_cmds = [cmd for _, cmd in c.commands if "failover reset " not in cmd]
        self.assertEqual([cmd.rsplit(" ", 1)[-1] for cmd in move_cmds], ["1", "0"])


    def test_owner_change_without_one_rg_cli_still_restores_18631(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})

        def fail_after_owner_change(soak_run):
            soak_run.c.owner[2] = 1
            return "injected traffic-preflight failure after owner change"

        with mock.patch.object(soak.Soak, "traffic_preflight", fail_after_owner_change):
            rc, result, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("owner change", result["void"])
        self.assertEqual(result["moves"], [])
        self.assertEqual(c.owner[2], 0)
        self.assertIn("restored", result["preflight"]["restore"])
        move_cmds = [cmd for _, cmd in c.commands if "failover reset " not in cmd]
        self.assertEqual([cmd.rsplit(" ", 1)[-1] for cmd in move_cmds], ["0"])

    def test_preflight_records_peer_clock_line(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        plain = c.status
        c.status = lambda node: "Peer clock offset: -72.0s (peer behind this node; measured 0.2s ago)\n" + plain(node)
        rc, res, _ = run_fake(c, clock, moves=1)
        self.assertEqual(res["preflight"]["peer_clock_line"]["0"][:24], "Peer clock offset: -72.0")

    def test_all_rgs(self):
        clock = FakeClock()
        c = FakeCluster(clock, {0: 0, 1: 0, 2: 0})
        rc, res, _ = run_fake(c, clock, moves=2, rgs="all")
        self.assertEqual(rc, 0, res["moves"])
        self.assertEqual(len([cmd for cmd in c.commands if "node 0" in cmd[1] or "node 1" in cmd[1]]), 6)

    def test_busy_iperf_server_voids_the_run(self):
        # Review B4: a busy or dead traffic target is not a move's fault.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, busy_iperf=True)
        rc, res, logs = run_fake(c, clock, moves=3)
        self.assertEqual(rc, 2)
        self.assertIn("server is busy", res["void"])
        self.assertEqual(res["moves"], [])
        self.assertTrue(any(line.startswith("FATAL:") for line in logs))

    def test_preflight_resets_stale_iperf_sockets_18631(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, stale_iperf_ports={5211: 88})
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 0, res.get("void", res.get("summary")))
        self.assertEqual(set(c.mouse_target.checked_ports), {5210, 5211})
        self.assertEqual(c.mouse_target.restarted, [5211])
        self.assertNotIn(5211, c.mouse_target.established)
        self.assertIn(5211, c.mouse_target.listening)
        self.assertTrue(c.target_prepared_when_generators_started)
        self.assertEqual(res["summary"]["counts"]["PASS"], 2)

    def test_preflight_skips_v6_port_when_ipv6_is_disabled_18631(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, stale_iperf_ports={5210: 88})
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 0, res.get("void", res.get("summary")))
        self.assertEqual(c.mouse_target.checked_ports, [5211])
        self.assertEqual(c.mouse_target.restarted, [])
        self.assertEqual(c.mouse_target.established, {5210: 88})

    def test_preflight_skips_external_split_v6_port_18631(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, stale_iperf_ports={5210: 88})
        rc, res, _ = run_fake(c, clock, moves=2, v6=True, managed_v6=False)
        self.assertEqual(rc, 0, res.get("void", res.get("summary")))
        self.assertEqual(c.mouse_target.checked_ports, [5211])
        self.assertEqual(c.mouse_target.restarted, [])
        self.assertEqual(c.mouse_target.established, {5210: 88})
        self.assertEqual(res["summary"]["counts"]["PASS"], 2)

    def test_preflight_voids_when_iperf_reset_fails_18631(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 1}, stale_iperf_ports={5211: 88}, iperf_reset_fail=True)
        rc, res, logs = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("iperf socket preflight", res["void"])
        self.assertIn("mouse-iperf3@5211.service", res["void"])
        self.assertIn("restart failure", res["void"])
        self.assertEqual(res["moves"], [])
        self.assertEqual(c.moves_seen, 0)
        self.assertIsNone(c.target_prepared_when_generators_started)
        self.assertEqual(c.files, {})
        self.assertTrue(any(line.startswith("FATAL:") for line in logs))
        self.assertEqual(c.owner[2], 1)
        self.assertEqual(c.commands, [])

    def test_unreadable_final_owner_does_not_trigger_restore_18631(self):
        class UnreadableOnce(FakeCluster):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.status_reads = {0: 0, 1: 0}

            def status(self, node):
                self.status_reads[node] += 1
                if node == 1 and self.status_reads[node] == 3:
                    return ""
                return super().status(node)

        clock = FakeClock()
        c = UnreadableOnce(clock, {2: 1}, stale_iperf_ports={5211: 88}, iperf_reset_fail=True)
        rc, result, logs = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("iperf socket preflight", result["void"])
        self.assertEqual(c.owner[2], 1)
        self.assertEqual(c.commands, [])
        self.assertNotIn("restore", result["preflight"])
        self.assertIn("owner unreadable", "\n".join(logs))
        self.assertEqual(c.status_reads, {0: 4, 1: 4})
        v0, v1 = soak.parse_status(c.status(0)), soak.parse_status(c.status(1))
        self.assertEqual(soak.rg_ownership(2, v0, v1).owner, 1)


    def test_unreadable_then_changed_owner_retries_and_restores_18631(self):
        class UnreadableThenChanged(FakeCluster):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.status_reads = {0: 0, 1: 0}

            def status(self, node):
                self.status_reads[node] += 1
                if node == 1 and self.status_reads[node] == 3:
                    self.owner[2] = 1
                    return ""
                return super().status(node)

        clock = FakeClock()
        c = UnreadableThenChanged(
            clock, {2: 0}, stale_iperf_ports={5211: 88}, iperf_reset_fail=True)
        rc, result, logs = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("iperf socket preflight", result["void"])
        self.assertEqual(result["moves"], [])
        self.assertEqual(c.owner[2], 0)
        self.assertIn("retrying before restore decision", "\n".join(logs))
        self.assertIn("restored", result["preflight"]["restore"])
        move_cmds = [cmd for _, cmd in c.commands if "failover reset " not in cmd]
        self.assertEqual([cmd.rsplit(" ", 1)[-1] for cmd in move_cmds], ["0"])


    def test_known_change_survives_unknown_retry_for_another_rg_18631(self):
        class MultiRGReadSequence(FakeCluster):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.status_reads = {0: 0, 1: 0}

            def status(self, node):
                self.status_reads[node] += 1
                read = self.status_reads[node]
                if read == 3:
                    self.owner[2] = 1
                    return status_text({2: 1}, node)
                if read == 4:
                    return status_text({1: 0}, node)
                return super().status(node)

        clock = FakeClock()
        c = MultiRGReadSequence(
            clock, {1: 0, 2: 0}, stale_iperf_ports={5211: 88}, iperf_reset_fail=True)
        rc, result, logs = run_fake(c, clock, moves=2, rgs="1,2")
        self.assertEqual(rc, 2)
        self.assertIn("iperf socket preflight", result["void"])
        self.assertEqual(result["moves"], [])
        self.assertEqual(c.owner, {1: 0, 2: 0})
        self.assertIn("retrying before restore decision", "\n".join(logs))
        self.assertIn("restored", result["preflight"]["restore"])
        move_cmds = [cmd for _, cmd in c.commands if "failover reset " not in cmd]
        self.assertEqual(len(move_cmds), 1)
        self.assertIn("failover redundancy-group 2 node 0", move_cmds[0])


    def test_preflight_timeout_voids_without_moving_rg_18631(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 1}, stale_iperf_ports={5211: 88}, iperf_reset_timeout=True)
        rc, res, logs = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("iperf socket preflight", res["void"])
        self.assertIn("timed out", res["void"])
        self.assertEqual(res["moves"], [])
        self.assertEqual(c.owner[2], 1)
        self.assertEqual(c.commands, [])
        self.assertEqual(c.moves_seen, 0)
        self.assertIsNone(c.target_prepared_when_generators_started)
        self.assertEqual(c.files, {})
        self.assertTrue(any(line.startswith("FATAL:") for line in logs))

    def test_disabled_checks_never_exit_zero(self):
        for kw in ({"traffic": False}, {"helper_check": False}):
            clock = FakeClock()
            c = FakeCluster(clock, {2: 0})
            rc, res, _ = run_fake(c, clock, moves=2, **kw)
            self.assertEqual(rc, 2, kw)
            self.assertEqual(res["summary"]["counts"]["FAIL"], 0)

    def test_unmappable_reth_members_void_the_run(self):
        # A silent "nothing to measure" would turn the traffic-follow check
        # off; a RETH with no members found is "could not measure".
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.config_set = lambda node: "set interfaces reth1 redundant-ether-options redundancy-group 2"
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("a RETH with no members", res["void"])

    def test_unmappable_lan_neighbour_voids_the_run(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.neigh = lambda vip: f"{vip} dev eth0 lladdr 0a:00:00:00:00:01 REACHABLE"
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("neighbour entry", res["void"])

    def test_long_total_outage_is_never_a_pass(self):
        # Seat AF probe4: every move blackholes ALL traffic for 3.5 s, then
        # recovers. That is "the iperfs stop"; it must FAIL, and the ledger
        # line must say so.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={i: "outage" for i in range(1, 5)})
        rc, res, logs = run_fake(c, clock, moves=4)
        self.assertEqual(rc, 1)
        self.assertEqual(verdicts(res), ["FAIL"] * 4)
        self.assertIn("rg-move-soak: 0 passed, 4 failed, 0 cost", "\n".join(logs))

    def test_summary_line_carries_cost_and_strict_mode_fails_it(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={2: "stall"})
        rc, res, logs = run_fake(c, clock, moves=3)
        self.assertEqual(rc, 0)
        self.assertIn("rg-move-soak: 3 passed, 0 failed, 1 cost", "\n".join(logs))
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, faults={2: "stall"})
        rc, res, logs = run_fake(c, clock, moves=3, strict_cost=True)
        self.assertEqual(rc, 1)
        self.assertIn("rg-move-soak: 2 passed, 1 failed, 1 cost", "\n".join(logs))

    def test_split_path_on_the_wan_rg_fails(self):
        # Seat AF probe3: after the move the target carries the RG's packets,
        # but the old owner's members keep carrying them too.
        class SplitPath(FakeCluster):
            def _tick(self, t):
                super()._tick(t)
                for rg, by_node in MEMBERS.items():
                    if rg in self.owner and self.owner[rg] != self.initial[rg]:
                        old = self.initial[rg]
                        self.counters[old][by_node[old]] = self.counters[old].get(by_node[old], 0) + 500
        clock = FakeClock()
        c = SplitPath(clock, {1: 0, 2: 0})
        rc, res, _ = run_fake(c, clock, moves=4, rgs="1")
        self.assertEqual(rc, 1)
        self.assertIn("did not follow to node1", " ".join(res["moves"][0]["reasons"]))

    def test_unparsed_rg_voids_instead_of_switching_the_check_off(self):
        # Seat AF probe3: RG1's RETH->RG line missing => no members => the
        # counter check would silently turn off while traffic is stuck.
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, stuck_traffic=True)
        c.config_set = lambda node: "\n".join(line for line in Membership.CONFIG.splitlines()
                                              if "redundancy-group 1" not in line)
        rc, res, _ = run_fake(c, clock, moves=4, rgs="1")
        self.assertEqual(rc, 2)
        self.assertIn("RG1 maps to no RETH member", res["void"])

    def test_ipv6_follows_the_ra_router_not_the_global_vip(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 0, res["summary"])
        self.assertEqual(res["preflight"]["lan_v6_router"], ["fe80::bf72:16:2", "eth0"])
        self.assertEqual(res["moves"][0]["rgs"][0]["neigh_node"]["v6"], 1)
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.lan_v6_router = lambda: None
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 2)
        self.assertIn("no IPv6 default route", res["void"])
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        plain = c.neigh
        c.neigh = lambda addr, dev="": "" if addr.startswith("fe80") else plain(addr, dev)
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 2)
        self.assertIn("IPv6 default router", res["void"])

    def test_sigterm_skips_the_restore(self):
        # Seat AF probe5: no RG move may run after a SIGTERM (the lock
        # wrapper may have died from the same signal).
        class TermAfterMove1(FakeCluster):
            def cli(self, node, cmd):
                out = super().cli(node, cmd)
                if len(self.commands) == 2:
                    self.term_at = len(self.commands)
                    raise SystemExit(143)
                return out
        clock = FakeClock()
        c = TermAfterMove1(clock, {2: 0})
        with self.assertRaises(SystemExit):
            run_fake(c, clock, moves=6)
        self.assertEqual(c.commands[c.term_at:], [])
        self.assertIsNone(c.gen_start, "the LAN-host generators must be stopped")

    def test_no_clean_owner_voids_the_run(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.status = lambda node: status_text({2: node}, node)  # each claims it
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("no single clean owner", res["void"])

    def test_harness_error_is_void(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.config_set = lambda node: (_ for _ in ()).throw(RuntimeError("incus went away"))
        with tempfile.TemporaryDirectory() as d:
            argv = ["--fw0", "a", "--fw1", "b", "--lan", "c", "--target4", "x", "--mouse-target", "fake:target",
                    "--outdir", d]
            orig = soak.IncusCluster
            soak.IncusCluster = lambda fw, lan, mouse_target: c
            try:
                old = soak.Soak.__init__

                def init(self, cfg, cluster, **kw):
                    old(self, cfg, cluster, now_fn=clock.now, sleep_fn=clock.sleep, log=lambda *_: None)
                soak.Soak.__init__ = init
                rc = soak.main(argv)
            finally:
                soak.IncusCluster = orig
                soak.Soak.__init__ = old
        self.assertEqual(rc, 2)


class _InlineFuture:
    def __init__(self, executor):
        self._executor = executor
        self._value = None
        self._exc = None

    def result(self, timeout=None):
        self._executor.run_pending()
        if self._exc is not None:
            raise self._exc
        return self._value


class InterleavingExecutor:
    """Stands in for `concurrent.futures.ThreadPoolExecutor` in Soak.views()
    and Soak.helpers(), and replays ONE thread interleaving of the pair of
    reads, deterministically and in the calling thread (#19041).

    The `first` read runs. With `steps` 1-3, after that many of its 0.05 s
    fake-clock steps the other read runs to completion, and then the first
    read finishes: a worker thread descheduled mid-read while its peer runs.
    With `steps` 0 the other read starts only after the first has returned:
    one worker running to completion before the other is scheduled. Each
    read sees its own instant, so in every shape a landing can fall between
    the two reads: the handoff straddle that production's parallel status
    commands can also read. Load produced these shapes at random. A read
    that never advances the clock, such as helper(), simply runs the other
    read afterwards."""

    def __init__(self, first, steps):
        self.first = first
        self.steps = steps
        self.pending = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.run_pending()
        return False

    def submit(self, fn, *args, **kwargs):
        future = _InlineFuture(self)
        self.pending.append((future, fn, args, kwargs))
        return future

    @staticmethod
    def _call(future, fn, args, kwargs):
        try:
            future._value = fn(*args, **kwargs)
        except BaseException as exc:  # re-raised by result()
            future._exc = exc

    def run_pending(self):
        batch, self.pending = self.pending, []
        if len(batch) != 2:
            for item in batch:
                self._call(*item)
            return
        a, b = batch if self.first == 0 else batch[::-1]
        clock = getattr(getattr(a[1], "__self__", None), "clock_", None)
        ran_b = []
        if clock is not None and self.steps:
            count = [0]

            def interleave(_t):
                count[0] += 1
                if count[0] == self.steps and not ran_b:
                    clock.listeners.remove(interleave)
                    ran_b.append(True)
                    self._call(*b)
            clock.listeners.append(interleave)
        try:
            self._call(*a)
        finally:
            if clock is not None and self.steps and not ran_b and interleave in clock.listeners:
                clock.listeners.remove(interleave)
        if not ran_b:
            self._call(*b)


def interleaving_schedule(schedule):
    """The executor factory for one schedule. Call j uses choice
    (schedule // 8**(j % 3)) % 8: which read starts first (choice % 2), and
    when the other read runs (choice // 2: after 1, 2 or 3 of the first
    read's clock steps, or 0 = after the first read returns). The overlapped
    shapes shift each later poll's fake-time phase; the sequential shape is
    the one that can straddle a landing."""
    uses = [0]

    def factory(max_workers=None):
        j = uses[0]
        uses[0] += 1
        choice = (schedule // 8 ** (j % 3)) % 8
        return InterleavingExecutor(first=choice % 2, steps=choice // 2)
    return factory


class DualActiveSampling19041(unittest.TestCase):
    """#19041: the soak used to read node0 and node1 in parallel during a
    move. A clean handoff could then be read as the old owner primary (just
    before) and the target primary (just after), with no real overlap, and
    the old scorer recorded that pair as a dual-active FAIL. Under load,
    that failed Orchestration cells at random. During a move the soak now
    reads the target first and the old owner second, an order that cannot
    straddle a clean handoff.

    The cited cells run unmodified under SCHEDULES deterministic
    interleavings of every remaining parallel read, against a fake whose
    reads are independent like production's."""

    CELLS = ("test_landing_bound_is_from_the_cli_return",
             # The three below exist on #18559's branch; included when present.
             "test_fallback_away_move_is_void_not_pass_18559",
             "test_untargeted_local_resign_is_judged_and_udp_checkpoints_at_landing_18559")
    SCHEDULES = 200

    def test_cited_cells_hold_under_every_interleaving(self):
        present = [name for name in self.CELLS if hasattr(Orchestration, name)]
        self.assertIn("test_landing_bound_is_from_the_cli_return", present)
        failures = []
        for schedule in range(self.SCHEDULES):
            with mock.patch.object(soak.concurrent.futures, "ThreadPoolExecutor",
                                   interleaving_schedule(schedule)):
                for name in present:
                    result = unittest.TestResult()
                    Orchestration(name).run(result)
                    for _, trace in result.failures + result.errors:
                        failures.append(f"schedule {schedule} {name}: {trace.strip().splitlines()[-1][:160]}")
        per_cell = {name: sum(f" {name}: " in f for f in failures) for name in present}
        print(f"\n#19041 stress: {self.SCHEDULES} schedules x {len(present)} cells: {len(failures)} failed "
              f"({', '.join(f'{name} {n}' for name, n in per_cell.items())})")
        self.assertEqual(failures, [], f"{len(failures)} of {self.SCHEDULES * len(present)} runs failed; "
                                       f"first: {failures[:3]}")

    def test_schedules_cover_both_orders_and_every_step(self):
        # A scorer that is right for only one read order, or for only one
        # overlap, cannot pass the stress cell.
        seen = set()
        for schedule in range(self.SCHEDULES):
            factory = interleaving_schedule(schedule)
            seen.update((ex.first, ex.steps) for ex in (factory() for _ in range(3)))
        self.assertEqual(seen, {(first, steps) for first in (0, 1) for steps in (0, 1, 2, 3)})

    def test_the_fake_reproduces_the_handoff_straddle(self):
        # Positive control: the fake must NOT hide the production hazard. A
        # landing inside the first read, with the other read after it,
        # yields a dual-active PAIR from a clean handoff.
        for first, primary_after in ((0, 1), (1, 0)):
            with self.subTest(first=first):
                clock = FakeClock()
                c = FakeCluster(clock, {2: 1 - primary_after})
                c.pending[2] = (primary_after, clock.t + 0.01)
                ex = InterleavingExecutor(first, steps=0)
                f0, f1 = ex.submit(c.status, 0), ex.submit(c.status, 1)
                v0, v1 = soak.parse_status(f0.result()), soak.parse_status(f1.result())
                self.assertTrue(soak.rg_ownership(2, v0, v1).dual_active)


class ScriptedIncus(soak.IncusCluster):
    """The REAL IncusCluster (its cli() and status() build the `incus exec
    <fw> -- cli -c ...` argv) with `_exec` answered from a script: per node,
    the owner map that node's successive status reads see, the last one
    repeating. A move CLI reports `transfer committed`."""

    def __init__(self, reads, clock=None, read_s=0.0):
        super().__init__({0: "fw0", 1: "fw1"}, "lan", "target")
        self.reads = {n: list(r) for n, r in reads.items()}
        self.status_reads = {0: 0, 1: 0}
        self.clock_, self.read_s = clock, read_s  # each status read spends read_s of fake time

    def _exec(self, ref, argv, timeout=None):
        node = {"fw0": 0, "fw1": 1}[ref]
        cmd = argv[-1]
        if cmd.startswith("request chassis cluster failover"):
            rg = int(re.search(r"redundancy-group (\d+)", cmd).group(1))
            return 0, f"Manual failover completed for redundancy group {rg} (transfer committed)\n"
        if cmd == "show chassis cluster status":
            seq = self.reads[node]
            owner = seq.pop(0) if len(seq) > 1 else seq[0]
            self.status_reads[node] += 1
            if self.clock_ is not None and self.read_s:
                self.clock_.sleep(self.read_s)
            if owner is None:
                return 0, ""  # an unreadable view
            if owner == "header":
                return 0, "Redundancy group: 2 , Failover count: 3\n"  # no node row, no Forwarding line
            if owner == "noforward":
                return 0, "\n".join(line for line in status_text({2: 1}, node).splitlines()
                                    if "Forwarding:" not in line) + "\n"
            if owner == "dup":
                return 0, status_text({2: 1}, node, dup=True)  # duplicate rows: unreadable
            if owner == "dual":
                return 0, status_text({2: node}, node)
            return 0, status_text({2: owner}, node)
        return 1, f"unexpected {argv!r}"


class HandoffCluster:
    """A clean break-before-make handoff between two status reads. After the
    move CLI, ownership moves from the old owner to the target in one step,
    once `flip_after` more status reads have been taken. Each read renders
    the state at that read (#19041)."""

    def __init__(self, owner, flip_after):
        self.owner = owner
        self.flip_after = flip_after
        self.pending = None
        self.reads_since_cli = 0
        self.order = []

    def cli(self, node, cmd):
        self.pending = int(cmd.rsplit(" ", 1)[1])
        self.reads_since_cli = 0
        if self.flip_after == 0:
            self.owner, self.pending = self.pending, None
        return 0, "Manual failover completed for redundancy group 2 (transfer committed)\n"

    def status(self, node):
        view = status_text({2: self.owner}, node)
        self.order.append(node)
        if self.pending is not None:
            self.reads_since_cli += 1
            if self.reads_since_cli >= self.flip_after:
                self.owner, self.pending = self.pending, None
        return view


def peer_forwarding_view(me, owner):
    """`me`'s view with NO Forwarding line under its own row, and one under
    the PEER's row (Codex P1's shape, #19041)."""
    lines = ["Cluster ID: 22", f"Node name: node{me}", "",
             "Node   Priority Status         Preempt  Manual   Monitor-failures", "",
             "Redundancy group: 2 , Failover count: 3"]
    for node in (0, 1):
        role = "primary" if owner == node else "secondary"
        lines.append(f"node{node}  {200 - 100 * node}      {role:<14} no       no       None")
        if node != me:
            lines.append("  Forwarding: rg-active=inactive vrrp-master=none")
    return "\n".join(lines) + "\n"


class ProbeIncus(ScriptedIncus):
    """ScriptedIncus plus the shapes the #19041 review seats used."""

    def _exec(self, ref, argv, timeout=None):
        node = {"fw0": 0, "fw1": 1}[ref]
        if argv[-1] == "show chassis cluster status":
            seq = self.reads[node]
            shape = seq[0]
            if shape == "div":  # R16 F2: secondary/inactive with a DIVERGENCE note
                seq.pop(0) if len(seq) > 1 else None
                self.status_reads[node] += 1
                return 0, status_text({2: 1 - node}, node,
                                      " -- DIVERGENCE: VRRP master on only some member interfaces")
            if shape == "peerfwd":  # Codex P1: own Forwarding line missing, the peer row's present
                seq.pop(0) if len(seq) > 1 else None
                self.status_reads[node] += 1
                return 0, peer_forwarding_view(node, 1 - node)
            if shape == "unknownfwd":  # Codex P2: an unknown Forwarding value
                seq.pop(0) if len(seq) > 1 else None
                self.status_reads[node] += 1
                return 0, status_text({2: node}, node).replace("rg-active=active", "rg-active=unknown")
        return super()._exec(ref, argv, timeout)


class DualActiveScoring19041(unittest.TestCase):
    """The soak's dual-active scoring through the real Soak.views(),
    IncusCluster.status(), one_rg() and watch_window() (#19041). During a
    move, the target is read first and the old owner second, and every
    dual-active sample FAILs."""

    def soak_for(self, cluster, clock, converge_s=5.0, **kw):
        cfg = soak.Config(traffic=False, helper_check=False, budget=soak.Budget(converge_s=converge_s))
        return soak.Soak(cfg, cluster, now_fn=clock.now, sleep_fn=clock.sleep, log=lambda *_: None, **kw)

    def one_rg(self, reads, target=1, converge_s=5.0, read_s=0.0, cluster_cls=ScriptedIncus):
        clock = FakeClock()
        c = cluster_cls(reads, clock, read_s)
        s = self.soak_for(c, clock, converge_s)
        pre = soak.Ownership(1 - target, False, "pre")
        res, _, _ = s.one_rg(2, target, pre)
        return res, c, s

    def verdict(self, res, converge_s=5.0):
        rec = soak.MoveRecord(1, res.target, 0, 0.0, 0.0, [res])
        return soak.move_verdict(rec, soak.Budget(converge_s=converge_s), traffic_enabled=False)

    # -- the read order ---------------------------------------------------

    def test_target_first_never_reads_a_clean_handoff_as_dual_and_old_first_does(self):
        # The ownership flips between the two reads of one sample. Read the
        # target first, and the sample shows the handoff in progress (nobody
        # owns it yet) or done. Read the old owner first (the order parallel
        # reads can take), and the same clean handoff shows both primary.
        for target in (1, 0):
            old = 1 - target
            for first, want_dual in ((target, False), (old, True)):
                with self.subTest(target=target, first=first):
                    clock = FakeClock()
                    c = HandoffCluster(owner=old, flip_after=1)
                    c.cli(old, f"request chassis cluster failover redundancy-group 2 node {target}")
                    s = self.soak_for(c, clock)
                    v0, v1 = s.views(first=first)
                    self.assertEqual(c.order, [first, 1 - first])
                    self.assertEqual(soak.rg_ownership(2, v0, v1).dual_active, want_dual)

    def test_a_move_reads_the_target_first_wherever_the_handoff_falls(self):
        # one_rg over a clean handoff landing after 0..7 reads, both
        # directions: never dual-active, always landed. The old parallel
        # reads, made old-first by the executor patch, show a dual sample
        # for some of these positions.
        for target in (1, 0):
            old = 1 - target
            for flip_after in range(8):
                with self.subTest(target=target, flip_after=flip_after):
                    clock = FakeClock()
                    c = HandoffCluster(owner=old, flip_after=flip_after)
                    s = self.soak_for(c, clock)
                    with mock.patch.object(soak.concurrent.futures, "ThreadPoolExecutor",
                                           lambda max_workers=None: InterleavingExecutor(first=old, steps=0)):
                        res, _, _ = s.one_rg(2, target, soak.Ownership(old, False, "pre"))
                    self.assertEqual((res.dual_active, res.dual_samples), (False, 0), res.dual_detail)
                    self.assertIsNotNone(res.landed_s)
                    self.assertEqual(c.order[0], target)  # every sample starts with the target
                    self.assertEqual(c.order[:2], [target, old])

    def test_the_window_reads_the_move_target_first(self):
        clock = FakeClock()
        c = HandoffCluster(owner=1, flip_after=0)
        s = self.soak_for(c, clock)
        s._owners = {}
        res = soak.RGMoveResult(2, 1, 0, "pre", soak.CLI_OK, "", 0, 0.5, 0.6, "", False)
        s.watch_window([res], s.now() + 0.5, first=1)
        self.assertEqual(c.order[:4], [1, 0, 1, 0])
        self.assertFalse(res.dual_active)

    # -- real overlaps still FAIL ------------------------------------------

    def test_overlapping_reads_of_a_real_dual_active_fail(self):
        res, _, _ = self.one_rg({0: ["dual", "dual", 1], 1: ["dual", "dual", 1]})
        self.assertTrue(res.dual_active)
        self.assertEqual(res.dual_samples, 2)
        verdict, why = self.verdict(res)
        self.assertEqual(verdict, soak.FAIL)
        self.assertTrue(any("both nodes claimed it in one sample" in w and "node1 read first" in w for w in why), why)

    def test_sustained_dual_active_fails_and_never_lands(self):
        res, _, _ = self.one_rg({0: ["dual"], 1: ["dual"]})
        self.assertTrue(res.dual_active)
        self.assertIsNone(res.landed_s)

    def test_old_owner_still_primary_after_the_target_claimed_fails(self):
        # The target (read first) claims the RG and the old owner (read
        # second) still claims it: a real overlap, such as a make-before-break
        # transfer whose old owner has not let go. It FAILs even when the
        # next sample is clean.
        res, _, _ = self.one_rg({0: [0, 1], 1: [1]})
        self.assertTrue(res.dual_active)
        self.assertEqual(self.verdict(res)[0], soak.FAIL)

    def test_review_probes_all_fail(self):
        # Every shape the #19041 review seats used against the re-sample
        # mechanism at 27c29482b4 starts with one dual-active sample. With
        # the mechanism removed, each is a FAIL, whatever the next reads say.
        probes = {
            "R16 F1: target no longer holds it next": {0: [0, 9, 1], 1: [1, 9, 1]},
            "R16 F2: old owner's DIVERGENCE note": {0: [0, "div", 1], 1: [1, 1, 1]},
            "Codex P1: peer row's Forwarding line": {0: [0, "peerfwd", 1], 1: [1, 1, 1]},
            "Codex P2: unknown Forwarding value": {0: [0, 1, 1], 1: [1, "unknownfwd", 1]},
            "Codex P2: overlap through the target's next read": {0: [0, 1, 1], 1: [1, 1, 1]},
            "R18 shape B: old owner still holding next": {0: [0, 0, 1], 1: [1, 0, 1]},
            "header-only next read": {0: [0, 1], 1: [1, "header", 1]},
            "duplicate-row next read": {0: [0, "dup", 1], 1: [1]},
        }
        for name, reads in probes.items():
            with self.subTest(probe=name):
                res, _, _ = self.one_rg(reads, cluster_cls=ProbeIncus)
                self.assertTrue(res.dual_active, res.last_detail)
                self.assertEqual(self.verdict(res)[0], soak.FAIL)

    def test_post_landing_dual_sample_is_dual_active_and_a_revert(self):
        # R16/R18 F1 and Codex P1 (#19041 review at f51ca9d0b2). After landing
        # no handoff is pending, so a window sample in which node0 claims the
        # RG while node1 holds it is dual-active, and also a revert.
        res, c, s = self.one_rg({0: [1, 1, 0, 1], 1: [1, 1, 1, 1]})
        self.assertIsNotNone(res.landed_s)
        s._owners = {}
        s.watch_window([res], s.now() + 0.5, first=1)
        self.assertTrue(res.dual_active)
        self.assertNotEqual(res.reverted, "")
        self.assertEqual(res.dual_samples, 1)
        verdict, why = self.verdict(res)
        self.assertEqual(verdict, soak.FAIL)
        self.assertTrue(any("dual-active" in w for w in why), why)
        self.assertTrue(any("left node1 after landing" in w for w in why), why)

    def test_post_landing_one_sample_overlap_fails(self):
        # R18 shape A: landed on node1, then ONE sample in which both nodes'
        # own views claim RG2, then clean.
        res, c, s = self.one_rg({0: [1, "dual", 1], 1: [1, "dual", 1]})
        s._owners = {}
        s.watch_window([res], s.now() + 0.5, first=1)
        self.assertTrue(res.dual_active)
        self.assertEqual(self.verdict(res)[0], soak.FAIL)

    # -- whose Forwarding line ---------------------------------------------

    def test_a_peer_rows_forwarding_line_does_not_speak_for_the_node(self):
        # Codex P1, parser part: node0's view has no Forwarding line under
        # its own row, only one under node1's. That is not node0's Forwarding
        # state, so node0 is not shown released and the move cannot land.
        v0 = soak.parse_status(peer_forwarding_view(0, 1))
        v1 = soak.parse_status(status_text({2: 1}, 1))
        self.assertEqual(v0[2].forwarding_node, 1)
        self.assertIsNone(soak.own_forwarding(v0[2], 0))
        self.assertFalse(soak.views_readable(2, v0, v1))
        own = soak.rg_ownership(2, v0, v1)
        self.assertIsNone(own.owner)
        self.assertIn("unreadable", own.detail)
        res, _, _ = self.one_rg({0: ["peerfwd"], 1: [1]}, cluster_cls=ProbeIncus)
        self.assertIsNone(res.landed_s)

    def test_an_unknown_forwarding_value_is_not_a_reading(self):
        # Codex P2: a value that is neither active nor inactive.
        v0 = soak.parse_status(status_text({2: 1}, 0))
        v1 = soak.parse_status(status_text({2: 1}, 1).replace("rg-active=active", "rg-active=unknown"))
        self.assertFalse(soak.views_readable(2, v0, v1))
        own = soak.rg_ownership(2, v0, v1)
        self.assertIsNone(own.owner)
        self.assertIn("unreadable", own.detail)
        self.assertTrue(soak.views_readable(2, v0, soak.parse_status(status_text({2: 1}, 1))))

    # -- the landing bound, on the monotonic clock --------------------------

    def test_landing_read_past_the_bound_fails(self):
        # A 1 s bound, reads that take time. The first sample to see the RG
        # landed finishes past the bound, so the move FAILs.
        res, _, _ = self.one_rg({0: [0, 0, 1], 1: [0, 0, 1]}, converge_s=1.0, read_s=0.15)
        self.assertIsNotNone(res.landed_s)
        self.assertGreater(res.landed_s - res.cli_seconds, 1.0)
        verdict, why = self.verdict(res, converge_s=1.0)
        self.assertEqual(verdict, soak.FAIL)
        self.assertTrue(any("past the 1s bound" in w for w in why), why)

    def test_landing_within_the_bound_passes(self):
        res, _, _ = self.one_rg({0: [0, 0, 1], 1: [0, 0, 1]}, converge_s=5.0, read_s=0.15)
        self.assertEqual(self.verdict(res, converge_s=5.0)[0], soak.PASS)

    def test_a_wall_clock_step_cannot_shrink_the_landing_time(self):
        # Codex P2: the wall clock steps back 1.5 s mid-move. Durations and
        # deadlines run on the monotonic clock, so the landing still reads
        # past the 1 s bound and the move FAILs.
        clock = FakeClock()
        start = clock.t

        def wall():
            return clock.now() - (1.5 if clock.t - start > 0.5 else 0.0)
        c = ScriptedIncus({0: [0, 0, 1], 1: [0, 0, 1]}, clock, 0.15)
        cfg = soak.Config(traffic=False, helper_check=False, budget=soak.Budget(converge_s=1.0))
        s = soak.Soak(cfg, c, now_fn=wall, sleep_fn=clock.sleep, log=lambda *_: None, mono_fn=clock.now)
        res, _, _ = s.one_rg(2, 1, soak.Ownership(0, False, "pre"))
        self.assertGreater(res.landed_s - res.cli_seconds, 1.0)
        self.assertEqual(self.verdict(res, converge_s=1.0)[0], soak.FAIL)


class DualSampleReporting19041(unittest.TestCase):
    """The dual-active sample count reaches the summary and the per-move
    console line (#19041)."""

    def test_dual_samples_are_counted_and_printed(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0}, dual_after_land=True)
        rc, res, logs = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 1)
        n = sum(r["dual_samples"] for m in res["moves"] for r in m["rgs"])
        self.assertGreater(n, 0)
        self.assertEqual(res["summary"]["dual_samples"], n)
        self.assertIn("dual_samples=", "\n".join(logs))
        self.assertNotIn("dual_suspects_cleared", res["summary"])

    def test_a_clean_run_has_none(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, logs = run_fake(c, clock, moves=2)
        self.assertEqual(res["summary"]["dual_samples"], 0)
        self.assertNotIn("dual_samples=", "\n".join(logs))


R4 = soak.RoutedProbe("r4", "172.16.100.200", "v4", 0.01, True)
R6 = soak.RoutedProbe("r6", "2001:4860:4860::8888", "v6", 0.1, False)


class RoutedProbe19050Test(unittest.TestCase):
    """#19050: routed-destination probes and the host-originated route lag.

    The connected ping cannot see a routed-only outage, so each cell below
    makes the routed and the connected paths DIFFER: a routed-only outage
    ("rgap") with the connected path clean, a dead routed target with the
    connected path clean, and a host route lag on the WAN owner only."""

    def test_routed_probes_pass_when_routed_traffic_follows(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0})
        rc, res, logs = run_fake(c, clock, moves=4, rgs="1", sleep_s=2.0, routed=[R4, R6])
        self.assertEqual(rc, 0, "\n".join(logs[-6:]))
        self.assertEqual(verdicts(res), ["PASS"] * 4)
        for m in res["moves"]:
            for name in ("r4", "r6"):
                t = m["routed"][name]
                self.assertTrue(t["ping_covered"], (name, t))
                self.assertGreater(t["ping_tail_replies"], 0, (name, t))
        self.assertIn("routed probes (#19050):", "\n".join(logs))
        self.assertEqual(res["summary"]["routed"]["r4"]["moves"], 4)

    def test_routed_only_outage_fails_the_lab_probe_though_the_connected_ping_is_clean(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, faults={2: "rgap"})
        rc, res, _ = run_fake(c, clock, moves=3, rgs="1", sleep_s=5.0, routed=[R4])
        self.assertEqual(rc, 1)
        bad = res["moves"][1]
        self.assertEqual(bad["verdict"], "FAIL")
        self.assertTrue(any(r.startswith("routed r4 (172.16.100.200) ping gap") for r in bad["reasons"]), bad["reasons"])
        # The control: the connected ping in the SAME window saw nothing.
        self.assertLess(bad["traffic"]["v4"]["ping_max_gap_ms"], 100.0)
        self.assertEqual(verdicts(res)[0], "PASS")
        self.assertEqual(verdicts(res)[2], "PASS")

    def test_routed_only_outage_on_an_off_lab_probe_is_a_cost(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, faults={2: "rgap"})
        rc, res, _ = run_fake(c, clock, moves=3, rgs="1", sleep_s=5.0, v6=True, routed=[R6])
        self.assertEqual(rc, 0)
        bad = res["moves"][1]
        self.assertEqual(bad["verdict"], "COST")
        self.assertIn("off-lab path: COST", bad["reasons"][0])

    def test_routed_traffic_that_never_resumes_in_the_window_fails_even_off_lab(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, faults={2: "rgap"})
        # A 1 s window is shorter than the 3 s outage: no reply in its tail.
        rc, res, _ = run_fake(c, clock, moves=3, rgs="1", sleep_s=1.0, v6=True, routed=[R6])
        self.assertEqual(rc, 1)
        self.assertTrue(any("routed traffic did not resume" in r for r in res["moves"][1]["reasons"]),
                        res["moves"][1]["reasons"])

    def test_a_routed_target_dead_at_baseline_is_void_never_pass(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, routed_dead={"r4"})
        rc, res, _ = run_fake(c, clock, moves=2, rgs="1", sleep_s=2.0, routed=[R4])
        self.assertEqual(rc, 2)
        self.assertEqual(verdicts(res), ["VOID", "VOID"])
        for m in res["moves"]:
            self.assertIn("void", m["routed"]["r4"])
            self.assertTrue(any("routed probe r4 VOID" in r for r in m["reasons"]), m["reasons"])
        self.assertTrue(any("routed probe r4 VOID" in d for d in res["summary"]["disabled_checks"]))

    def test_host4_measures_the_new_wan_owners_route_lag_on_its_own_clock(self):
        clock = FakeClock()
        # node1's clock is 0.3 s off: the lag is read on ONE node's clock.
        c = FakeCluster(clock, {1: 0, 2: 0}, host_route_lag_s=2.0, skew_s=0.3)
        rc, res, logs = run_fake(c, clock, moves=4, rgs="1", sleep_s=5.0, routed=[R4], host4=True)
        self.assertEqual(rc, 0, "\n".join(logs[-6:]))
        for m in res["moves"]:
            h = m["host4"]
            self.assertEqual(h["status"], "MEASURED", h)
            self.assertAlmostEqual(h["lag_ms"], 2000.0, delta=60.0)
        self.assertEqual(res["summary"]["host4"]["measured"], 4)
        self.assertAlmostEqual(res["summary"]["host4"]["lag_ms"]["median"], 2000.0, delta=60.0)

    def test_host4_without_a_lag_measures_zero(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, host_route_lag_s=0.0)
        rc, res, _ = run_fake(c, clock, moves=2, rgs="1", sleep_s=3.0, routed=[R4], host4=True)
        self.assertEqual(rc, 0)
        self.assertTrue(all(m["host4"]["lag_ms"] < 60.0 for m in res["moves"]), [m["host4"] for m in res["moves"]])

    def test_host4_is_not_applicable_when_the_wan_rg_does_not_move(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, host_route_lag_s=2.0)
        rc, res, _ = run_fake(c, clock, moves=2, rgs="2", sleep_s=3.0, routed=[R4], host4=True)
        self.assertEqual(rc, 0)
        h1, h2 = res["moves"][0]["host4"], res["moves"][1]["host4"]
        self.assertEqual(h1["status"], "N/A")
        self.assertIn("did not hand it the WAN RG", h1["detail"])
        self.assertEqual(h2["status"], "N/A")
        self.assertIn("already owned the WAN RG", h2["detail"])

    def test_host4_anchor_that_cannot_tell_owner_from_standby_is_void(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, host_anchor_everywhere=True)
        rc, res, _ = run_fake(c, clock, moves=2, rgs="1", sleep_s=2.0, routed=[R4], host4=True)
        self.assertEqual(rc, 2)
        self.assertTrue(all(m["host4"]["status"] == "VOID" for m in res["moves"]))
        self.assertTrue(any("host4 probe VOID" in d for d in res["summary"]["disabled_checks"]))

    # -- #19050 review (R14-1, R4 F2): host4 is scored --------------------

    def test_host4_lag_over_budget_is_a_cost_19050(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, host_route_lag_s=2.0)
        rc, res, _ = run_fake(c, clock, moves=2, rgs="1", sleep_s=5.0, routed=[R4], host4=True)
        self.assertEqual(rc, 0)
        self.assertEqual(verdicts(res), ["COST", "COST"])
        for m in res["moves"]:
            self.assertTrue(any("host4 routed lag" in r for r in m["reasons"]), m["reasons"])

    def test_host4_master_shaped_lag_costs_and_fixed_lag_passes_19050(self):
        # Master (no activation fix) scores COST: its measured lag (udp
        # median 493-752 ms) is over the 250 ms budget; a fixed build's (the
        # B spike: median 0 ms) is not. Re-scoring the recorded master lab
        # logs gives 40/40 WAN moves COST (docs/log/19050.md).
        for lag, want in ((0.75, "COST"), (0.0, "PASS")):
            with self.subTest(lag=lag):
                clock = FakeClock()
                c = FakeCluster(clock, {1: 0, 2: 0}, host_route_lag_s=lag)
                rc, res, _ = run_fake(c, clock, moves=2, rgs="1", sleep_s=5.0, routed=[R4], host4=True)
                self.assertEqual(rc, 0)
                self.assertEqual(verdicts(res), [want, want], [m["host4"] for m in res["moves"]])

    def test_host4_no_routed_reply_in_the_window_fails_19050(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, host_route_lag_s=100.0)
        rc, res, _ = run_fake(c, clock, moves=2, rgs="1", sleep_s=3.0, routed=[R4], host4=True)
        self.assertEqual(rc, 1)
        self.assertEqual(verdicts(res), ["FAIL", "FAIL"])
        for m in res["moves"]:
            self.assertTrue(any("got no routed reply in the window" in r for r in m["reasons"]), m["reasons"])

    def test_host4_wan_move_whose_new_owner_never_reaches_its_gateway_is_void_19050(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, host_anchor_dead=(1,))
        rc, res, _ = run_fake(c, clock, moves=2, rgs="1", sleep_s=3.0, routed=[R4], host4=True)
        self.assertEqual(rc, 2)
        to1 = res["moves"][0]
        self.assertEqual(to1["host4"]["status"], "VOID", to1["host4"])
        self.assertEqual(to1["verdict"], "VOID")
        self.assertTrue(any("host4 VOID" in r for r in to1["reasons"]), to1["reasons"])

    def test_host4_standby_routed_reply_at_baseline_fails_every_move_19050(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, host_standby_routed=True)
        rc, res, _ = run_fake(c, clock, moves=2, rgs="1", sleep_s=3.0, routed=[R4], host4=True)
        self.assertEqual(rc, 1)
        self.assertEqual(verdicts(res), ["FAIL", "FAIL"])
        for m in res["moves"]:
            self.assertEqual(m["host4"]["status"], "LEAK")
            self.assertTrue(any("routed reply from a node without the WAN address" in r and "at baseline" in r
                                for r in m["reasons"]), m["reasons"])
        self.assertEqual(res["summary"]["host4"]["leak"], 2)

    def test_host4_probes_run_on_both_nodes_and_are_stopped(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0})
        run_fake(c, clock, moves=1, rgs="1", sleep_s=2.0, routed=[R4], host4=True)
        started = [(n, cmd) for n, cmd in c.node_cmds if "ping -4 -D -i 0.01" in cmd]
        self.assertEqual(sorted({n for n, _ in started}), [0, 1])
        self.assertTrue(any("172.16.50.1" in cmd for _, cmd in started))
        self.assertTrue(any("172.16.100.200" in cmd for _, cmd in started))
        self.assertEqual(sorted({n for n, cmd in c.node_cmds if "pkill -INT -P" in cmd}), [0, 1])


class RoutedProbePure19050Test(unittest.TestCase):
    @staticmethod
    def _ticks(a, b, step=0.01):
        n = int(round((b - a) / step))
        return [a + i * step for i in range(n)]

    def test_host4_move_flags_a_new_owner_routed_reply_before_its_gateway(self):
        t0, t1 = 100.0, 110.0
        anchor_t = self._ticks(t0 + 2.0, t1)
        routed_t = self._ticks(t0 + 0.1, t1)  # routed answers 1.9 s before the gateway
        anchor_o = self._ticks(t0 - 1.0, t0 + 1.8)
        h = soak.host4_move(anchor_t, routed_t, t0, t1, anchor_o, [], t0, t1)
        self.assertEqual(h["status"], "LEAK", h)
        self.assertIn("new owner", h["detail"])

    def test_host4_move_flags_an_old_owner_that_keeps_a_default(self):
        t0, t1 = 100.0, 110.0
        anchor_t = self._ticks(t0 + 2.0, t1)
        routed_t = self._ticks(t0 + 2.0, t1)
        anchor_o = self._ticks(t0 - 1.0, t0 + 1.8)
        routed_o = self._ticks(t0 - 1.0, t1)  # keeps answering after its gateway stopped
        h = soak.host4_move(anchor_t, routed_t, t0, t1, anchor_o, routed_o, t0, t1)
        self.assertEqual(h["status"], "LEAK", h)
        self.assertIn("old owner", h["detail"])

    def test_host4_move_tolerates_ping_phase_within_the_grace(self):
        t0, t1 = 100.0, 110.0
        anchor_t = self._ticks(t0 + 2.0, t1)
        routed_t = self._ticks(t0 + 1.95, t1)  # 50 ms ahead: ping phase, not a leak
        anchor_o = self._ticks(t0 - 1.0, t0 + 1.8)
        routed_o = self._ticks(t0 - 1.0, t0 + 1.8)
        h = soak.host4_move(anchor_t, routed_t, t0, t1, anchor_o, routed_o, t0, t1)
        self.assertEqual(h["status"], "MEASURED", h)
        self.assertEqual(h["lag_ms"], 0.0)

    def test_routed_target4_is_set_in_every_userspace_cluster_env_19050(self):
        for filename in ("loss-userspace-cluster.env", "tcp-userspace-cluster.env", "udp-userspace-cluster.env"):
            with self.subTest(filename=filename):
                env = IperfTargetManagedness._fresh_cluster_env(filename)
                self.assertEqual(env.get("ROUTED_TARGET4"), "172.16.100.200")

    def test_parse_host_ping_keeps_replies_across_restarts_and_errors(self):
        text = ("ping: connect: Invalid argument\n"
                "PING 172.16.100.200 (172.16.100.200) 56(84) bytes of data.\n"
                "[100.250000] 64 bytes from 172.16.100.200: icmp_seq=1 ttl=62 time=0.5 ms\n"
                "ping: connect: Invalid argument\n"
                "[100.260000] 64 bytes from 172.16.100.200: icmp_seq=1 ttl=62 time=0.5 ms\n")
        self.assertEqual(soak.parse_host_ping(text), [100.25, 100.26])

    def test_host_route_lag_with_no_routed_reply_is_measured_as_none(self):
        h = soak.host_route_lag([10.5, 10.51], [], 10.0, 15.0)
        self.assertEqual(h["status"], "MEASURED")
        self.assertIsNone(h["lag_ms"])
        self.assertIn("no routed reply", h["detail"])

    def test_host_route_lag_reads_both_first_replies(self):
        h = soak.host_route_lag([10.2, 10.21], [12.7, 12.71], 10.0, 15.0)
        self.assertAlmostEqual(h["lag_ms"], 2500.0, delta=0.5)
        self.assertAlmostEqual(h["anchor_s"], 0.2, delta=1e-6)

    def test_routed_probes_from_env(self):
        ps = soak.routed_probes_from_env("172.16.100.200", "2001:4860:4860::8888", "2602:ffd3:0:2::7", True, env={})
        self.assertEqual([(p.name, p.interval_s, p.gap_fails) for p in ps],
                         [("r4", 0.01, True), ("r6", 0.1, False), ("s6", 0.1, False)])
        self.assertEqual([p.name for p in soak.routed_probes_from_env("a", "b", "c", False, env={})], ["r4"])
        self.assertEqual(soak.routed_probes_from_env("a", "b", "c", True, env={"SOAK_ROUTED": "0"}), [])
        self.assertEqual(soak.routed_probes_from_env("", "", "", True, env={}), [])
        ps = soak.routed_probes_from_env("a", "", "", True, env={"SOAK_ROUTED4": "192.0.2.9",
                                                                  "SOAK_ROUTED4_GAP_FAILS": "0"})
        self.assertEqual((ps[0].target, ps[0].gap_fails), ("192.0.2.9", False))

    def test_routed_reasons_skip_void_probes(self):
        r, c = soak.routed_reasons({"r4": {"void": "dead", "target": "x"}}, soak.Budget())
        self.assertEqual((r, c), ([], []))


class V6RouterPreflight19192(unittest.TestCase):
    """Hermetic tests for #19192: solicit absent/GC'd IPv6 router neighbor in
    H11 preflight without masking FAILED/INCOMPLETE or foreign-MAC entries."""

    def test_absent_neigh_solicited_once_and_proceeds(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.v6_neigh_initial = ""
        c.v6_probe_resolves = True
        rc, res, logs = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 0, res.get("void") or res.get("summary"))
        self.assertEqual(c.v6_probe_calls, [("fe80::bf72:16:2", "eth0")])
        self.assertEqual(c.v6_owner_addrs_calls, [])
        pre = res["preflight"]
        self.assertEqual(pre["lan_v6_neigh_initial_raw"], "")
        self.assertTrue(pre["lan_v6_neigh_solicited"])
        self.assertEqual(pre["lan_v6_probe_rc"], 0)
        self.assertIn("1 received", pre["lan_v6_probe_out"])
        self.assertIn(MACS[(0, 2)], pre["lan_v6_neigh_after_probe"])
        self.assertIn("fe80::bf72:16:2", pre["lan_v6_route_raw"])
        self.assertNotIn("lan_v6_owner_addrs", pre)
        self.assertTrue(any("single NS probe resolved" in line for line in logs), logs)

    def test_absent_neigh_resolves_even_when_icmp_echo_returns_nonzero(self):
        # NS/NA resolution can populate the neighbor cache even when link-local
        # ICMPv6 echo is filtered (ping exits 1).
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.v6_neigh_initial = ""
        c.v6_probe_resolves = True
        c.v6_probe_rc = 1
        c.v6_probe_out = "1 packets transmitted, 0 received, 100% packet loss"
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 0, res.get("void") or res.get("summary"))
        self.assertEqual(c.v6_probe_calls, [("fe80::bf72:16:2", "eth0")])
        pre = res["preflight"]
        self.assertTrue(pre["lan_v6_neigh_solicited"])
        self.assertEqual(pre["lan_v6_probe_rc"], 1)
        self.assertIn(MACS[(0, 2)], pre["lan_v6_neigh_after_probe"])

    def test_absent_neigh_still_unresolved_after_probe_voids_with_diagnostics(self):
        for after_raw in ("", "fe80::bf72:16:2 dev eth0 FAILED"):
            with self.subTest(after_raw=after_raw):
                clock = FakeClock()
                c = FakeCluster(clock, {2: 0})
                c.v6_neigh_initial = ""
                c.v6_probe_resolves = False
                c.v6_neigh_after = after_raw
                c.v6_probe_rc = 1
                c.v6_probe_out = "1 packets transmitted, 0 received, 100% packet loss"
                rc, res, _ = run_fake(c, clock, moves=2, v6=True)
                self.assertEqual(rc, 2)
                self.assertEqual(c.v6_probe_calls, [("fe80::bf72:16:2", "eth0")])
                self.assertEqual(c.v6_owner_addrs_calls, [(0, ["ge-0-0-1"])])
                self.assertIn("after solicitation", res["void"])
                pre = res["preflight"]
                self.assertEqual(pre["lan_v6_neigh_initial_raw"], "")
                self.assertEqual(pre["lan_v6_probe_rc"], 1)
                self.assertEqual(pre["lan_v6_neigh_after_probe"], after_raw)
                self.assertIn("fe80::bf72:16:2/64", pre["lan_v6_owner_addrs"])
                self.assertEqual(pre["lan_v6_owner_node"], 0)
                self.assertNotIn("lan_v6_neigh_solicited", pre)

    def test_absent_neigh_resolving_to_foreign_mac_after_probe_voids(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.v6_neigh_initial = ""
        c.v6_probe_resolves = False
        c.v6_neigh_after = "fe80::bf72:16:2 dev eth0 lladdr de:ad:be:ef:00:01 REACHABLE"
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 2)
        self.assertEqual(c.v6_probe_calls, [("fe80::bf72:16:2", "eth0")])
        self.assertIn("de:ad:be:ef:00:01", res["void"])
        self.assertIn("after solicitation", res["void"])
        self.assertIn("lan_v6_owner_addrs", res["preflight"])

    def test_initial_failed_or_incomplete_voids_without_probing(self):
        for raw in ("fe80::bf72:16:2 dev eth0 FAILED", "fe80::bf72:16:2 dev eth0 INCOMPLETE"):
            with self.subTest(raw=raw):
                clock = FakeClock()
                c = FakeCluster(clock, {2: 0})
                c.v6_neigh_initial = raw
                c.v6_probe_resolves = True  # would mask the failure if probed!
                rc, res, _ = run_fake(c, clock, moves=2, v6=True)
                self.assertEqual(rc, 2)
                self.assertEqual(c.v6_probe_calls, [], "must not solicit an already FAILED/INCOMPLETE entry")
                self.assertEqual(c.v6_owner_addrs_calls, [(0, ["ge-0-0-1"])])
                self.assertIn(raw, res["void"])
                pre = res["preflight"]
                self.assertEqual(pre["lan_v6_neigh_initial_raw"], raw)
                self.assertIn("fe80::bf72:16:2/64", pre["lan_v6_owner_addrs"])
                self.assertNotIn("lan_v6_probe_rc", pre)
                self.assertNotIn("lan_v6_neigh_solicited", pre)

    def test_initial_foreign_mac_voids_without_probing(self):
        raw = "fe80::bf72:16:2 dev eth0 lladdr de:ad:be:ef:00:01 REACHABLE"
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.v6_neigh_initial = raw
        c.v6_probe_resolves = True  # would mask if probed!
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 2)
        self.assertEqual(c.v6_probe_calls, [], "must not solicit when a foreign MAC is present")
        self.assertEqual(c.v6_owner_addrs_calls, [])
        self.assertIn("de:ad:be:ef:00:01", res["void"])
        self.assertIn(raw, res["void"])
        pre = res["preflight"]
        self.assertEqual(pre["lan_v6_neigh_initial_raw"], raw)
        self.assertNotIn("lan_v6_probe_rc", pre)
        self.assertNotIn("lan_v6_neigh_solicited", pre)

    def test_initial_healthy_neigh_records_raw_without_probing(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 0, res.get("summary"))
        self.assertEqual(c.v6_probe_calls, [])
        pre = res["preflight"]
        self.assertIn(MACS[(0, 2)], pre["lan_v6_neigh_initial_raw"])
        self.assertNotIn("lan_v6_neigh_solicited", pre)
        self.assertNotIn("lan_v6_probe_rc", pre)

    def test_incus_cluster_v6_helpers_exec_commands(self):
        cluster = soak.IncusCluster({0: "fw0", 1: "fw1"}, "lan", "loss:mouse-target")
        calls = []

        def fake_exec(ref, argv, timeout=None):
            calls.append((ref, argv, timeout))
            if argv[:3] == ["ip", "-6", "route"]:
                return 0, "default via fe80::bf72:16:2 dev eth0 proto ra metric 1024\n"
            if argv[:3] == ["ip", "-6", "neigh"]:
                return 124, ""
            if argv[:1] == ["ping"]:
                return 0, "1 packets transmitted, 1 received\n"
            if argv[:3] == ["ip", "-6", "addr"]:
                if argv[-1] == "ge-0-0-1":
                    return 0, "5: ge-0-0-1: inet6 fe80::bf72:16:2/64 scope link\n"
                if argv[-1] == "ge-0-0-9":
                    return 1, ""
                return 2, ""
            return 0, ""

        cluster._exec = fake_exec
        self.assertEqual(cluster.lan_v6_router(), ("fe80::bf72:16:2", "eth0"))
        self.assertEqual(cluster.last_v6_route_raw, "default via fe80::bf72:16:2 dev eth0 proto ra metric 1024")
        self.assertEqual(cluster.neigh("fe80::bf72:16:2", "eth0"), "")
        self.assertEqual(cluster.last_neigh_rc, 124)
        rc, out = cluster.probe_v6_router("fe80::bf72:16:2", "eth0")
        self.assertEqual(rc, 0)
        self.assertIn("1 received", out)
        cluster.probe_v6_router("fe80::1", "")
        cluster.probe_v6_router("fe80::1%eth0", "eth0")
        addrs = cluster.node_v6_addrs(0, ["ge-0-0-1", "ge-0-0-9"])
        self.assertIn("fe80::bf72:16:2/64", addrs)
        self.assertIn("ge-0-0-9: rc=1", addrs)
        self.assertEqual(cluster.node_v6_addrs(0, []), "rc=2")
        self.assertEqual(calls, [
            ("lan", ["ip", "-6", "route", "show", "default"], 10),
            ("lan", ["ip", "-6", "neigh", "show", "fe80::bf72:16:2", "dev", "eth0"], 10),
            ("lan", ["ping", "-6", "-n", "-c", "1", "-W", "1", "--", "fe80::bf72:16:2%eth0"], 10),
            ("lan", ["ping", "-6", "-n", "-c", "1", "-W", "1", "--", "fe80::1"], 10),
            ("lan", ["ping", "-6", "-n", "-c", "1", "-W", "1", "--", "fe80::1%eth0"], 10),
            ("fw0", ["ip", "-6", "addr", "show", "dev", "ge-0-0-1"], 10),
            ("fw0", ["ip", "-6", "addr", "show", "dev", "ge-0-0-9"], 10),
            ("fw0", ["ip", "-6", "addr", "show"], 10),
        ])

    def _cluster_with_fxp0(self, clock):
        c = FakeCluster(clock, {1: 0, 2: 0})
        orig_links = c.links

        def links_with_fxp0(node):
            base = orig_links(node)
            if node == 0:
                return f"2: fxp0: <BROADCAST> mtu 1500\\    link/ether 10:66:6a:cc:b8:04 brd ff:ff:ff:ff:ff:ff\n{base}"
            return base

        c.links = links_with_fxp0
        return c

    def test_standby_wrong_rg_and_non_reth_mac_rejected_initially_without_probing(self):
        cases = (
            ("standby-node", MACS[(1, 2)], "standby node1"),
            ("wrong-rg", MACS[(0, 1)], "member of RG1"),
            ("non-reth-fxp0", "10:66:6a:cc:b8:04", "not a RETH member"),
        )
        for label, bad_mac, expected_text in cases:
            with self.subTest(case=label):
                clock = FakeClock()
                c = self._cluster_with_fxp0(clock)
                raw = f"fe80::bf72:16:2 dev eth0 lladdr {bad_mac} REACHABLE"
                c.v6_neigh_initial = raw
                c.v6_probe_resolves = True
                rc, res, _ = run_fake(c, clock, moves=2, v6=True)
                self.assertEqual(rc, 2, f"{label} MAC must VOID, not pass")
                self.assertEqual(c.v6_probe_calls, [], f"{label} MAC must not trigger solicitation")
                self.assertEqual(c.v6_owner_addrs_calls, [(0, ["ge-0-0-1"])])
                self.assertIn(expected_text, res["void"])
                self.assertIn(raw, res["void"])
                pre = res["preflight"]
                self.assertEqual(pre["lan_v6_neigh_initial_raw"], raw)
                self.assertIn("fe80::bf72:16:2/64", pre["lan_v6_owner_addrs"])
                self.assertNotIn("lan_v6_neigh_solicited", pre)

    def test_standby_wrong_rg_and_non_reth_mac_rejected_after_probe(self):
        cases = (
            ("standby-node", MACS[(1, 2)], "standby node1"),
            ("wrong-rg", MACS[(0, 1)], "member of RG1"),
            ("non-reth-fxp0", "10:66:6a:cc:b8:04", "not a RETH member"),
        )
        for label, bad_mac, expected_text in cases:
            with self.subTest(case=label):
                clock = FakeClock()
                c = self._cluster_with_fxp0(clock)
                c.v6_neigh_initial = ""
                c.v6_probe_resolves = False
                c.v6_neigh_after = f"fe80::bf72:16:2 dev eth0 lladdr {bad_mac} REACHABLE"
                rc, res, _ = run_fake(c, clock, moves=2, v6=True)
                self.assertEqual(rc, 2, f"post-probe {label} MAC must VOID, not pass")
                self.assertEqual(c.v6_probe_calls, [("fe80::bf72:16:2", "eth0")])
                self.assertEqual(c.v6_owner_addrs_calls, [(0, ["ge-0-0-1"])])
                self.assertIn(expected_text, res["void"])
                self.assertIn("after solicitation", res["void"])
                pre = res["preflight"]
                self.assertIn("fe80::bf72:16:2/64", pre["lan_v6_owner_addrs"])
                self.assertNotIn("lan_v6_neigh_solicited", pre)

    def test_non_empty_no_lladdr_or_nonzero_neigh_rc_voids_without_probing(self):
        cases = (
            ("stale-no-lladdr", "fe80::bf72:16:2 dev eth0 STALE", 0),
            ("probe-no-lladdr", "fe80::bf72:16:2 dev eth0 PROBE", 0),
            ("incus-timeout-rc0", "error: incus exec fake:lan timed out", 0),
            ("incus-timeout-rc124", "error: incus exec fake:lan timed out", 124),
            ("empty-nonzero-rc", "", 1),
        )
        for label, raw, neigh_rc in cases:
            with self.subTest(case=label):
                clock = FakeClock()
                c = FakeCluster(clock, {2: 0})
                c.v6_neigh_initial = raw
                c.v6_neigh_rc = neigh_rc
                c.v6_probe_resolves = True  # would mask if probed!
                rc, res, _ = run_fake(c, clock, moves=2, v6=True)
                self.assertEqual(rc, 2, f"{label} must VOID")
                self.assertEqual(c.v6_probe_calls, [], f"{label} must NOT call probe_v6_router")
                self.assertEqual(c.v6_owner_addrs_calls, [(0, ["ge-0-0-1"])])
                pre = res["preflight"]
                self.assertEqual(pre["lan_v6_neigh_initial_raw"], raw)
                self.assertEqual(pre["lan_v6_neigh_initial_rc"], neigh_rc)
                self.assertIn("fe80::bf72:16:2/64", pre["lan_v6_owner_addrs"])
                self.assertNotIn("lan_v6_probe_rc", pre)
                self.assertNotIn("lan_v6_neigh_solicited", pre)

    def test_post_probe_nonzero_neigh_rc_voids(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.v6_neigh_initial = ""
        c.v6_probe_resolves = True
        c.v6_neigh_after_rc = 124
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 2)
        self.assertEqual(c.v6_probe_calls, [("fe80::bf72:16:2", "eth0")])
        self.assertIn("neigh rc=124", res["void"])
        self.assertEqual(res["preflight"]["lan_v6_neigh_after_probe_rc"], 124)
        self.assertNotIn("lan_v6_neigh_solicited", res["preflight"])

    def test_capture_owner_addrs_resilient_to_exception_and_none_owner(self):
        # Raising inside node_v6_addrs must not abort Soak.run() before writing result.json.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.v6_neigh_initial = "fe80::bf72:16:2 dev eth0 FAILED"

        def broken_addrs(node, ifaces):
            raise RuntimeError("incus transport dropped")

        c.node_v6_addrs = broken_addrs
        rc, res, _ = run_fake(c, clock, moves=2, v6=True)
        self.assertEqual(rc, 2)
        self.assertEqual(res["preflight"]["lan_v6_owner_addrs"], "error: incus transport dropped")
        self.assertIn("FAILED", res["void"])

        # owner is None must return "" without calling node_v6_addrs or raising.
        c2 = FakeCluster(clock, {2: 0})
        s = soak.Soak(soak.Config(), c2, now_fn=clock.now, sleep_fn=clock.sleep, log=lambda *_: None)
        s._lan_rg = 2
        info = {"owners": {2: None}}
        self.assertEqual(s._capture_lan_v6_owner_addrs(info, None), "")
        self.assertEqual(c2.v6_owner_addrs_calls, [])
        self.assertNotIn("lan_v6_owner_node", info)


class ManualHoldTeardown18757(unittest.TestCase):
    """#18757: rg-move-soak must reset Manual failover holds on both nodes
    and verify show chassis cluster status on exit."""

    def test_teardown_resets_both_nodes_and_verifies_clean(self):
        clock = FakeClock()
        c = FakeCluster(clock, {0: 0, 1: 0, 2: 0})
        rc, res, logs = run_fake(c, clock, moves=2, rgs="all")
        self.assertEqual(rc, 0, res["moves"])
        reset_cmds = [(n, cmd) for n, cmd in c.commands if "failover reset " in cmd]
        for rg in (0, 1, 2):
            self.assertIn((0, f"request chassis cluster failover reset redundancy-group {rg}"), reset_cmds)
            self.assertIn((1, f"request chassis cluster failover reset redundancy-group {rg}"), reset_cmds)
        # Resets must run AFTER all move/restore commands.
        last_move_idx = max(i for i, (_, cmd) in enumerate(c.commands) if "failover reset " not in cmd)
        first_reset_idx = min(i for i, (_, cmd) in enumerate(c.commands) if "failover reset " in cmd)
        self.assertGreater(first_reset_idx, last_move_idx)
        self.assertIn("cleared and verified Manual=no", res["preflight"]["manual_reset"])
        self.assertFalse(any(c.manual.values()), f"leftover manual holds: {c.manual}")
        self.assertTrue(any("manual_reset: cleared and verified Manual=no" in line for line in logs))

    def test_teardown_resets_even_when_restore_disabled(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=1, restore=False)
        self.assertEqual(rc, 0, res["moves"])
        reset_cmds = [(n, cmd) for n, cmd in c.commands if "failover reset " in cmd]
        self.assertEqual(
            reset_cmds,
            [
                (0, "request chassis cluster failover reset redundancy-group 2"),
                (1, "request chassis cluster failover reset redundancy-group 2"),
            ],
        )
        self.assertIn("cleared and verified Manual=no", res["preflight"]["manual_reset"])
        self.assertFalse(any(c.manual.values()))

    def test_stuck_manual_hold_on_peer_is_reported_never_hidden(self):
        clock = FakeClock()
        c = FakeCluster(clock, {0: 0, 2: 0})
        c.stuck_manual.add((1, 0))
        rc, res, logs = run_fake(c, clock, moves=2, rgs="0,2")
        self.assertEqual(rc, 0, res["moves"])
        msg = res["preflight"]["manual_reset"]
        self.assertIn("WARNING: Manual=yes remains after failover reset", msg)
        self.assertIn("node1 RG0", msg)
        self.assertNotIn("RG2", msg)
        self.assertTrue(any("WARNING: Manual=yes remains" in line and "node1 RG0" in line for line in logs))

    def test_unreadable_status_after_reset_is_reported_fail_closed(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        soak_run = soak.Soak(soak.Config(moves=1, rgs="2", traffic=False, helper_check=False, outdir="/tmp"), c)
        c.status = lambda node: "" if node == 1 else status_text({2: 0}, 0)
        msg = soak_run.reset_manual_holds([2])
        self.assertIn("WARNING: could not verify Manual failover state", msg)
        self.assertIn("node1 RG2", msg)

    def test_stuck_hold_and_unreadable_peer_are_both_reported(self):
        clock = FakeClock()
        c = FakeCluster(clock, {0: 0})
        c.manual[(0, 0)] = True
        c.stuck_manual.add((0, 0))
        soak_run = soak.Soak(soak.Config(moves=1, rgs="0", traffic=False, helper_check=False, outdir="/tmp"), c)
        orig_status = c.status
        c.status = lambda node: "" if node == 1 else orig_status(node)
        msg = soak_run.reset_manual_holds([0])
        self.assertIn("Manual=yes remains after failover reset", msg)
        self.assertIn("node0 RG0", msg)
        self.assertIn("could not verify Manual failover state", msg)
        self.assertIn("node1 RG0", msg)

    def test_transport_exception_on_one_node_still_checks_peer_hold(self):
        clock = FakeClock()
        c = FakeCluster(clock, {0: 0})
        c.manual[(1, 0)] = True
        c.stuck_manual.add((1, 0))
        soak_run = soak.Soak(soak.Config(moves=1, rgs="0", traffic=False, helper_check=False, outdir="/tmp"), c)
        orig_status = c.status

        def flaky_status(node):
            if node == 0:
                raise RuntimeError("incus transport timeout")
            return orig_status(node)

        c.status = flaky_status
        msg = soak_run.reset_manual_holds([0])
        self.assertIn("Manual=yes remains after failover reset", msg)
        self.assertIn("node1 RG0", msg)
        self.assertIn("could not verify Manual failover state", msg)
        self.assertIn("node0 status read failed (incus transport timeout)", msg)


class SlowCliCluster(FakeCluster):
    """Every move CLI takes `cli_extra_s` more fake seconds: moves slower
    than the pre-#19054 traffic estimate (sleep + converge + 4 s per move)."""

    cli_extra_s = 20.0

    def cli(self, node, cmd):
        self.clock_.sleep(self.cli_extra_s)
        return super().cli(node, cmd)


class TrafficCoverage19054(unittest.TestCase):
    """#19054: a move window the traffic generators did not cover is VOID,
    never PASS, COST or FAIL, and the default run length covers moves slower
    than the old estimate."""

    def uncovered(self, res):
        return [m for m in res["moves"]
                if any(not (t.get("ping_covered") and t.get("iperf_covered"))
                       for t in (m.get("traffic") or {}).values())]

    def test_no_uncovered_move_is_scored(self):
        # The traffic is told to run 12 s; the run needs about 3 x 6 s.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=3, traffic_s=12)
        gone = self.uncovered(res)
        self.assertTrue(gone, "the fixture must leave at least one window uncovered")
        for m in gone:
            self.assertEqual(m["verdict"], "VOID", m["reasons"])
            self.assertTrue(any("did not cover the move window" in r and "unscored" in r for r in m["reasons"]),
                            m["reasons"])
            self.assertTrue(any("planned end came before this window closed" in r for r in m["reasons"]),
                            m["reasons"])
        self.assertEqual(rc, 2)
        self.assertEqual(res["summary"]["counts"]["FAIL"], 0, res["summary"])

    def test_moves_slower_than_the_old_estimate_stay_covered(self):
        # 6 moves of ~26 s each: the pre-#19054 run length (6 x 14 + 60 =
        # 144 s) expires before the last window; the new default does not.
        clock = FakeClock()
        c = SlowCliCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=6)
        self.assertEqual(self.uncovered(res), [])
        self.assertEqual(rc, 0, res["summary"])
        self.assertGreaterEqual(res["preflight"]["traffic_s"], 6 * soak.TRAFFIC_S_PER_MOVE_CAP)


class Rg1DualDuringRg2Landing(FakeCluster):
    """Codex's #19055 reproduction: after RG2's move CLI, each node's next
    status read claims RG1 too, so the first sample of RG2's landing poll
    reads RG1 primary on both nodes. RG1 already landed on node1."""

    def cli(self, node, cmd):
        out = super().cli(node, cmd)
        if "redundancy-group 2" in cmd:
            self.rg1_dual_next = {0, 1}
        return out

    def status(self, node):
        if node in getattr(self, "rg1_dual_next", set()):
            self.rg1_dual_next.discard(node)
            with self._status_lock:
                self._apply_time(self.clock_.t)
                view = status_text({**self.owner, 1: node}, node)
            self.clock_.sleep(self.STATUS_READ_S)
            return view
        return super().status(node)


class OtherRgsDuringLandingPoll19055(unittest.TestCase):
    """#19055: with several RGs moved per move, every landing-poll sample
    scores dual-active for every RG the run moves."""

    def test_an_earlier_rgs_dual_active_during_a_later_landing_poll_fails(self):
        clock = FakeClock()
        c = Rg1DualDuringRg2Landing(clock, {1: 0, 2: 0})
        rc, res, _ = run_fake(c, clock, moves=1, rgs="1,2")
        move = res["moves"][0]
        rg1 = [r for r in move["rgs"] if r["rg"] == 1][0]
        self.assertTrue(rg1["dual_active"], rg1)
        self.assertEqual(rg1["dual_samples"], 1)
        self.assertIn("during RG2's landing poll", rg1["dual_detail"])
        self.assertEqual(move["verdict"], "FAIL", move["reasons"])
        self.assertTrue(any(r.startswith("RG1 dual-active") for r in move["reasons"]), move["reasons"])
        self.assertEqual(rc, 1)

    def test_a_clean_two_rg_move_has_no_dual_sample(self):
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0})
        rc, res, _ = run_fake(c, clock, moves=2, rgs="1,2")
        self.assertEqual(rc, 0, res["summary"])
        self.assertEqual(res["summary"]["dual_samples"], 0)

    def test_a_later_rgs_dual_active_seen_early_is_kept(self):
        # RG2 (moved second) claims both primaries during RG1's landing poll:
        # the reading waits for RG2's result.
        class Rg2DualDuringRg1(FakeCluster):
            def cli(self, node, cmd):
                out = super().cli(node, cmd)
                if "redundancy-group 1" in cmd:
                    self.rg2_dual_next = {0, 1}
                return out

            def status(self, node):
                if node in getattr(self, "rg2_dual_next", set()):
                    self.rg2_dual_next.discard(node)
                    with self._status_lock:
                        self._apply_time(self.clock_.t)
                        view = status_text({**self.owner, 2: node}, node)
                    self.clock_.sleep(self.STATUS_READ_S)
                    return view
                return super().status(node)
        clock = FakeClock()
        c = Rg2DualDuringRg1(clock, {1: 0, 2: 0})
        rc, res, _ = run_fake(c, clock, moves=1, rgs="1,2")
        rg2 = [r for r in res["moves"][0]["rgs"] if r["rg"] == 2][0]
        self.assertTrue(rg2["dual_active"], rg2)
        self.assertIn("during RG1's landing poll", rg2["dual_detail"])
        self.assertEqual(rc, 1)


class LateGapCluster(FakeCluster):
    """Codex's #19056 reproduction. The move's traffic has a 1.51 s outage
    (ping and every stream) late in the window, and the controller's wall
    clock steps back 3 s one second after the move CLI returns. The LAN
    host's clock does not step."""

    def cli(self, node, cmd):
        out = super().cli(node, cmd)
        lan_now = self.clock_.t + self.lan_off
        self.events.append((lan_now + 3.4, lan_now + 4.91, "gap"))
        self.step_at = self.clock_.t + 1.0
        return out


class WallClockStep19056(unittest.TestCase):
    """#19056: traffic windows are anchored on the monotonic clock."""

    def run_step(self, step_s):
        clock = FakeClock()
        c = LateGapCluster(clock, {2: 0})

        def wall():
            stepped = getattr(c, "step_at", None) is not None and clock.t >= c.step_at
            return clock.now() - (step_s if stepped else 0.0)
        return run_fake(c, clock, moves=1, now_fn=wall)

    def test_a_backward_wall_step_cannot_hide_a_late_outage(self):
        rc, res, _ = self.run_step(3.0)
        move = res["moves"][0]
        self.assertEqual(move["verdict"], "FAIL", move["reasons"])
        self.assertTrue(any("ping gap" in r for r in move["reasons"]), move["reasons"])
        self.assertTrue(any("aggregate outage" in r for r in move["reasons"]), move["reasons"])
        self.assertEqual(rc, 1)

    def test_control_without_a_step_also_fails(self):
        rc, res, _ = self.run_step(0.0)
        self.assertEqual(res["moves"][0]["verdict"], "FAIL")

    def test_lan_time_maps_the_monotonic_clock_onto_the_lan_clock(self):
        # In production the monotonic clock is nowhere near the wall clock.
        # After the preflight, a monotonic moment must land on the LAN
        # host's clock.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        cfg = soak.Config(rgs="2", traffic=False, helper_check=False)
        s = soak.Soak(cfg, c, now_fn=clock.now, sleep_fn=clock.sleep,
                      log=lambda *_: None, mono_fn=lambda: clock.t + 1000.0)
        why, _ = s.preflight()
        self.assertIsNone(why)
        clock.sleep(2.0)
        self.assertAlmostEqual(s.lan_time(s.now()), clock.t + c.lan_off, places=2)

    def test_a_wall_step_during_the_preflight_offset_cannot_hide_an_outage(self):
        # Codex's #19056 review finding 3: the controller wall clock steps
        # back 3 s right after the first LAN-clock sample, and the later
        # samples are slower, so the first (pre-step) sample stays the
        # minimum-RTT one. The late outage must FAIL either way.
        class PreflightStep(LateGapCluster):
            lan_reads = 0
            step = 0.0
            stepped = False

            def clock(self, ref):
                if ref == self.lan:
                    self.lan_reads += 1
                    if self.lan_reads > 1:
                        self.clock_.sleep(0.02)
                return super().clock(ref)

        for jump in (0.0, -3.0):
            with self.subTest(jump=jump):
                clock = FakeClock()
                c = PreflightStep(clock, {2: 0})

                def wall():
                    result = clock.now() + c.step
                    if c.lan_reads == 1 and not c.stepped:
                        c.stepped = True
                        c.step = jump
                    return result
                rc, res, _ = run_fake(c, clock, moves=1, now_fn=wall, restore=False)
                self.assertEqual(res["moves"][0]["verdict"], "FAIL", res["moves"][0]["reasons"])


class SlowHelperCluster(FakeCluster):
    """Each helper read takes 1 fake second, so at SOAK_SLEEP=2 the landing
    poll plus the helper reads use up the whole post-landing window
    (#19061)."""

    def helper(self, node):
        self.clock_.sleep(1.0)
        return super().helper(node)


class ZeroSampleWindow19061(unittest.TestCase):
    """#19061: every post-landing window takes at least one sample, so the
    next move's precondition is never an older move's reading."""

    def test_a_used_up_window_still_samples_and_the_next_move_is_not_void(self):
        clock = FakeClock()
        c = SlowHelperCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=4, sleep_s=2.0)
        self.assertEqual(res["summary"]["counts"]["VOID"], 0, [m["reasons"] for m in res["moves"]])
        for m in res["moves"]:
            r = m["rgs"][0]
            self.assertGreaterEqual(r["window_samples"], 1, m)
            self.assertTrue(r["window_extended"], m)  # the fixture uses the window up every time
            self.assertEqual(r["pre_owner"], 1 - r["target"], m)
        self.assertEqual(rc, 0, res["summary"])

    def test_a_normal_window_samples_several_times_without_extension(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=2)
        for m in res["moves"]:
            self.assertGreater(m["rgs"][0]["window_samples"], 1)
            self.assertFalse(m["rgs"][0]["window_extended"])


class LastMoveLateStall(FakeCluster):
    """G1's #19062 shape: on the LAST move, stream 7 stalls from 1.5 s after
    the CLI returns until 6.0 s after it: a 4.5 s stall that recovers, as
    the same stream did on every other move."""

    last_move = 1

    def cli(self, node, cmd):
        out = super().cli(node, cmd)
        if self.moves_seen == self.last_move:
            lan_now = self.clock_.t + self.lan_off
            self.events.append((lan_now + 1.5, lan_now + 6.0, "stall"))
        return out


class FinalMoveTail19062(unittest.TestCase):
    """#19062: the traffic runs past the last window long enough for a stall
    there to show its recovery. A stall the traffic stop cuts before the
    COST cap is VOID, never 'never recovered'."""

    def test_a_recovering_stall_in_the_last_window_is_a_cost_not_a_fail(self):
        clock = FakeClock()
        c = LastMoveLateStall(clock, {2: 0})
        c.last_move = 2
        rc, res, _ = run_fake(c, clock, moves=2, sleep_s=2.0)
        last = res["moves"][-1]
        self.assertEqual(last["verdict"], "COST", last["reasons"])
        self.assertTrue(any("stream 7 stalled" in r and "recovered" in r for r in last["reasons"]), last["reasons"])
        self.assertEqual(last["traffic"]["v4"]["died_streams"], [])
        self.assertEqual(rc, 0, res["summary"])

    def test_a_stall_cut_by_the_traffic_stop_before_the_cap_is_void(self):
        # The traffic run is told to end about 1.7 s after the last window,
        # while stream 7 is 2.4 s into its stall: covered, but cut.
        clock = FakeClock()
        c = LastMoveLateStall(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=1, sleep_s=2.0, traffic_s=8)
        last = res["moves"][-1]
        v4 = last["traffic"]["v4"]
        self.assertTrue(v4["iperf_covered"] and v4["ping_covered"], v4)  # the fixture's precondition
        self.assertEqual(v4["cut_streams"], [7], v4)
        self.assertEqual(v4["died_streams"], [], v4)
        self.assertEqual(last["verdict"], "VOID", last["reasons"])
        self.assertTrue(any("recovery was not observable" in r for r in last["reasons"]), last["reasons"])
        self.assertEqual(rc, 2)

    def test_a_stall_that_outlasts_the_cap_still_fails(self):
        # Stream 7 stalls from 1.5 s after the last CLI and never comes back.
        class NeverRecovers(FakeCluster):
            def cli(self, node, cmd):
                out = super().cli(node, cmd)
                lan_now = self.clock_.t + self.lan_off
                self.events.append((lan_now + 1.5, float("inf"), "stall"))
                return out
        clock = FakeClock()
        c = NeverRecovers(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=1, sleep_s=2.0)
        last = res["moves"][-1]
        self.assertEqual(last["traffic"]["v4"]["died_streams"], [7])
        self.assertEqual(last["verdict"], "FAIL", last["reasons"])
        self.assertTrue(any("never recovered" in r for r in last["reasons"]), last["reasons"])


class Blackhole(FakeCluster):
    """Codex's #19054 review finding 2: 0.3 s after the move CLI returns,
    the dataplane stops delivering ping and TCP for good, and the UDP probe
    loses its replies. The generators keep running."""

    def cli(self, node, cmd):
        out = super().cli(node, cmd)
        self.events.append((self.clock_.t + self.lan_off + 0.3, float("inf"), "gap"))
        return out


class GeneratorLifetime19054(unittest.TestCase):
    """#19054 review: coverage is the generators' lifetime through the
    window END (from their own output, not from what the traffic
    delivered)."""

    def test_a_generator_that_ends_before_the_window_closes_does_not_cover_it(self):
        # Codex finding 1: traffic_s=9 ends both generators about 0.4 s
        # before the only window closes. Judged against the fake's actual
        # generator end, not against the coverage flags under test.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=1, traffic_s=9, restore=False)
        m = res["moves"][0]
        gen_end_lan = c.gen_end[("iperf", "v4")] + c.lan_off
        self.assertLess(gen_end_lan, m["t_next_lan"])  # the fixture's premise
        self.assertNotIn(m["verdict"], ("PASS", "COST"), m["reasons"])
        self.assertFalse(m["traffic"]["v4"]["ping_covered"] and m["traffic"]["v4"]["iperf_covered"])
        self.assertTrue(any("did not cover the move window" in r for r in m["reasons"]), m["reasons"])
        # It ended at its plan: the harness's end, so VOID (R16).
        self.assertEqual(m["verdict"], "VOID", m["reasons"])
        self.assertTrue(any("planned end" in r for r in m["reasons"]), m["reasons"])

    def test_a_blackhole_with_live_generators_fails(self):
        # Codex finding 2: live generators, nothing delivered. That is a
        # dataplane failure, not "the generator stopped".
        clock = FakeClock()
        c = Blackhole(clock, {2: 0}, faults={1: "udp-lost"})
        rc, res, _ = run_fake(c, clock, moves=1, restore=False)
        m = res["moves"][0]
        v4 = m["traffic"]["v4"]
        self.assertTrue(v4["ping_covered"] and v4["iperf_covered"], v4)
        self.assertEqual(m["verdict"], "FAIL", m["reasons"])
        why = " | ".join(m["reasons"])
        self.assertIn("ping gap", why)
        self.assertIn("aggregate outage", why)
        self.assertIn("never recovered", why)
        self.assertIn("UDP probe LOST", why)
        self.assertEqual(rc, 1)


class VoidNeverOverridesFail19062(unittest.TestCase):
    """#19062 review: VOID means "cannot judge". Any evidence that proves a
    FAIL, on any stream or probe, gives FAIL whatever VOID reasons the move
    also has."""

    B = soak.Budget()

    def test_a_cut_stall_does_not_suppress_another_streams_proven_failure(self):
        # Codex finding 4: window [0, 18), traffic through 20 s. Stream 5 is
        # stalled from 1 s on (19 s, past the cap), stream 7 from 15 s on
        # (cut at 5 s), stream 9 and ping healthy throughout.
        ivs = []
        for i in range(200):
            ts = i / 10
            streams = {5: 0.0 if ts >= 1 else 2e9, 7: 0.0 if ts >= 15 else 2e9, 9: 2e9}
            ivs.append((ts, ts + 0.1, streams, sum(streams.values())))
        replies = [(i / 100, i) for i in range(2001)]
        stalls, agg = soak.stream_stalls(ivs, self.B.low_bps)
        facts = soak.traffic_for_window(0, 18, soak.ping_gaps(replies), replies, stalls, agg, ivs, self.B)
        self.assertTrue(facts["ping_covered"] and facts["iperf_covered"])
        self.assertEqual((facts["died_streams"], facts["cut_streams"]), ([5], [7]))
        verdict, why = soak.move_verdict(rec([rgres()], facts), self.B, True)
        self.assertEqual(verdict, soak.FAIL, why)
        self.assertTrue(any("[5]" in w and "never recovered" in w for w in why), why)
        self.assertTrue(any(w.startswith("VOID evidence:") and "[7]" in w for w in why), why)

    def test_any_fail_evidence_beats_any_void_reason(self):
        # Property: every pairing of one FAIL evidence with one VOID reason
        # is a FAIL.
        fails = {
            "died stream": lambda r, t: t.update(died_streams=[7], worst_stall_ms=12000.0, worst_stall_stream=7),
            "closed ping gap": lambda r, t: t.update(ping_max_gap_ms=1500.0),
            "aggregate outage": lambda r, t: t.update(agg_worst_ms=1500.0),
            "several streams stalled": lambda r, t: t.update(stalled_streams=[5, 9], worst_stall_ms=3000.0),
            "dual-active": lambda r, t: setattr(r, "dual_active", True),
            "CLI error": lambda r, t: setattr(r, "cli_class", soak.CLI_ERROR),
            "did not land": lambda r, t: setattr(r, "landed_s", None),
            "UDP LOST": "LOST",
        }
        voids = {
            "ping uncovered": lambda r, t, m: t.update(ping_covered=False, ping_uncovered_by="harness"),
            "iperf uncovered": lambda r, t, m: t.update(iperf_covered=False, iperf_uncovered_by="harness"),
            "cut stream": lambda r, t, m: t.update(cut_streams=[9]),
            "UDP VOID": "VOID",
            "fallback": lambda r, t, m: setattr(r, "cli_class", soak.CLI_FALLBACK),
        }
        for fname, fail in fails.items():
            for vname, void in voids.items():
                if fname == "CLI error" and vname == "fallback":
                    continue  # one CLI reply cannot be both
                if fname == "UDP LOST" and vname == "UDP VOID":
                    continue  # one probe verdict cannot be both
                with self.subTest(fail=fname, void=vname):
                    r = rgres()
                    t = dict(GOOD_TRAFFIC)
                    m = rec([r], t)
                    status = None
                    if callable(fail):
                        fail(r, t)
                    else:
                        status = fail
                    if callable(void):
                        void(r, t, m)
                    else:
                        status = void
                    if status:
                        m.udp_probe = {"status": status, "detail": f"UDP probe {status}: test", "metrics": {}}
                    verdict, why = soak.move_verdict(m, self.B, True)
                    self.assertEqual(verdict, soak.FAIL, why)

    def test_follow_counters_are_not_judged_without_traffic(self):
        # An uncovered window carried no generated traffic, so RETH-member
        # counters that did not move are not evidence: VOID, not FAIL.
        r = rgres()
        r.follow_expected = True
        r.member_delta = {0: 0, 1: 0}
        verdict, why = soak.move_verdict(rec([r], dict(GOOD_TRAFFIC, iperf_covered=False,
                                                     iperf_uncovered_by="harness")), self.B, True)
        self.assertEqual(verdict, soak.VOID, why)
        # Control: with the traffic covering the window, the same counters FAIL.
        verdict, why = soak.move_verdict(rec([r], dict(GOOD_TRAFFIC)), self.B, True)
        self.assertEqual(verdict, soak.FAIL, why)

    def test_void_reasons_alone_stay_void(self):
        for name, change in (("ping uncovered", {"ping_covered": False, "ping_uncovered_by": "harness"}),
                             ("cut stream", {"cut_streams": [9]})):
            with self.subTest(void=name):
                verdict, why = soak.move_verdict(rec([rgres()], dict(GOOD_TRAFFIC, **change)), self.B, True)
                self.assertEqual(verdict, soak.VOID, why)


class BlackholeAfter(FakeCluster):
    """R16's #19054 probe: from the 3rd move CLI on, ping gets no replies
    and every iperf3 stream carries 0 bit/s. Both generators keep running."""

    def cli(self, node, cmd):
        out = super().cli(node, cmd)
        if self.moves_seen == 3:
            self.events.append((self.clock_.t + self.lan_off, float("inf"), "gap"))
        return out


class GeneratorsStopAt(FakeCluster):
    """At move `at`, the listed generators exit `delay` s after its CLI
    returns: iperf3 with a connection reset (the product killed it) or, with
    `watchdog`, by the soak's LAN-host watchdog, which records which
    generators were alive at its instant and SIGINTs them (iperf3 reports
    the SIGINT, as iperf3 3.22 does). `watchdog` picks the marker the soak
    then reads: "valid", "timeout" (the read timed out), "stale" (an
    instant outside this run), or "foreign" (another run's token).
    `blackhole_at`: from that move's CLI on, nothing is answered.
    `stall_at`: (move, s) stream 7 carries nothing from s after that
    move's CLI on."""

    def __init__(self, clock, owner, at, kinds, watchdog=None, delay=0.3, blackhole_at=None,
                 blackhole_delay=0.0, stall_at=None, **kw):
        super().__init__(clock, owner, **kw)
        self.stop_at, self.stop_kinds, self.by_watchdog = at, kinds, watchdog
        self.delay, self.blackhole_at, self.blackhole_delay, self.stall_at = (
            delay, blackhole_at, blackhole_delay, stall_at)

    def cli(self, node, cmd):
        out = super().cli(node, cmd)
        if self.moves_seen == self.blackhole_at:
            self.events.append((self.clock_.t + self.blackhole_delay + self.lan_off, float("inf"), "gap"))
        if self.stall_at and self.moves_seen == self.stall_at[0]:
            self.events.append((self.clock_.t + self.stall_at[1] + self.lan_off, float("inf"), "stall"))
        if self.moves_seen == self.stop_at and self.gen_start is not None:
            t = self.clock_.t + self.delay
            if self.by_watchdog:
                # The soak before the round-2/3 folds had a guard and no
                # token or alive list; give it the marker it read, so these
                # cells run on it for RED.
                guard = getattr(soak, "WATCHDOG_GUARD_S", 0.0)
                at = t - guard + self.lan_off
                names = "".join(f" {k}{f}" for k, f in self.stop_kinds)
                tail = f" {self.watchdog_token}{names}" if hasattr(soak, "generator_stop_script") else ""
                self.watchdog_rc, self.watchdog_marker = {
                    "valid": (0, f"{at:.6f} 301{tail}"),
                    "timeout": (124, "error: incus exec fake:lan timed out"),
                    "stale": (0, f"0 301{tail}"),
                    "foreign": (0, f"{at:.6f} 301 0123456789ab{names}"),
                    "absent": (0, ""),
                }[self.by_watchdog]
                self.sigint(self.stop_kinds, t)
            else:
                for kind, fam in self.stop_kinds:
                    self.gen_end[(kind, fam)] = t
                    self.killed.add((kind, fam))
                    if kind == "iperf":
                        self._iperf_event(fam, t, "error",
                                          "error - unable to receive results: Connection reset by peer")
        return out


class HarnessOnlyVoid19054(unittest.TestCase):
    """#19054 review (R16): VOID only when the harness could not observe.
    Traffic that stopped answering, or a generator that stopped by itself,
    is evidence; status-derived failures FAIL whatever the traffic did."""

    B = soak.Budget()

    def test_a_blackhole_from_move_3_fails_every_move_after_it(self):
        clock = FakeClock()
        c = BlackholeAfter(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=5)
        self.assertEqual(verdicts(res), ["PASS", "PASS", "FAIL", "FAIL", "FAIL"],
                         [m["reasons"] for m in res["moves"]])
        for m in res["moves"][2:]:
            v4 = m["traffic"]["v4"]
            self.assertTrue(v4["ping_covered"] and v4["iperf_covered"], v4)
        self.assertEqual(rc, 1)

    def test_a_stream_the_product_killed_fails_its_move(self):
        # R16 round 2, F1: the move it stopped in FAILs; the later moves had
        # no iperf3 at all, so they are VOID, naming that move.
        clock = FakeClock()
        c = GeneratorsStopAt(clock, {2: 0}, at=2, kinds=[("iperf", "v4")])
        rc, res, _ = run_fake(c, clock, moves=5)
        self.assertEqual(verdicts(res), ["PASS", "FAIL", "VOID", "VOID", "VOID"],
                         [m["reasons"] for m in res["moves"]])
        why = " | ".join(res["moves"][1]["reasons"])
        self.assertIn("iperf3 did not cover the move window", why)
        self.assertIn("Connection reset by peer", why)
        for m in res["moves"][2:]:
            self.assertTrue(any("stopped by itself in move 2, which scored FAIL" in r for r in m["reasons"]),
                            m["reasons"])
        self.assertEqual(rc, 1)

    def test_traffic_the_watchdog_stopped_is_void(self):
        # The twin of the cell above: the same exits, stopped by the soak's
        # own watchdog (its valid marker is the only difference).
        kinds = [("iperf", "v4"), ("ping", "v4")]
        clock = FakeClock()
        c = GeneratorsStopAt(clock, {2: 0}, at=2, kinds=kinds, watchdog="valid")
        rc, res, logs = run_fake(c, clock, moves=3)
        self.assertEqual(verdicts(res), ["PASS", "VOID", "VOID"], [m["reasons"] for m in res["moves"]])
        self.assertTrue(all(any("watchdog stopped the traffic" in r for r in m["reasons"])
                            for m in res["moves"][1:]), [m["reasons"] for m in res["moves"]])
        self.assertTrue(any("traffic watchdog stopped the generators" in l for l in logs))
        self.assertEqual(rc, 2)

    def test_an_unusable_watchdog_marker_never_voids_a_death(self):
        # Codex round 2, P1 3: a marker read that timed out, a stale marker,
        # or no marker at all: the same exits are generators that stopped by
        # themselves, so the move they stopped in FAILs.
        kinds = [("iperf", "v4"), ("ping", "v4")]
        for marker in ("timeout", "stale", "foreign", None):
            with self.subTest(marker=marker):
                clock = FakeClock()
                c = GeneratorsStopAt(clock, {2: 0}, at=2, kinds=kinds, watchdog=marker)
                rc, res, logs = run_fake(c, clock, moves=3)
                self.assertEqual(verdicts(res), ["PASS", "FAIL", "VOID"], [m["reasons"] for m in res["moves"]])
                if marker:
                    self.assertTrue(any("watchdog's marker is unusable" in l for l in logs), logs)
                self.assertEqual(rc, 1)

    def test_a_blackholed_ping_the_watchdog_stopped_still_fails_on_its_gap(self):
        # Blackhole from move 2; the watchdog stops everything 3 s into
        # move 3. With -O the ping's own lines show it alive, unanswered,
        # up to the watchdog's instant, so move 3 is harness-ended AND
        # FAILs on the ping gap that -O proved before the stop. (Without
        # -O, ping would look dead since move 2 and move 3 would be VOID.)
        clock = FakeClock()
        c = GeneratorsStopAt(clock, {2: 0}, at=3, kinds=[("iperf", "v4"), ("ping", "v4")],
                             watchdog="valid", delay=3.0, blackhole_at=2)
        rc, res, _ = run_fake(c, clock, moves=3, restore=False)
        m2, m3 = res["moves"][1], res["moves"][2]
        self.assertEqual(m2["verdict"], "FAIL", m2["reasons"])
        self.assertEqual(m3["traffic"]["v4"].get("ping_uncovered_by"), "harness", m3["traffic"]["v4"])
        self.assertEqual(m3["verdict"], "FAIL", m3["reasons"])
        self.assertTrue(any(r.startswith("v4 ping gap") for r in m3["reasons"]), m3["reasons"])

    def test_a_death_in_the_final_tail_fails_the_last_move(self):
        # R16 round 3, F1: after the last window the traffic runs on for the
        # COST cap plus 2 s. iperf3 reset there, 8 s after move 3's CLI: the
        # last move FAILs. With a stall from 1 s after that CLI, the same.
        for stall_at in (None, (3, 1.0)):
            with self.subTest(stall=stall_at):
                clock = FakeClock()
                c = GeneratorsStopAt(clock, {2: 0}, at=3, kinds=[("iperf", "v4")], delay=8.0, stall_at=stall_at)
                rc, res, _ = run_fake(c, clock, moves=3, restore=False)
                self.assertEqual(verdicts(res), ["PASS", "PASS", "FAIL"], [m["reasons"] for m in res["moves"]])
                self.assertTrue(any("final tail" in r and "Connection reset by peer" in r
                                    for r in res["moves"][2]["reasons"]), res["moves"][2]["reasons"])
                self.assertEqual(rc, 1)

    def test_a_stall_cut_by_a_death_is_not_a_cut_stall(self):
        # R16 round 3, F1: stream 7 stalls from 1 s after move 2's CLI and
        # iperf3 is reset 0.3 s after move 3's. The data ended because iperf3
        # stopped by itself, so move 2's stall never recovered (FAIL), not
        # "cut by the traffic stop" (VOID).
        clock = FakeClock()
        c = GeneratorsStopAt(clock, {2: 0}, at=3, kinds=[("iperf", "v4")], stall_at=(2, 1.0))
        rc, res, _ = run_fake(c, clock, moves=4, restore=False)
        self.assertEqual(verdicts(res), ["PASS", "FAIL", "FAIL", "VOID"], [m["reasons"] for m in res["moves"]])
        self.assertEqual(res["moves"][1]["traffic"]["v4"]["died_streams"], [7], res["moves"][1]["traffic"]["v4"])
        # Control: the harness's own stop cutting the same stall is VOID.
        clock = FakeClock()
        c = GeneratorsStopAt(clock, {2: 0}, at=3, kinds=[("iperf", "v4"), ("ping", "v4")], watchdog="valid",
                             stall_at=(2, 1.0))
        rc, res, _ = run_fake(c, clock, moves=4, restore=False)
        self.assertEqual(verdicts(res), ["PASS", "VOID", "VOID", "VOID"], [m["reasons"] for m in res["moves"]])

    def test_the_fake_generators_start_late(self):
        # Codex round 3, N2: the fake's generators start GEN_START_DELAY_S
        # after their launch, output and -t/-w alike.
        clock = FakeClock()
        clock.t = 100.0
        c = FakeCluster(clock, {2: 0}, lan_off=0.0)
        with tempfile.TemporaryDirectory() as d:
            c.popen_lan("exec ping -4 -D -O -i 0.01 -W 1 -w 10 x", os.path.join(d, "ping.log"))
            c.popen_lan("sh -c 'exec iperf3 -4 -c x -p 5211 -P 8 -t 10 -i 0.1' | python3", os.path.join(d, "iperf.jsonl"))
            clock.sleep(0.11)
            for name in ("ping.log", "iperf.jsonl"):
                with open(os.path.join(d, name)) as f:
                    self.assertEqual(f.read(), "", name)
            clock.sleep(0.19)  # 100.30
            with open(os.path.join(d, "ping.log")) as f:
                self.assertEqual(soak.parse_ping(f.read())[0][0], 100.16)
            with open(os.path.join(d, "iperf.jsonl")) as f:
                text = f.read()
            self.assertAlmostEqual(soak.iperf_generator_anchor(text), 100.14, places=3)
            intervals, _, _ = soak.parse_iperf_stream(text)
            self.assertAlmostEqual(intervals[0][1], 100.24, places=3)  # true 100.25, a lower bound
            self.assertEqual(c.planned_end[("iperf", "v4")], 110.15)

    def test_ping_outlives_iperf3s_planned_end(self):
        # traffic_s=12 under 3 moves: iperf3 ends by plan in move 2 or 3,
        # and ping, whose -w runs PING_DEADLINE_EXTRA_S longer, still
        # covers every window.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=3, traffic_s=12)
        self.assertTrue(any(not m["traffic"]["v4"]["iperf_covered"] for m in res["moves"]))
        self.assertTrue(all(m["traffic"]["v4"]["ping_covered"] for m in res["moves"]),
                        [m["traffic"]["v4"] for m in res["moves"]])

    def test_status_failures_fail_with_uncovered_traffic(self):
        # R16 F2: these are judged from status, CLI and helper reads, not
        # traffic; a window the harness left unobserved must not demote them.
        harness_gone = dict(GOOD_TRAFFIC, iperf_covered=False, iperf_uncovered_by="harness",
                            ping_covered=False, ping_uncovered_by="harness")
        late = rgres(landed=0.7 + self.B.converge_s + 1.0)
        reverted = rgres()
        reverted.reverted = "node0 primary 1.2 s after landing"
        for name, r in (("dual-active", rgres(dual=True)), ("did not land", rgres(landed=None)),
                        ("landed past the bound", late), ("reverted", reverted),
                        ("CLI error", rgres(cli=soak.CLI_ERROR)),
                        ("helper disagrees", rgres(helper={1: False, 0: True}))):
            with self.subTest(status=name):
                verdict, why = soak.move_verdict(rec([r], dict(harness_gone)), self.B, True)
                self.assertEqual(verdict, soak.FAIL, why)
                self.assertTrue(any(w.startswith("VOID evidence:") and "did not cover" in w for w in why), why)

    def test_ping_replies_are_not_ping_liveness(self):
        # R16 round 2, F3: a line captured from a real unanswered
        # `ping -4 -D -O` on udp:xpf-testrunner2 (iputils 20250605).
        captured = "[1794292908.739579] no answer yet for icmp_seq=1\n"
        self.assertEqual(soak.parse_ping(captured), [])
        self.assertEqual(soak.ping_last_seen(captured), 1794292908.739579)
        text = ("[100.000000] 64 bytes from x: icmp_seq=1 ttl=63 time=0.1 ms\n"
                "[100.010000] no answer yet for icmp_seq=2\n"
                "[100.015000] From 10.0.61.1 icmp_seq=3 Destination Host Unreachable\n"
                "[100.020000] no answer yet for icmp_seq=3\n")
        self.assertEqual(soak.parse_ping(text), [(100.0, 1)])
        self.assertEqual(soak.ping_last_seen(text), 100.02)


def ping_text(replies_to, silent_to=None, start=0.0):
    """`ping -D -O` output: replies every 10 ms from `start` through
    `replies_to`, then "no answer yet" lines through `silent_to`."""
    lines, seq = [], 0
    while round(start + seq * 0.01, 6) <= replies_to:
        lines.append(f"[{start + seq * 0.01:.6f}] 64 bytes from x: icmp_seq={seq} ttl=63 time=0.1 ms")
        seq += 1
    while silent_to is not None and round(start + seq * 0.01, 6) <= silent_to:
        lines.append(f"[{start + seq * 0.01:.6f}] no answer yet for icmp_seq={seq}")
        seq += 1
    return "\n".join(lines) + "\n"


RESET = "error - unable to receive results: Connection reset by peer"
SIGINT = "interrupt - the client has terminated by signal Interrupt(2)"  # iperf3 3.22


def reader_stamp(at, step_at=None, step=0.0):
    """The LAN reader's stamp for a line it read at `at`: wall@mono:mono.
    From `step_at` on, its wall clock has stepped by `step`."""
    wall = at + (step if step_at is not None and at >= step_at else 0.0)
    if not hasattr(soak, "parse_arrival"):
        return f"{wall:.6f}"  # the reader before the D1 correction (for RED)
    return f"{wall:.6f}@{at:.6f}:{at:.6f}"


def iperf_text(until, error_at=None, error=RESET, start=0.0, reader_delay=0.002, end_at=None,
               connect=None, stall=None, step_at=None, step=0.0, mono=True):
    """`iperf3 --json-stream` output as the LAN reader stamps it, every line
    arriving `reader_delay` after iperf3 wrote it: the start event (iperf3's
    own connect stamp, `connect`, default `start`), healthy 100 ms intervals
    from the epoch `start`, ending start+0.1 .. `until`, an error event at
    `error_at`, and an end event at `end_at`. `stall`: (stream, from, to)
    carries nothing in relative time [from, to). The reader's wall clock
    steps by `step` for lines read from `step_at` on; `mono=False` drops
    its monotonic stamps."""
    connect = start if connect is None else connect

    def stamp(at):
        return reader_stamp(at, step_at, step) if mono else f"{at:.6f}"
    lines = [f"{stamp(connect + reader_delay)} " + json.dumps({"event": "start", "data": {"timestamp": {
        "timesecs": int(connect), "timemillisecs": int(round(connect * 1000))}}})]
    i = 0
    while round(start + (i + 1) * 0.1, 6) <= until:
        st = [{"socket": s, "start": i * 0.1, "end": (i + 1) * 0.1,
               "bits_per_second": 0.0 if stall and s == stall[0] and stall[1] <= round(i * 0.1, 6) < stall[2]
               else 2e9} for s in (5, 7, 9)]
        ev = {"event": "interval", "data": {"streams": st, "sum": {
            "start": i * 0.1, "end": (i + 1) * 0.1, "bits_per_second": sum(x["bits_per_second"] for x in st),
            "omitted": False}}}
        lines.append(f"{stamp(start + (i + 1) * 0.1 + reader_delay)} {json.dumps(ev)}")
        i += 1
    if error_at is not None:
        lines.append(f"{stamp(error_at + reader_delay)} " + json.dumps({"event": "error", "data": error}))
    if end_at is not None:
        lines.append(f"{stamp(end_at + reader_delay)} " + json.dumps({"event": "end", "data": {}}))
    return "\n".join(lines) + "\n"


def stopped_iperf(until, **kw):
    """iperf3 healthy through `until`, where the harness's SIGINT stopped it."""
    return iperf_text(until, error_at=until, error=SIGINT, end_at=until, **kw)


BOTH = ("pingv4", "iperfv4")


class HarnessInstants19054(unittest.TestCase):
    """#19054 review, rounds 2-3 (Codex P1s, R16 F1/F2): who ended a
    generator comes from what the generators and the harness record, with
    no time tolerance and no reader clock. Each case is a reviewer's
    fixture, scored by the soak's own Soak.finish() from LAN-host logs
    written for it, beside its twin."""

    B = soak.Budget()

    def score(self, windows, ping, iperf, planned_end=720.0, watchdog=None, stop=None, pres=None):
        with tempfile.TemporaryDirectory() as d:
            cfg = soak.Config(moves=len(windows), rgs="2", traffic=True, outdir=d, run_id="u", budget=self.B,
                              target4="172.16.80.200", target6="")
            s = soak.Soak(cfg, None, log=lambda *_: None)
            s.traffic_end_lan = planned_end
            if watchdog is not None:
                s.watchdog_fired_at, s.watchdog_alive = watchdog[0], frozenset(watchdog[1])
            if stop is not None:
                s.soak_stop = (stop[0], frozenset(stop[1]))
            for kind, text in (("ping", ping), ("iperf", iperf)):
                with open(s._path(kind, "v4"), "w") as f:
                    f.write(text)
            moves = []
            for n, (t0, t1) in enumerate(windows, 1):
                m = rec([rgres(pre=(pres or {}).get(n, 0))])
                m.index, m.traffic, m.t_issue_lan, m.t_next_lan = n, None, t0, t1
                moves.append(m)
            s.finish(moves, {"traffic_s": 720}, [])
        return [(m.verdict, m.reasons, m.traffic["v4"]) for m in moves]

    def verdict(self, ping, iperf, **kw):
        v, why, facts = self.score([(0.0, 10.0)], ping, iperf, **kw)[0]
        return (v, why), facts

    def test_a_reset_just_before_the_window_end_fails(self):
        # Codex 1: window [0,10), healthy intervals through 9.900, reset at
        # 9.910. Coverage never extends past 9.900.
        (v, why), f = self.verdict(ping_text(10.5), iperf_text(9.9, error_at=9.91), stop=(10.5, ["pingv4"]))
        self.assertFalse(f["iperf_covered"], f)
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("Connection reset by peer" in w for w in why), why)
        # Twin: the same stream healthy through 10.5 passes.
        (v, why), _ = self.verdict(ping_text(10.5), stopped_iperf(10.5), stop=(10.5, BOTH))
        self.assertEqual(v, soak.PASS, why)

    def test_a_delayed_reader_cannot_stretch_a_dead_stream(self):
        # Codex round 3, N1: every line reaches the reader 0.150 s late; the
        # true reset is at 9.910 (read at 10.060). iperf3's own clock puts
        # its last interval at 9.900: the window it died in FAILs.
        (v, why), f = self.verdict(ping_text(10.5), iperf_text(9.9, error_at=9.91, reader_delay=0.15),
                                   stop=(10.5, ["pingv4"]))
        self.assertFalse(f["iperf_covered"], f)
        self.assertEqual(v, soak.FAIL, why)
        self.assertFalse(any("final tail" in w for w in why), why)  # charged to its window, not the tail
        # Over two windows, the move it died in FAILs and the next is VOID.
        # Reader time would have passed move 1 and FAILed move 2.
        got = self.score([(0.0, 10.0), (10.0, 20.0)], ping_text(20.5),
                         iperf_text(9.9, error_at=9.91, reader_delay=0.15), stop=(20.5, ["pingv4"]))
        self.assertEqual([g[0] for g in got], [soak.FAIL, soak.VOID], [g[1] for g in got])
        # Healthy twin, read just as late: both windows PASS.
        got = self.score([(0.0, 10.0), (10.0, 20.0)], ping_text(20.5), stopped_iperf(20.5, reader_delay=0.15),
                         stop=(20.5, BOTH))
        self.assertEqual([g[0] for g in got], [soak.PASS, soak.PASS], [g[1] for g in got])

    def test_a_stall_is_charged_wherever_iperf3s_epoch_puts_it(self):
        # Codex final review, D1: iperf3 connected at 100.000 but its
        # intervals count from 100.600. Stream 7 carries nothing for
        # relative [4.5, 14.6): really [105.1, 115.2), 10.1 s inside the
        # move [105, 125), past the 10 s COST cap. On the connect stamp
        # alone it starts at 104.5, in no window, and the move PASSed. The
        # arrivals bound the epoch at 100.602, so the stall is charged here.
        iperf = iperf_text(137.0, start=100.6, connect=100.0, stall=(7, 4.5, 14.6), error_at=137.0, error=SIGINT,
                           end_at=137.0)
        got = self.score([(105.0, 125.0)], ping_text(137.0, start=100.0), iperf, stop=(137.0, BOTH))
        v, why, f = got[0]
        self.assertTrue(f["iperf_covered"], f)  # coverage stays on the lower bound
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("stream 7 stalled 10100 ms" in w for w in why), why)
        self.assertAlmostEqual(soak.iperf_epoch_slack(iperf), 0.602, places=3)
        # Healthy twin: the same clocks with no stall PASS.
        got = self.score([(105.0, 125.0)], ping_text(137.0, start=100.0),
                         iperf_text(137.0, start=100.6, connect=100.0, error_at=137.0, error=SIGINT, end_at=137.0),
                         stop=(137.0, BOTH))
        self.assertEqual(got[0][0], soak.PASS, got[0][1])

    def test_a_reader_clock_step_voids_the_stall_timing(self):
        # Codex D1 correction: the reader's wall clock steps back 0.200 s
        # just before it reads the last interval (rel 36.4, emitted at
        # 137.000; stamped 136.802). min(arrival - end) falls to 100.402 and
        # the slack to 0.402, so the 10.1 s stall at 104.5 left the window
        # [105,125) and the move PASSed. The monotonic stamps show the step:
        # the timing is not certifiable, so the move is VOID.
        def run(step):
            iperf = iperf_text(137.0, start=100.6, connect=100.0, stall=(7, 4.5, 14.6), error_at=137.05,
                               error=SIGINT, end_at=137.05, step_at=137.0, step=step)
            return self.score([(105.0, 125.0)], ping_text(137.0, start=100.0), iperf, stop=(137.1, BOTH))[0]
        v, why, f = run(-0.2)
        self.assertEqual(v, soak.VOID, why)
        self.assertTrue(any("reader clock stepped; timing not certifiable" in w for w in why), why)
        # No-step twin: the stall is placed, and the move FAILs.
        v, why, _ = run(0.0)
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("stream 7 stalled 10100 ms" in w for w in why), why)
        # A reader with no monotonic stamps cannot be checked: VOID too.
        iperf = iperf_text(137.0, start=100.6, connect=100.0, error_at=137.05, error=SIGINT, end_at=137.05,
                           mono=False)
        v, why, _ = self.score([(105.0, 125.0)], ping_text(137.0, start=100.0), iperf, stop=(137.1, BOTH))[0]
        self.assertEqual(v, soak.VOID, why)

    def test_a_later_window_names_the_charged_moves_actual_verdict(self):
        # #19085 (Codex R5): a generator death charged to a precondition-VOID
        # move still FAILs that move (recording the precondition as VOID
        # evidence) rather than consuming the death into [VOID, VOID] exit 2;
        # move 2 accurately names move 1's actual FAIL verdict.
        got = self.score([(0.0, 10.0), (10.0, 20.0)], ping_text(20.5), iperf_text(9.9, error_at=9.91),
                         stop=(20.5, ["pingv4"]), pres={1: 1})
        self.assertEqual([g[0] for g in got], [soak.FAIL, soak.VOID], [g[1] for g in got])
        self.assertTrue(any("Connection reset by peer" in w for w in got[0][1]), got[0][1])
        self.assertTrue(any("VOID evidence: precondition:" in w for w in got[0][1]), got[0][1])
        self.assertTrue(any("stopped by itself in move 1, which scored FAIL" in w for w in got[1][1]), got[1][1])

    def test_a_death_after_the_last_window_fails_the_last_move(self):
        # R16 round 3, F1 (unit): healthy through 12.0, reset at 12.01, in the
        # final tail before the soak's stop at 15.
        (v, why), f = self.verdict(ping_text(15.0), iperf_text(12.0, error_at=12.01), stop=(15.0, ["pingv4"]))
        self.assertTrue(f["iperf_covered"], f)
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("final tail" in w and "Connection reset by peer" in w for w in why), why)
        # A ping the soak's stop did not find running died in the tail too.
        (v, why), _ = self.verdict(ping_text(12.0), stopped_iperf(15.0), stop=(15.0, ["iperfv4"]))
        self.assertEqual(v, soak.FAIL, why)
        # Twin: both running at the soak's stop.
        (v, why), _ = self.verdict(ping_text(15.0), stopped_iperf(15.0), stop=(15.0, BOTH))
        self.assertEqual(v, soak.PASS, why)

    def test_a_reset_near_the_planned_end_fails(self):
        # Codex 2: planned end 11, healthy to 9.100, reset at 9.110. R16 F2:
        # a reset 1 s before a planned end that falls inside the window.
        for planned_end, until in ((11.0, 9.1), (9.5, 8.5)):
            with self.subTest(planned_end=planned_end):
                (v, why), _ = self.verdict(ping_text(10.5), iperf_text(until, error_at=until + 0.01),
                                           planned_end=planned_end, stop=(10.5, ["pingv4"]))
                self.assertEqual(v, soak.FAIL, why)
        # Twin: iperf3's own -t ran out at 9.6 (its end event, no error).
        (v, why), f = self.verdict(ping_text(10.5), iperf_text(9.6, end_at=9.6), planned_end=9.5,
                                   stop=(10.5, ["pingv4"]))
        self.assertEqual(f["iperf_uncovered_by"], "harness", f)
        self.assertEqual(v, soak.VOID, why)
        # A reset just before its own -t ran out is still a reset.
        (v, why), _ = self.verdict(ping_text(10.5), iperf_text(9.6, error_at=9.61), planned_end=9.5,
                                   stop=(10.5, ["pingv4"]))
        self.assertEqual(v, soak.FAIL, why)

    def test_a_gap_proved_before_the_harness_stop_is_kept(self):
        # Codex 4: planned end 9; ping replies through 6.000, then only "no
        # answer yet" through 9.000; iperf3 runs out its -t at 9.1.
        (v, why), f = self.verdict(ping_text(6.0, silent_to=9.0), iperf_text(9.1, end_at=9.1), planned_end=9.0)
        self.assertEqual(f["ping_uncovered_by"], "harness", f)
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any(w.startswith("v4 ping gap 30") for w in why), why)
        # Twin: answered through 9.000, the same harness end is VOID.
        (v, why), _ = self.verdict(ping_text(9.0), iperf_text(9.1, end_at=9.1), planned_end=9.0)
        self.assertEqual(v, soak.VOID, why)

    def test_the_watchdog_ends_only_what_it_found_running(self):
        # The watchdog stopped the traffic at 8.0. What it found running
        # (kill -0) and SIGINTed is harness-ended; what had already stopped
        # stopped by itself.
        (v, _), f = self.verdict(ping_text(8.0), stopped_iperf(8.0), watchdog=(8.0, BOTH))
        self.assertEqual((f["ping_uncovered_by"], f["iperf_uncovered_by"]), ("harness", "harness"), f)
        self.assertEqual(v, soak.VOID)
        (v, _), f = self.verdict(ping_text(8.0), iperf_text(7.0), watchdog=(8.0, ["pingv4"]))
        self.assertEqual(f["iperf_uncovered_by"], "self", f)
        self.assertEqual(v, soak.FAIL)
        (v, _), f = self.verdict(ping_text(7.0), stopped_iperf(8.0), watchdog=(8.0, ["iperfv4"]))
        self.assertEqual(f["ping_uncovered_by"], "self", f)
        self.assertEqual(v, soak.FAIL)

    def test_only_iperf3s_own_sigint_text_is_the_harness(self):
        # Codex round 3: the exact SIGINT text, in both iperf3 forms, is the
        # harness's stop; another "interrupt" (the server's) is a death.
        for error, want in ((SIGINT, soak.VOID), ("interrupt - the client has terminated", soak.VOID),
                            ("interrupt - the server has terminated", soak.FAIL)):
            with self.subTest(error=error):
                (v, why), _ = self.verdict(ping_text(9.0), iperf_text(9.0, error_at=9.0, error=error, end_at=9.0),
                                           stop=(9.0, ["pingv4"]))
                self.assertEqual(v, want, why)

    def test_iperf3_needs_its_own_clock(self):
        # Without its start timestamp iperf3's intervals have no generator
        # time, and the traffic preflight voids the run.
        text = "\n".join(l for l in iperf_text(5.0).splitlines() if '"start"' not in l)
        self.assertIsNone(soak.iperf_generator_anchor(text))
        self.assertEqual(soak.parse_iperf_stream(text)[0], [])
        self.assertAlmostEqual(soak.iperf_generator_anchor(iperf_text(5.0, start=12.345)), 12.345)

    def test_watchdog_markers_are_checked(self):
        parse = soak.parse_watchdog_marker
        self.assertEqual(parse(0, "1000.5 301 tok pingv4 iperfv4\n", 900.0, 1100.0, "tok"),
                         (1000.5, frozenset(BOTH), None))
        self.assertEqual(parse(0, "", 900.0, 1100.0, "tok"), (None, None, None))
        for rc, out in ((124, "error: incus exec lan timed out"), (1, "1000.5 301 tok pingv4"),
                        (0, "0 301 tok pingv4"), (0, "1200 301 tok pingv4"), (0, "garbage"),
                        (0, "1000.5 301 other pingv4"), (0, "1000.5 301")):
            with self.subTest(rc=rc, out=out):
                at, up, problem = parse(rc, out, 900.0, 1100.0, "tok")
                self.assertIsNone(at)
                self.assertTrue(problem)


class TrafficWatchdog19054(unittest.TestCase):
    """#19054 review (R16): the generators run for a long cap, so a dead
    controller must not leave them running. A LAN-host watchdog keyed to the
    controller's heartbeat stops them."""

    def test_the_soak_starts_the_watchdog_first_and_feeds_it_every_move(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, res, _ = run_fake(c, clock, moves=3)
        self.assertEqual(rc, 0, res["summary"])
        self.assertTrue(c.watchdog_started_before_generators)
        self.assertGreaterEqual(c.watchdog_limit_s, soak.WATCHDOG_MIN_S)
        self.assertLessEqual(c.watchdog_limit_s, 3600)  # bounded well below the -t/-w cap
        self.assertEqual(c.heartbeats, 3)

    def test_no_watchdog_no_traffic(self):
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        c.watchdog_start_out = ""
        rc, res, _ = run_fake(c, clock, moves=2)
        self.assertEqual(rc, 2)
        self.assertIn("traffic watchdog", res["void"])
        self.assertEqual(c.files, {}, "no generator may start without the watchdog")

    def test_the_soak_stop_releases_the_watchdog(self):
        # The stop removes the heartbeat file, which is the watchdog's
        # signal to exit (cell below) rather than fire later.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        run_fake(c, clock, moves=1)
        self.assertTrue(any("/tmp/r-soak-t.alive" in s and "kill -INT" in s for s in c.lan_scripts),
                        c.lan_scripts)

    def test_the_real_starter_runs_a_watchdog_the_stop_releases(self):
        # IncusCluster's own starter, heartbeat and marker reader, with
        # `incus exec <lan> --` replaced by a local exec in this runner.
        class LocalIncus(soak.IncusCluster):
            def _exec(self, ref, argv, timeout=None):
                p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout or 30)
                return p.returncode, p.stdout + p.stderr

        rid = f"wdcell-{os.getpid()}"
        base = f"/tmp/r-soak-{rid}"
        fast = soak.traffic_watchdog_script
        c = LocalIncus({0: "fw0", 1: "fw1"}, "lan", "target")
        try:
            with mock.patch.object(soak, "traffic_watchdog_script",
                                   lambda r, limit_s, token: fast(r, limit_s, token, poll_s=0.2)):
                rc, out = c.start_traffic_watchdog(rid, 300, "tok")
            self.assertIn("watchdog-running", out, (rc, out))
            with open(f"{base}.wdpid") as f:
                wd = int(f.read())

            def running(pid):
                # The detached watchdog is not our child: once its starter
                # exits, whoever adopts it reaps it, so read /proc rather
                # than trust kill -0 on a zombie.
                try:
                    with open(f"/proc/{pid}/stat") as f:
                        return f.read().rsplit(")", 1)[1].split()[0] != "Z"
                except (FileNotFoundError, ProcessLookupError):
                    return False
            self.assertTrue(running(wd))
            c.traffic_heartbeat(rid)
            self.assertTrue(os.path.exists(f"{base}.alive"))
            self.assertEqual(c.traffic_watchdog_fired(rid), (0, ""))
            os.remove(f"{base}.alive")  # the soak's stop
            deadline = time.monotonic() + 5
            while running(wd) and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertFalse(running(wd), "the watchdog did not exit after the stop removed its heartbeat file")
            with open(f"{base}.watchdog", "w") as f:
                f.write("1700000000 301\n")
            self.assertEqual(c.traffic_watchdog_fired(rid), (0, "1700000000 301\n"))
            self.assertFalse(os.path.exists(f"{base}.watchdog"))
            # #19085 (Codex R6): a present-but-empty watchdog marker must fail
            # nonzero instead of silently reading as "never fired" (0, "").
            open(f"{base}.watchdog", "w").close()
            rc_empty, out_empty = c.traffic_watchdog_fired(rid)
            self.assertNotEqual(rc_empty, 0, (rc_empty, out_empty))
            self.assertIn("empty watchdog marker", out_empty)
            self.assertFalse(os.path.exists(f"{base}.watchdog"))
            # A watchdog that dies at once is not reported running.
            with mock.patch.object(soak, "traffic_watchdog_script",
                                   lambda r, limit_s, token: f"echo $$ > /tmp/r-soak-{r}.wdpid; exit 0"):
                rc, out = c.start_traffic_watchdog(rid, 300, "tok")
            self.assertNotIn("watchdog-running", out, (rc, out))
        finally:
            for suffix in (".alive", ".wdpid", ".watchdog"):
                try:
                    os.remove(base + suffix)
                except FileNotFoundError:
                    pass

    def test_real_ping_output_parses(self):
        # A positive control for the stricter reply pattern: this runner's
        # iputils ping, with the soak's -D -O, against loopback.
        try:
            p = subprocess.run(["ping", "-4", "-D", "-O", "-i", "0.2", "-c", "3", "127.0.0.1"],
                               capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as e:
            self.skipTest(f"no usable ping: {e}")
        if p.returncode != 0:
            self.skipTest(f"ping exited {p.returncode}: {p.stdout + p.stderr}")
        replies = soak.parse_ping(p.stdout)
        self.assertEqual([seq for _, seq in replies], [1, 2, 3], p.stdout)
        self.assertEqual(soak.ping_last_seen(p.stdout), replies[-1][0])

    def _launch(self, d, name, then):
        # Launch a stand-in the way the soak launches a generator: the shell
        # records its pid file (pid_record_command; before the final commit,
        # a bare `echo $$`), then runs `then`. SIGINT has its default action
        # (a background job of a non-interactive shell inherits it ignored).
        path = os.path.join(d, f"r-soak-wd.{name}.pid")
        record = getattr(soak, "pid_record_command", lambda p: f"echo $$ > {p}; ")
        proc = subprocess.Popen(["sh", "-c", record(path) + then],
                                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if os.path.exists(path):
                with open(path) as f:
                    if f.read().endswith("\n"):
                        break
            time.sleep(0.01)
        return proc, path

    def _generator(self, d):
        return self._launch(d, "iperfv4", "exec sleep 60")[0]

    def test_the_watchdog_stops_a_generator_whose_controller_went_away(self):
        # The real script, in a scratch root: no heartbeat after its start.
        with tempfile.TemporaryDirectory() as d:
            gen = self._generator(d)
            try:
                wd = subprocess.Popen(["sh", "-c", soak.traffic_watchdog_script("wd", limit_s=1, token="tok",
                                                                                 poll_s=0.5, root=d)])
                gen.wait(timeout=8)
                wd.wait(timeout=5)
                with open(os.path.join(d, "r-soak-wd.watchdog")) as f:
                    marker = f.read()
                at, up, problem = soak.parse_watchdog_marker(0, marker, 0.0, time.time(), "tok")
                self.assertIsNone(problem, marker)
                self.assertGreater(int(marker.split()[1]), 1)
                # It recorded the generator as running at its instant (kill
                # -0), then SIGINTed it.
                self.assertEqual(up, frozenset({"iperfv4"}), marker)
            finally:
                if gen.poll() is None:
                    gen.kill()
                    gen.wait()

    def test_the_watchdog_spares_a_live_controller_and_exits_on_stop(self):
        with tempfile.TemporaryDirectory() as d:
            gen = self._generator(d)
            try:
                alive = os.path.join(d, "r-soak-wd.alive")
                wd = subprocess.Popen(["sh", "-c", soak.traffic_watchdog_script("wd", limit_s=2, token="tok",
                                                                                 poll_s=0.5, root=d)])
                for _ in range(10):  # 5 s of heartbeats, past the 2 s limit
                    time.sleep(0.5)
                    os.utime(alive, None)
                self.assertIsNone(gen.poll())
                os.remove(alive)  # the soak's own stop
                wd.wait(timeout=5)
                self.assertIsNone(gen.poll())
                self.assertFalse(os.path.exists(os.path.join(d, "r-soak-wd.watchdog")))
            finally:
                gen.kill()
                gen.wait()


    def test_the_real_stop_records_what_was_running(self):
        # generator_stop_script, as the soak's own stop runs it: a running
        # generator is listed and SIGINTed; a dead one's pid file is not
        # listed (#19054 review, round 3).
        with tempfile.TemporaryDirectory() as d:
            gen = self._generator(d)
            gone, _ = self._launch(d, "pingv4", "exit 0")
            gone.wait()
            try:
                p = subprocess.run(["sh", "-c", soak.generator_stop_script("wd", root=d) + 'echo "STOPPED $t$up"'],
                                   capture_output=True, text=True, timeout=10)
                at, up = soak.parse_stop_record(p.stdout)
                self.assertIsNotNone(at, p.stdout + p.stderr)
                self.assertEqual(up, frozenset({"iperfv4"}), p.stdout)
                gen.wait(timeout=5)
            finally:
                if gen.poll() is None:
                    gen.kill()
                    gen.wait()

    def test_a_reused_or_unreaped_ping_pid_does_not_certify_a_dead_ping(self):
        # Codex final review, D2: the soak's real stop, then its scoring.
        # The ping covered the window [0,10) and stopped by itself at 12,
        # before the soak's stop at 22. Its pid file then names either
        # another live process (its PID reused) or an exited but unreaped
        # process (a zombie). `kill -0` answers for both, and the stop
        # listed pingv4 as running, so the move PASSed. Identity (the PID
        # and its start time) and the zombie state say it was not.
        for case in ("reused", "zombie"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as d:
                held = []
                try:
                    if case == "reused":
                        old, path = self._launch(d, "pingv4", "exit 0")
                        old.wait()
                        with open(path) as f:
                            fields = f.read().split()
                        # The PID's new owner. Start times count clock ticks,
                        # and a real reuse comes much later than its first
                        # owner; one started in the same tick would look like
                        # it, so wait for the next tick.
                        while True:
                            other = subprocess.Popen(["sleep", "60"])
                            held.append(other)
                            with open(f"/proc/{other.pid}/stat") as f:
                                if f.read().rsplit(")", 1)[1].split()[19] != fields[1]:
                                    break
                            other.kill()
                            time.sleep(0.02)
                        with open(path, "w") as f:
                            f.write(" ".join([str(other.pid)] + fields[1:]) + "\n")
                    else:
                        zombie, _ = self._launch(d, "pingv4", "exit 0")
                        held.append(zombie)
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline:
                            with open(f"/proc/{zombie.pid}/stat") as f:
                                if f.read().rsplit(")", 1)[1].split()[0] == "Z":
                                    break
                            time.sleep(0.01)
                    p = subprocess.run(["sh", "-c", soak.generator_stop_script("wd", root=d) + 'echo "STOPPED $t$up"'],
                                       capture_output=True, text=True, timeout=10)
                    at, up = soak.parse_stop_record(p.stdout)
                    self.assertIsNotNone(at, p.stdout + p.stderr)
                    self.assertNotIn("pingv4", up, p.stdout)
                    got = HarnessInstants19054("score").score(
                        [(0.0, 10.0)], ping_text(12.0), stopped_iperf(22.0), stop=(22.0, set(up) | {"iperfv4"}))
                    self.assertEqual(got[0][0], soak.FAIL, got[0][1])
                    self.assertTrue(any("ping stopped by itself in the final tail" in w for w in got[0][1]), got[0][1])
                finally:
                    for proc in held:
                        if proc.poll() is None:
                            proc.kill()
                        proc.wait()


def ping_with_gap(total_to, gap_start, gap_end, start=0.0):
    """`ping -D -O` output with replies every 10 ms except [gap_start, gap_end)
    where `-O` emits unanswered lines."""
    lines, seq = [], 0
    while round(start + seq * 0.01, 6) <= total_to:
        t = start + seq * 0.01
        if gap_start <= t < gap_end:
            lines.append(f"[{t:.6f}] no answer yet for icmp_seq={seq}")
        else:
            lines.append(f"[{t:.6f}] 64 bytes from x: icmp_seq={seq} ttl=63 time=0.1 ms")
        seq += 1
    return "\n".join(lines) + "\n"


def iperf_multi_stall(until, stalled_streams, from_s, to_s, start=0.0, connect=None, reader_delay=0.002):
    """`iperf3 --json-stream` where `stalled_streams` (set of socket ids in
    {5, 7, 9}) carry 0 bit/s during relative [from_s, to_s), ended by SIGINT."""
    connect = start if connect is None else connect
    lines = [f"{reader_stamp(connect + reader_delay)} " + json.dumps({"event": "start", "data": {"timestamp": {
        "timesecs": int(connect), "timemillisecs": int(round(connect * 1000))}}})]
    i = 0
    while round(start + (i + 1) * 0.1, 6) <= until:
        st = [{"socket": s, "start": i * 0.1, "end": (i + 1) * 0.1,
               "bits_per_second": 0.0 if s in stalled_streams and from_s <= round(i * 0.1, 6) < to_s else 2e9}
              for s in (5, 7, 9)]
        ev = {"event": "interval", "data": {"streams": st, "sum": {
            "start": i * 0.1, "end": (i + 1) * 0.1, "bits_per_second": sum(x["bits_per_second"] for x in st),
            "omitted": False}}}
        lines.append(f"{reader_stamp(start + (i + 1) * 0.1 + reader_delay)} {json.dumps(ev)}")
        i += 1
    lines.append(f"{reader_stamp(until + reader_delay)} " + json.dumps({"event": "error", "data": SIGINT}))
    lines.append(f"{reader_stamp(until + reader_delay)} " + json.dumps({"event": "end", "data": {}}))
    return "\n".join(lines) + "\n"


class Residuals19085(unittest.TestCase):
    """#19085: H11 batch residuals (R16 R1 final-tail outage, R16 R3 missing
    stop record, Codex R1 lower-bound coverage precision, R3 128-bit run token,
    R5 precondition-VOID + generator death, R6 absent watchdog marker)."""

    def _score(self, windows, ping, iperf, **kw):
        return HarnessInstants19054("score").score(windows, ping, iperf, **kw)

    # -- R16 R1: final-tail outages -------------------------------------

    def test_r16_r1_blackhole_8s_after_last_cli_fails_last_move(self):
        # Exact R16 probe: 3 moves (5 s windows), blackhole starts 8 s after
        # move 3's CLI (3 s after move 3's window closes, inside the 12 s final
        # tail). Must FAIL move 3 (exit 1), never [PASS, PASS, PASS].
        clock = FakeClock()
        c = GeneratorsStopAt(clock, {2: 0}, at=0, kinds=[], blackhole_at=3, blackhole_delay=8.0)
        rc, res, _ = run_fake(c, clock, moves=3, restore=False)
        self.assertEqual(verdicts(res), ["PASS", "PASS", "FAIL"], [m["reasons"] for m in res["moves"]])
        why = " | ".join(res["moves"][2]["reasons"])
        self.assertIn("final-tail ping gap", why)
        self.assertIn("final-tail aggregate outage", why)
        self.assertEqual(rc, 1)
        # Healthy twin: no blackhole -> [PASS, PASS, PASS], exit 0.
        clock2 = FakeClock()
        c2 = GeneratorsStopAt(clock2, {2: 0}, at=0, kinds=[])
        rc2, res2, _ = run_fake(c2, clock2, moves=3, restore=False)
        self.assertEqual(verdicts(res2), ["PASS", "PASS", "PASS"], [m["reasons"] for m in res2["moves"]])
        self.assertEqual(rc2, 0)

    def test_r16_r1_final_tail_ping_outages_open_closed_and_straddling(self):
        # Open blackhole starting in the final tail (ping only; iperf3 healthy).
        v, why, f = self._score([(0.0, 10.0)], ping_text(13.0, silent_to=22.0), stopped_iperf(22.0),
                                stop=(22.0, BOTH))[0]
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("final-tail ping gap" in w for w in why), why)
        self.assertGreater(f["tail_ping_gap_ms"], 1000.0)
        # Closed 2.5 s ping gap starting in the final tail (recovers before stop).
        v, why, _ = self._score([(0.0, 10.0)], ping_with_gap(22.0, 13.0, 15.5), stopped_iperf(22.0),
                                stop=(22.0, BOTH))[0]
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("final-tail ping gap" in w for w in why), why)
        # Blackhole straddling last_t1: only 0.6 s inside [0, 10) and only 0.6 s
        # in the final tail, neither exceeding 1.0 s alone, but 1.2 s combined -> FAIL.
        v, why, _ = self._score([(0.0, 10.0)], ping_text(9.4, silent_to=10.6), stopped_iperf(10.6),
                                stop=(10.6, BOTH))[0]
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("final-tail ping gap" in w for w in why), why)
        # Sub-budget 0.5 s gap in the final tail stays PASS.
        v, why, _ = self._score([(0.0, 10.0)], ping_with_gap(22.0, 13.0, 13.5), stopped_iperf(22.0),
                                stop=(22.0, BOTH))[0]
        self.assertEqual(v, soak.PASS, why)

    def test_r16_r1_final_tail_iperf_outage_multi_stream_and_over_cap(self):
        # Aggregate outage (all 3 streams zero for 2.0 s) in the final tail, ping healthy.
        ip_agg = iperf_multi_stall(22.0, {5, 7, 9}, 13.0, 15.0)
        v, why, _ = self._score([(0.0, 10.0)], ping_text(22.0), ip_agg, stop=(22.0, BOTH))[0]
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("final-tail aggregate outage" in w for w in why), why)
        # Two streams stalling > 2.0 s in the final tail (aggregate still > 1 Mbit/s).
        ip_two = iperf_multi_stall(22.0, {5, 7}, 13.0, 15.5)
        v, why, _ = self._score([(0.0, 10.0)], ping_text(22.0), ip_two, stop=(22.0, BOTH))[0]
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("final-tail: 2 streams" in w for w in why), why)
        # Single stream stalling past the 10 s COST cap in the final tail.
        ip_cap = iperf_multi_stall(25.0, {7}, 11.0, 21.5)
        v, why, _ = self._score([(0.0, 10.0)], ping_text(25.0), ip_cap, stop=(25.0, BOTH))[0]
        self.assertEqual(v, soak.FAIL, why)
        self.assertTrue(any("final-tail: stream 7 stalled" in w for w in why), why)

    # -- Codex R5: precondition-VOID + generator self-death -------------

    def test_codex_r5_precondition_void_does_not_swallow_generator_death(self):
        # Precondition-VOID on the last move + final-tail iperf3 reset -> FAIL (not VOID).
        got = self._score([(0.0, 10.0)], ping_text(15.0), iperf_text(12.0, error_at=12.01),
                          stop=(15.0, ["pingv4"]), pres={1: 1})
        self.assertEqual(got[0][0], soak.FAIL, got[0][1])
        self.assertTrue(any("final tail" in w for w in got[0][1]), got[0][1])
        self.assertTrue(any("VOID evidence: precondition:" in w for w in got[0][1]), got[0][1])
        # Control: precondition-VOID with healthy traffic stays VOID (not FAIL).
        got_ok = self._score([(0.0, 10.0)], ping_text(15.0), stopped_iperf(15.0),
                             stop=(15.0, BOTH), pres={1: 1})
        self.assertEqual(got_ok[0][0], soak.VOID, got_ok[0][1])
        # Control: precondition-VOID with harness-ended traffic stays VOID.
        got_h = self._score([(0.0, 10.0)], ping_text(5.0), stopped_iperf(5.0),
                            watchdog=(5.0, BOTH), pres={1: 1})
        self.assertEqual(got_h[0][0], soak.VOID, got_h[0][1])

    # -- Codex R6: absent watchdog marker warning + fail-closed ---------

    def test_codex_r6_absent_watchdog_marker_warns_and_fails_closed(self):
        # Watchdog SIGINTs both generators, but the marker file is completely
        # absent (rc=0, ""). Must fail closed (FAIL on ping, exit 1) AND emit
        # a WARNING so the cause is never silent.
        clock = FakeClock()
        c = GeneratorsStopAt(clock, {2: 0}, at=2, kinds=[("iperf", "v4"), ("ping", "v4")],
                             watchdog="absent")
        rc, res, logs = run_fake(c, clock, moves=3)
        self.assertEqual(verdicts(res), ["PASS", "FAIL", "VOID"], [m["reasons"] for m in res["moves"]])
        self.assertEqual(rc, 1)
        self.assertTrue(any("iperf3 reported SIGINT without a matching recorded stop" in l for l in logs), logs)

    def test_codex_r6_watchdog_gone_at_stop_warns_when_marker_absent(self):
        # If the watchdog PID was already gone when stop_traffic ran, and no
        # marker was found, the soak logs a clear WARNING.
        class WatchdogGoneCluster(FakeCluster):
            def lan_sh(self, script):
                rc, out = super().lan_sh(script)
                return rc, "WATCHDOG_GONE\n" + out

        clock = FakeClock()
        c = WatchdogGoneCluster(clock, {2: 0})
        rc, res, logs = run_fake(c, clock, moves=2, restore=False)
        self.assertEqual(rc, 0, logs)
        self.assertTrue(any("watchdog exited before the soak's stop, but left no marker" in l for l in logs), logs)

    # -- Codex R1: lower-bound timestamp coverage precision -------------

    def test_codex_r1_lower_bound_uncovered_fails_closed_never_pass(self):
        # Connect stamp 100.0, true epoch 100.6 (0.6 s connect lead). Window
        # [105, 110); harness stops at true 110.2 (lower-bound last interval
        # 109.6 < 110.0). Conservative lower-bound coverage makes it VOID,
        # NEVER PASS.
        ip_early = stopped_iperf(110.2, start=100.6, connect=100.0)
        v, why, f = self._score([(105.0, 110.0)], ping_text(110.2, start=100.0), ip_early,
                                stop=(110.2, BOTH))[0]
        self.assertFalse(f["iperf_covered"], f)
        self.assertEqual(v, soak.VOID, why)
        # Independently observed failure (1.5 s ping gap) in that same window
        # STILL scores FAIL (FAIL beats VOID).
        v2, why2, _ = self._score([(105.0, 110.0)], ping_with_gap(110.2, 106.0, 107.5, start=100.0),
                                  ip_early, stop=(110.2, BOTH))[0]
        self.assertEqual(v2, soak.FAIL, why2)
        # With the normal 12 s final tail (stop at 122.0), the same 0.6 s lead
        # keeps lower-bound last interval at 121.4 >> 110.0 -> PASS.
        ip_tail = stopped_iperf(122.0, start=100.6, connect=100.0)
        v3, why3, f3 = self._score([(105.0, 110.0)], ping_text(122.0, start=100.0), ip_tail,
                                   stop=(122.0, BOTH))[0]
        self.assertTrue(f3["iperf_covered"], f3)
        self.assertEqual(v3, soak.PASS, why3)

    # -- Codex R3: 128-bit random correlation token ---------------------

    def test_codex_r3_run_token_is_128_bit_random(self):
        cfg = soak.Config(outdir="/tmp")
        a = soak.Soak(cfg, None, log=lambda *_: None)
        b = soak.Soak(cfg, None, log=lambda *_: None)
        self.assertGreaterEqual(len(a.run_token), 32)
        self.assertTrue(all(ch in "0123456789abcdef" for ch in a.run_token))
        self.assertNotEqual(a.run_token, b.run_token)

    # -- R16 R3: missing soak stop record fails closed with warning -----

    def test_r16_r3_missing_stop_record_warns_and_fails_closed(self):
        class SilentStopCluster(FakeCluster):
            def lan_sh(self, script):
                super().lan_sh(script)
                return 1, "ssh connection lost"

        clock = FakeClock()
        c = SilentStopCluster(clock, {2: 0})
        rc, res, logs = run_fake(c, clock, moves=2, restore=False)
        self.assertTrue(any("soak's own traffic stop left no record" in l for l in logs), logs)
        # #19085 review (Seat 3 P2): must NOT misattribute a lost own-stop
        # record to an absent watchdog marker.
        self.assertFalse(any("iperf3 reported SIGINT without a matching recorded stop" in l for l in logs), logs)
        # Fails closed: ping stopped normally by the soak reads as self-ended
        # (FAIL, exit 1), never PASS or VOID.
        self.assertEqual(rc, 1)
        self.assertEqual(verdicts(res), ["PASS", "FAIL"], [m["reasons"] for m in res["moves"]])

    # -- Round-1 hostile review folds (#19085) --------------------------

    def test_p0_real_unix_epoch_2000_lines_no_false_void(self):
        # Seat 2 P0: at current Unix epoch (~1.8e9), float64 ULP (~2.4e-7 s)
        # plus %.6f rounding previously false-VOIDed healthy runs at 1e-6.
        # Compute one constant shift BEFORE sampling line 0 so line 0 and lines
        # 1..2400 share the exact same time.time() + w_shift coordinate.
        w_shift = max(0.0, 1_790_000_000.0 - time.time())
        lines = []
        base_m1 = time.monotonic()
        base_w = time.time() + w_shift
        base_m2 = time.monotonic()
        lines.append(f"{base_w:.6f}@{base_m1:.6f}:{base_m2:.6f} " + json.dumps(
            {"event": "start", "data": {"timestamp": {"timesecs": int(base_w),
                                                       "timemillisecs": int(round(base_w * 1000))}}}))
        # Generate 2400 real time.monotonic()/time.time() stamped lines at real
        # Unix-epoch magnitude (shifted to >= 1.79e9 if host clock differs).
        for i in range(2400):
            dt = (i + 1) * 0.1
            m1 = time.monotonic() + dt
            w = time.time() + w_shift + dt
            m2 = time.monotonic() + dt
            ev = {"event": "interval", "data": {"streams": [{"socket": 5, "start": i * 0.1, "end": dt,
                                                              "bits_per_second": 2e9}],
                                                "sum": {"start": i * 0.1, "end": dt,
                                                        "bits_per_second": 2e9, "omitted": False}}}
            lines.append(f"{w:.6f}@{m1:.6f}:{m2:.6f} {json.dumps(ev)}")
        text = "\n".join(lines) + "\n"
        self.assertIsNone(soak.iperf_reader_step(text))
        # Explicit float64 ULP + %.6f rounding jitter (2.2 us, > old 1 us
        # limit, << 10 us allowance) must NOT false-VOID, while a real 1 ms
        # step still VOIDs.
        ep = 1_790_000_000.0
        ulp_jitter = "\n".join([
            f"{ep:.6f}@100.000000:100.000000 " + json.dumps({"event": "start", "data": {"timestamp": {"timemillisecs": int(ep * 1000)}}}),
            f"{ep + 0.1000022:.6f}@100.100000:100.100000 " + json.dumps({"event": "interval", "data": {"streams": [{"socket": 5, "start": 0.0, "end": 0.1, "bits_per_second": 2e9}], "sum": {"start": 0.0, "end": 0.1, "bits_per_second": 2e9, "omitted": False}}}),
        ]) + "\n"
        self.assertIsNone(soak.iperf_reader_step(ulp_jitter))
        real_step = "\n".join([
            f"{ep:.6f}@100.000000:100.000000 " + json.dumps({"event": "start", "data": {"timestamp": {"timemillisecs": int(ep * 1000)}}}),
            f"{ep + 0.099000:.6f}@100.100000:100.100000 " + json.dumps({"event": "interval", "data": {"streams": [{"socket": 5, "start": 0.0, "end": 0.1, "bits_per_second": 2e9}], "sum": {"start": 0.0, "end": 0.1, "bits_per_second": 2e9, "omitted": False}}}),
        ]) + "\n"
        self.assertIsNotNone(soak.iperf_reader_step(real_step))
        # Negative bound (interval arriving > 50 ms before connect + end) is
        # still caught as a clock step (NIT).
        bad_start = 1_790_000_100.0
        bad = "\n".join([
            f"{bad_start:.6f}@100.000000:100.000000 " + json.dumps(
                {"event": "start", "data": {"timestamp": {"timemillisecs": int(bad_start * 1000)}}}),
            f"{bad_start - 0.1:.6f}@99.900000:99.900000 " + json.dumps(
                {"event": "interval", "data": {"streams": [{"socket": 5, "start": 0.0, "end": 0.1,
                                                             "bits_per_second": 2e9}],
                                               "sum": {"start": 0.0, "end": 0.1,
                                                       "bits_per_second": 2e9, "omitted": False}}}),
        ]) + "\n"
        self.assertIsNotNone(soak.iperf_reader_step(bad))
        # And iperf_epoch_slack conservatively adds 2 * STAMP_RESOLUTION_S.
        ip = stopped_iperf(115.0, start=100.0, connect=100.0, reader_delay=0.0)
        self.assertGreaterEqual(soak.iperf_epoch_slack(ip), 2.0 * soak.STAMP_RESOLUTION_S - 1e-12)

    def test_p1_routed_probe_harness_end_is_void_not_fail(self):
        # Seat 1 P1: with routed=[R4] (default on loss/tcp/udp), planned-end
        # and watchdog-stopped uncovered windows must VOID (exit 2), not FAIL.
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0})
        rc, res, logs = run_fake(c, clock, moves=4, rgs="1", sleep_s=2.0, routed=[R4],
                                 traffic_s=8, restore=False)
        self.assertEqual(rc, 2, "\n".join(logs[-10:]))
        self.assertNotIn("FAIL", verdicts(res), [m["reasons"] for m in res["moves"]])
        self.assertIn("VOID", verdicts(res), [m["reasons"] for m in res["moves"]])
        # Watchdog stop on all generators including route r4 -> VOID, exit 2.
        clock2 = FakeClock()
        c2 = GeneratorsStopAt(clock2, {1: 0, 2: 0}, at=2,
                              kinds=[("iperf", "v4"), ("ping", "v4"), ("route", "r4")],
                              watchdog="valid")
        rc2, res2, logs2 = run_fake(c2, clock2, moves=3, rgs="1", sleep_s=2.0, routed=[R4], restore=False)
        self.assertEqual(verdicts(res2), ["PASS", "VOID", "VOID"], [m["reasons"] for m in res2["moves"]])
        self.assertEqual(rc2, 2, logs2)
        # Control: routed probe stopping BY ITSELF (no watchdog) still FAILs move 2.
        clock3 = FakeClock()
        c3 = GeneratorsStopAt(clock3, {1: 0, 2: 0}, at=2, kinds=[("route", "r4")], watchdog=None)
        rc3, res3, _ = run_fake(c3, clock3, moves=3, rgs="1", sleep_s=2.0, routed=[R4], restore=False)
        self.assertEqual(verdicts(res3), ["PASS", "FAIL", "VOID"], [m["reasons"] for m in res3["moves"]])
        self.assertEqual(rc3, 1)

    def test_p1_host4_immune_to_preflight_wall_clock_step(self):
        # Seat 1 P1 (#19056 + #19050): controller wall clock steps by +25 s
        # between node0/node1 and lan wall samples during preflight(). Monotonic
        # offsets keep host4 window bounds accurate so real host4 lag is still
        # scored COST (not suppressed as N/A) and node1_minus_node0_s stays exact.
        clock = FakeClock()
        c = FakeCluster(clock, {1: 0, 2: 0}, skew_s=1.5)
        c.host_route_lag_s = 0.6  # > 250 ms budget -> must score COST
        wall_step = [0.0]
        orig_clock = c.clock

        def stepping_clock(ref):
            if ref == c.lan and wall_step[0] == 0.0:
                wall_step[0] = 25.0
            return orig_clock(ref)

        c.clock = stepping_clock
        rc, res, logs = run_fake(c, clock, moves=2, rgs="1", sleep_s=2.0, routed=[R4], host4=True,
                                 restore=False, now_fn=lambda: clock.t + wall_step[0])
        self.assertEqual(rc, 0, "\n".join(logs[-10:]))
        self.assertEqual(verdicts(res), ["COST", "COST"], [m["reasons"] for m in res["moves"]])
        for m in res["moves"]:
            self.assertEqual(m["host4"]["status"], "MEASURED", m["host4"])
            self.assertGreater(m["host4"]["lag_ms"], 250.0, m["host4"])
        self.assertAlmostEqual(res["preflight"]["node1_minus_node0_s"], 1.5, places=1)

    def test_p2_final_tail_single_stream_to_end_death_is_void_not_pass(self):
        # Seat 1 P2: single stream 7 dies 3 s into the final tail and stays
        # stalled through the harness stop at 22 s (9 s > 2 s, <= 10 s cap).
        # Cannot certify PASS -> VOID (tail_cut_streams=[7]).
        ip_cut = iperf_multi_stall(22.0, {7}, 13.0, 22.0)
        v, why, f = self._score([(0.0, 10.0)], ping_text(22.0), ip_cut, stop=(22.0, BOTH))[0]
        self.assertEqual(v, soak.VOID, why)
        self.assertEqual(f.get("tail_cut_streams"), [7], f)
        # Brief 0.2 s dip right at stop (<= 2 s budget) stays PASS.
        ip_brief = iperf_multi_stall(22.0, {7}, 21.8, 22.0)
        v2, why2, _ = self._score([(0.0, 10.0)], ping_text(22.0), ip_brief, stop=(22.0, BOTH))[0]
        self.assertEqual(v2, soak.PASS, why2)

    def test_p2_generator_stop_script_does_not_signal_reused_pid(self):
        # Seat 1 P2: generator_stop_script loop 2 must signal ONLY PIDs whose
        # identity (PID + start time, non-zombie) matched in loop 1, never an
        # unrelated process occupying a reused PID.
        with tempfile.TemporaryDirectory() as d:
            other = subprocess.Popen(["sleep", "60"])
            try:
                path = os.path.join(d, "r-soak-wd.pingv4.pid")
                with open(path, "w") as f:
                    f.write(f"{other.pid} 999999999999\n")
                p = subprocess.run(["sh", "-c", soak.generator_stop_script("wd", root=d) + 'echo "STOPPED $t$up"'],
                                   capture_output=True, text=True, timeout=10)
                at, up = soak.parse_stop_record(p.stdout)
                self.assertIsNotNone(at, p.stdout + p.stderr)
                self.assertNotIn("pingv4", up, p.stdout)
                time.sleep(0.05)
                self.assertIsNone(other.poll(), "reused PID was wrongly signalled by generator_stop_script")
            finally:
                if other.poll() is None:
                    other.kill()
                other.wait()

    def test_p2_whitespace_only_watchdog_marker_is_unusable(self):
        # Seat 2 P2: genuinely empty output ("") means absent marker; non-empty
        # whitespace ("\n", "  \n") is an unusable marker, not "never fired".
        self.assertEqual(soak.parse_watchdog_marker(0, "", 10.0, 20.0, "tok"), (None, None, None))
        for raw in ("\n", "   \t\n"):
            with self.subTest(raw=raw):
                at, up, prob = soak.parse_watchdog_marker(0, raw, 10.0, 20.0, "tok")
                self.assertIsNone(at)
                self.assertIsNone(up)
                self.assertIsNotNone(prob)
                self.assertIn("whitespace-only", prob)

    def test_p2_stop_traffic_wd_check_wiring_and_real_shell(self):
        # Seat 3 P2: pin that Soak.stop_traffic() runs the WATCHDOG_GONE check
        # and verify its real shell behavior for both live and exited wdpid.
        clock = FakeClock()
        c = FakeCluster(clock, {2: 0})
        rc, _, _ = run_fake(c, clock, moves=1, restore=False)
        self.assertEqual(rc, 0)
        self.assertTrue(any(".wdpid" in s and "WATCHDOG_GONE" in s for s in c.lan_scripts), c.lan_scripts)
        with tempfile.TemporaryDirectory() as d:
            wdpid_path = os.path.join(d, "r-soak-wd.wdpid")
            wd_check = (f'if [ -f {wdpid_path} ]; then read wdpid < {wdpid_path} 2>/dev/null; '
                        f'[ -n "$wdpid" ] && ! kill -0 "$wdpid" 2>/dev/null && echo "WATCHDOG_GONE"; fi')
            live = subprocess.Popen(["sleep", "60"])
            try:
                with open(wdpid_path, "w") as f:
                    f.write(f"{live.pid}\n")
                p_live = subprocess.run(["sh", "-c", wd_check], capture_output=True, text=True, timeout=5)
                self.assertNotIn("WATCHDOG_GONE", p_live.stdout)
                live.kill()
                live.wait()
                p_dead = subprocess.run(["sh", "-c", wd_check], capture_output=True, text=True, timeout=5)
                self.assertIn("WATCHDOG_GONE", p_dead.stdout)
            finally:
                if live.poll() is None:
                    live.kill()
                live.wait()


class Host4MultiRG19547Test(unittest.TestCase):
    """#19547: host4 must score the actual WAN-handing node under multi-RG
    runs (SOAK_RG=all, SOAK_RG=2,1, split initial RG owners), not blindly
    MoveRecord.target (the first listed RG's target)."""

    @staticmethod
    def _ticks(a, b, step=0.01):
        n = int(round((b - a) / step))
        return [a + i * step for i in range(n)]

    def test_soak_rg_all_split_initial_owners_no_routed_reply_fails(self):
        # Exact acceptance criterion from #19547: RG0 starts on node1 while
        # RG1 (WAN) and RG2 start on node0. Under SOAK_RG=all, m.target is
        # RG0's target (0, then 1), opposite RG1's target (1, then 0).
        clock = FakeClock()
        c = FakeCluster(clock, {0: 1, 1: 0, 2: 0}, host_route_lag_s=100.0)
        rc, res, logs = run_fake(c, clock, moves=2, rgs="all", sleep_s=3.0, routed=[R4], host4=True)
        self.assertEqual(rc, 1, "\n".join(logs[-10:]))
        self.assertEqual(verdicts(res), ["FAIL", "FAIL"], res["moves"])
        self.assertEqual([m["target"] for m in res["moves"]], [0, 1])
        self.assertEqual([m["host4"]["target"] for m in res["moves"]], [1, 0])
        for m in res["moves"]:
            self.assertEqual(m["host4"]["status"], "MEASURED", m["host4"])
            self.assertIsNone(m["host4"]["lag_ms"], m["host4"])
            want_who = f"(node{m['host4']['target']})"
            self.assertTrue(any("got no routed reply in the window" in r and want_who in r
                                for r in m["reasons"]), m["reasons"])
        self.assertEqual(res["summary"]["host4"]["measured"], 2)
        self.assertEqual(res["summary"]["host4"]["no_routed_reply"], 2)
        self.assertEqual(res["summary"]["host4"]["not_applicable"], 0)
        joined = "\n".join(logs)
        self.assertIn("none (n1)", joined)
        self.assertIn("none (n0)", joined)

    def test_soak_rg_2_1_split_owners_fail_cost_and_pass(self):
        # SOAK_RG=2,1 with RG2 on node1 and RG1 (WAN) on node0: m.target is
        # RG2's target (0, then 1), opposite RG1's target (1, then 0).
        for lag, strict, want_rc, want_verdicts in (
            (100.0, False, 1, ["FAIL", "FAIL"]),
            (2.0, False, 0, ["COST", "COST"]),
            (2.0, True, 1, ["COST", "COST"]),
            (0.0, False, 0, ["PASS", "PASS"]),
        ):
            with self.subTest(lag=lag, strict=strict):
                clock = FakeClock()
                c = FakeCluster(clock, {1: 0, 2: 1}, host_route_lag_s=lag)
                rc, res, logs = run_fake(c, clock, moves=2, rgs="2,1", sleep_s=5.0,
                                         routed=[R4], host4=True, strict_cost=strict)
                self.assertEqual(rc, want_rc, "\n".join(logs[-10:]))
                self.assertEqual(verdicts(res), want_verdicts, [m["host4"] for m in res["moves"]])
                self.assertEqual([m["target"] for m in res["moves"]], [0, 1])
                self.assertEqual([m["host4"]["target"] for m in res["moves"]], [1, 0])
                self.assertEqual(res["summary"]["host4"]["measured"], 2)
                self.assertEqual(res["summary"]["host4"]["not_applicable"], 0)
                if lag == 2.0:
                    for m in res["moves"]:
                        want_who = f"(node{m['host4']['target']})"
                        self.assertAlmostEqual(m["host4"]["lag_ms"], 2000.0, delta=60.0)
                        self.assertTrue(any("host4 routed lag" in r and want_who in r
                                            for r in m["reasons"]), m["reasons"])

    def test_soak_rg_all_wan_on_node1_and_three_way_split_with_skew(self):
        # skew_s=5.0 (> pre_s=1.0) ensures each node uses its own monotonic
        # clock offset rather than reusing shifts[m.target].
        for initial, want_h4_targets in (
            ({0: 0, 1: 1, 2: 0}, [0, 1]),
            ({0: 1, 1: 0, 2: 1}, [1, 0]),
        ):
            with self.subTest(initial=initial):
                clock = FakeClock()
                c = FakeCluster(clock, initial, host_route_lag_s=0.75, skew_s=5.0)
                rc, res, _ = run_fake(c, clock, moves=2, rgs="all", sleep_s=5.0, routed=[R4], host4=True)
                self.assertEqual(rc, 0)
                self.assertEqual(verdicts(res), ["COST", "COST"])
                self.assertEqual([m["host4"]["target"] for m in res["moves"]], want_h4_targets)
                for m in res["moves"]:
                    want_who = f"(node{m['host4']['target']})"
                    self.assertEqual(m["host4"]["status"], "MEASURED", m["host4"])
                    self.assertAlmostEqual(m["host4"]["lag_ms"], 750.0, delta=60.0)
                    self.assertTrue(any("host4 routed lag" in r and want_who in r
                                        for r in m["reasons"]), m["reasons"])

    def test_split_multi_rg_old_owner_leak_fails(self):
        for rgs, initial in (("all", {0: 1, 1: 0, 2: 0}), ("2,1", {1: 0, 2: 1})):
            with self.subTest(rgs=rgs):
                clock = FakeClock()
                c = FakeCluster(clock, initial, host_old_owner_leak_s=1.0)
                rc, res, _ = run_fake(c, clock, moves=2, rgs=rgs, sleep_s=3.0, routed=[R4], host4=True)
                self.assertEqual(rc, 1)
                self.assertEqual(verdicts(res), ["FAIL", "FAIL"])
                self.assertEqual([m["host4"]["target"] for m in res["moves"]], [1, 0])
                for m in res["moves"]:
                    want_who = f"(node{m['host4']['target']})"
                    self.assertEqual(m["host4"]["status"], "LEAK", m["host4"])
                    self.assertIn("old owner", m["host4"]["detail"])
                    self.assertTrue(any("routed reply from a node without the WAN address" in r
                                        and want_who in r for r in m["reasons"]), m["reasons"])
                self.assertEqual(res["summary"]["host4"]["leak"], 2)

    def test_split_multi_rg_new_owner_early_leak_fails(self):
        for rgs, initial in (("all", {0: 1, 1: 0, 2: 0}), ("2,1", {1: 0, 2: 1})):
            with self.subTest(rgs=rgs):
                clock = FakeClock()
                c = FakeCluster(clock, initial, host_anchor_lag_s=1.0, host_route_lag_s=0.0)
                rc, res, _ = run_fake(c, clock, moves=2, rgs=rgs, sleep_s=4.0, routed=[R4], host4=True)
                self.assertEqual(rc, 1)
                self.assertEqual(verdicts(res), ["FAIL", "FAIL"])
                self.assertEqual([m["host4"]["target"] for m in res["moves"]], [1, 0])
                for m in res["moves"]:
                    want_who = f"(node{m['host4']['target']})"
                    self.assertEqual(m["host4"]["status"], "LEAK", m["host4"])
                    self.assertIn("new owner", m["host4"]["detail"])
                    self.assertTrue(any("routed reply from a node without the WAN address" in r
                                        and want_who in r for r in m["reasons"]), m["reasons"])
                self.assertEqual(res["summary"]["host4"]["leak"], 2)

    def test_split_multi_rg_dead_wan_anchor_is_void_then_scored_on_return(self):
        # Move 1 hands WAN 0->1 (dead anchor on node1 -> VOID), while m.target=0.
        # Move 2 hands WAN 1->0 (node0 regains anchor -> MEASURED), while m.target=1.
        for lag, want_rc, want_v2 in ((0.0, 2, "PASS"), (100.0, 1, "FAIL")):
            with self.subTest(lag=lag):
                clock = FakeClock()
                c = FakeCluster(clock, {0: 1, 1: 0, 2: 0}, host_anchor_dead=(1,), host_route_lag_s=lag)
                rc, res, _ = run_fake(c, clock, moves=2, rgs="all", sleep_s=3.0, routed=[R4], host4=True)
                self.assertEqual(rc, want_rc)
                m1, m2 = res["moves"]
                self.assertEqual((m1["target"], m1["host4"]["target"]), (0, 1))
                self.assertEqual(m1["host4"]["status"], "VOID", m1["host4"])
                self.assertEqual(m1["verdict"], "VOID")
                self.assertTrue(any("host4 VOID (node1):" in r for r in m1["reasons"]), m1["reasons"])
                self.assertEqual((m2["target"], m2["host4"]["target"]), (1, 0))
                self.assertEqual(m2["host4"]["status"], "MEASURED", m2["host4"])
                self.assertEqual(m2["verdict"], want_v2)
                if lag == 100.0:
                    self.assertTrue(any("got no routed reply in the window" in r and "(node0)" in r
                                        for r in m2["reasons"]), m2["reasons"])

    def test_non_wan_multi_rg_stays_not_applicable(self):
        # Moving RG0 and RG2 only leaves WAN RG1 untouched on node0.
        clock = FakeClock()
        c = FakeCluster(clock, {0: 1, 1: 0, 2: 0}, host_route_lag_s=100.0)
        rc, res, _ = run_fake(c, clock, moves=2, rgs="0,2", sleep_s=3.0, routed=[R4], host4=True)
        self.assertEqual(rc, 0)
        self.assertEqual(verdicts(res), ["PASS", "PASS"])
        self.assertEqual([m["host4"]["status"] for m in res["moves"]], ["N/A", "N/A"])
        self.assertEqual(res["summary"]["host4"]["not_applicable"], 2)

    def test_host4_score_move_pure_selection_and_severity(self):
        # Distinct per-node windows (100s apart) so swapping windows[t]/windows[o] fails.
        w0, w1 = (100.0, 110.0), (200.0, 210.0)
        wins = {0: w0, 1: w1}
        # WAN moved 0 -> 1, default_target=0: picks target=1 (MEASURED, lag 500ms).
        anchor = {0: self._ticks(w0[0] - 1.0, w0[0] + 1.0), 1: self._ticks(w1[0] + 1.2, w1[1])}
        routed = {0: self._ticks(w0[0] - 1.0, w0[0] + 1.0), 1: self._ticks(w1[0] + 1.7, w1[1])}
        got = soak.host4_score_move(anchor, routed, wins, default_target=0)
        self.assertEqual(got["status"], "MEASURED")
        self.assertEqual(got["target"], 1)
        self.assertAlmostEqual(got["lag_ms"], 500.0, delta=15.0)
        # Neither node moved WAN (node0 kept anchor): both N/A, tie-breaks to default_target.
        steady_anchor = {0: self._ticks(w0[0] - 1.0, w0[1]), 1: []}
        steady_routed = {0: self._ticks(w0[0] - 1.0, w0[1]), 1: []}
        for dt, fragment in ((0, "already owned"), (1, "did not hand it")):
            res = soak.host4_score_move(steady_anchor, steady_routed, wins, default_target=dt)
            self.assertEqual(res["status"], "N/A")
            self.assertEqual(res["target"], dt)
            self.assertIn(fragment, res["detail"])
        # Severity ordering: LEAK > MEASURED(None) > VOID > higher lag > lower lag > N/A.
        self.assertGreater(soak._host4_severity({"status": "LEAK"}),
                           soak._host4_severity({"status": "MEASURED", "lag_ms": None}))
        self.assertGreater(soak._host4_severity({"status": "MEASURED", "lag_ms": None}),
                           soak._host4_severity({"status": "VOID"}))
        self.assertGreater(soak._host4_severity({"status": "VOID"}),
                           soak._host4_severity({"status": "MEASURED", "lag_ms": 5000.0}))
        self.assertGreater(soak._host4_severity({"status": "MEASURED", "lag_ms": 500.0}),
                           soak._host4_severity({"status": "MEASURED", "lag_ms": 10.0}))
        self.assertGreater(soak._host4_severity({"status": "MEASURED", "lag_ms": 0.0}),
                           soak._host4_severity({"status": "N/A"}))
        with self.assertRaises(ValueError):
            soak.host4_score_move(steady_anchor, steady_routed, wins, default_target=2)

    def test_host4_score_move_both_non_na_severity_and_tiebreak(self):
        # Distinct per-node clock windows (100s apart) where BOTH directions
        # produce non-N/A results (pre[0]=pre[1]=False, both nodes answer anchor).
        w0, w1 = (100.0, 110.0), (200.0, 210.0)
        wins = {0: w0, 1: w1}
        a_both = {0: self._ticks(w0[0] + 2.0, w0[1]), 1: self._ticks(w1[0] + 2.0, w1[1])}
        # LEAK (node1 early routed before anchor) beats MEASURED (node0 lag 500ms).
        r_leak_vs_meas = {0: self._ticks(w0[0] + 2.5, w0[1]), 1: self._ticks(w1[0] + 0.1, w1[1])}
        got = soak.host4_score_move(a_both, r_leak_vs_meas, wins, default_target=0)
        self.assertEqual((got["status"], got["target"]), ("LEAK", 1))
        # MEASURED(lag_ms=None) (node1 no routed reply) beats MEASURED(lag 500ms) on node0.
        r_none_vs_meas = {0: self._ticks(w0[0] + 2.5, w0[1]), 1: []}
        got = soak.host4_score_move(a_both, r_none_vs_meas, wins, default_target=0)
        self.assertEqual((got["status"], got["lag_ms"], got["target"]), ("MEASURED", None, 1))
        # Higher lag (node1 2000ms) beats lower lag (node0 100ms).
        r_hi_vs_lo = {0: self._ticks(w0[0] + 2.1, w0[1]), 1: self._ticks(w1[0] + 4.0, w1[1])}
        got = soak.host4_score_move(a_both, r_hi_vs_lo, wins, default_target=0)
        self.assertEqual((got["status"], got["target"]), ("MEASURED", 1))
        self.assertAlmostEqual(got["lag_ms"], 2000.0, delta=15.0)
        # Equal-severity non-N/A ties break to default_target (both 0 and 1).
        r_tie = {0: self._ticks(w0[0] + 2.5, w0[1]), 1: self._ticks(w1[0] + 2.5, w1[1])}
        for dt in (0, 1):
            got = soak.host4_score_move(a_both, r_tie, wins, default_target=dt)
            self.assertEqual((got["status"], got["target"]), ("MEASURED", dt))
        # MEASURED(None) vs VOID, and VOID vs MEASURED(5000ms) directly through host4_score_move.
        for pair, want_status, want_target in (
            (({0: {"status": "VOID", "detail": "v"}, 1: {"status": "MEASURED", "lag_ms": None}}), "MEASURED", 1),
            (({0: {"status": "MEASURED", "lag_ms": 5000.0}, 1: {"status": "VOID", "detail": "v"}}), "VOID", 1),
        ):
            with self.subTest(want_status=want_status):
                def fake_move(at, rt, t0_t, t1_t, ao, ro, t0_o, t1_o, **_kw):
                    t = 0 if t0_t == w0[0] else 1
                    return dict(pair[t])
                with mock.patch.object(soak, "host4_move", side_effect=fake_move):
                    got = soak.host4_score_move({0: [], 1: []}, {0: [], 1: []}, wins, default_target=0)
                self.assertEqual((got["status"], got["target"]), (want_status, want_target))

    def test_move_verdict_host4_target_formatting_and_compat(self):
        # Verify (node<target>) across all 4 non-N/A statuses, plus pre-#19547
        # compatibility when "target" is omitted or None (never "(nodeNone)").
        cases = (
            ({"status": "LEAK", "detail": "old owner leaked"}, soak.FAIL, "routed reply from a node without the WAN address"),
            ({"status": "MEASURED", "lag_ms": None, "detail": "none"}, soak.FAIL, "got no routed reply in the window"),
            ({"status": "MEASURED", "lag_ms": 600.0}, soak.COST, "host4 routed lag 600 ms > 250 ms"),
            ({"status": "VOID", "detail": "no gateway reply"}, soak.VOID, "host4 VOID"),
        )
        budget = soak.Budget()
        for base_h4, want_v, needle in cases:
            for tag, extra, expect_who in (
                ("with-target", {"target": 1}, "(node1)"),
                ("omitted", {}, None),
                ("none-target", {"target": None}, None),
            ):
                with self.subTest(status=base_h4["status"], lag=base_h4.get("lag_ms"), tag=tag):
                    m = rec([rgres(rg=0, target=0, pre=1)], GOOD_TRAFFIC)
                    m.host4 = dict(base_h4, **extra)
                    v, reasons = soak.move_verdict(m, budget, traffic_enabled=True)
                    self.assertEqual(v, want_v, reasons)
                    joined = " | ".join(reasons)
                    self.assertIn(needle, joined)
                    self.assertNotIn("nodeNone", joined)
                    if expect_who is not None:
                        self.assertIn(expect_who, joined)
                    else:
                        self.assertNotIn("(node", joined)

    def test_format_routed_table_host4_target_annotations(self):
        def mk(idx, m_target, h4):
            m = rec([rgres(rg=0, target=m_target)], GOOD_TRAFFIC)
            m.index, m.target, m.host4 = idx, m_target, h4
            return m

        moves = [
            mk(1, 0, {"status": "MEASURED", "lag_ms": 2000.0, "target": 1}),
            mk(2, 0, {"status": "MEASURED", "lag_ms": None, "target": 1}),
            mk(3, 0, {"status": "LEAK", "target": 1}),
            mk(4, 0, {"status": "VOID", "target": 1}),
            mk(5, 1, {"status": "MEASURED", "lag_ms": 120.0, "target": 1}),
            mk(6, 1, {"status": "LEAK", "target": 1}),
            mk(7, 0, {"status": "N/A", "target": 1}),
            mk(8, 0, {"status": "VOID"}),
            mk(9, 0, {"status": "LEAK", "target": None}),
        ]
        table = soak.format_routed_table(moves)
        self.assertIsNotNone(table)
        rows = {int(line.split()[0]): line for line in table.splitlines()[2:]}
        self.assertIn("2000 (n1)", rows[1])
        self.assertIn("none (n1)", rows[2])
        self.assertIn("LEAK (n1)", rows[3])
        self.assertIn("VOID (n1)", rows[4])
        self.assertNotIn("(n1)", rows[5])
        self.assertIn("120", rows[5])
        self.assertNotIn("(n1)", rows[6])
        self.assertIn("LEAK", rows[6])
        self.assertNotIn("(n1)", rows[7])
        self.assertIn("N/A", rows[7])
        self.assertNotIn("(n", rows[8])
        self.assertIn("VOID", rows[8])
        self.assertNotIn("None", rows[9])
        self.assertIn("LEAK", rows[9])


if __name__ == "__main__":
    unittest.main()
