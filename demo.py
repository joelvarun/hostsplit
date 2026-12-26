"""End-to-end run on the machine this executes on.

Reads the live service configuration, checks the privilege model against live
process tokens, solves every host group exactly, and writes results.json for
make_chart.py.
"""

import json
import statistics
import sys
import time

from hostsplit import collect, frontier, optimize, plan, privmodel


def main():
    t0 = time.time()
    print("hostsplit: reading live service configuration")
    services = collect.read_services()
    declared = [s for s in services if s.own is not None]
    print(f"  {len(services)} services hosted by svchost.exe")
    print(f"  {len(declared)} declare RequiredPrivileges, "
          f"{len(services) - len(declared)} do not")
    print(f"  {len({s.group for s in services})} distinct -k groups")

    hosts = collect.running_hosts()
    elevated = collect.is_elevated()
    print(f"\nhostsplit: checking the privilege model against {len(hosts)} live hosts")
    full_table = dict(privmodel.MEASURED_FULL_SETS)
    verification = {"elevated": elevated, "live_hosts": len(hosts)}
    if elevated:
        from hostsplit import verify
        measured = verify.measure_full_sets(services, hosts)
        for key, value in measured.items():
            full_table[key] = value
        counts, mismatches = verify.verify_live(services, hosts, full_table)
        total = counts["exact"] + counts["mismatch"]
        print(f"  token predicted exactly for {counts['exact']} of {total} processes")
        for m in mismatches[:3]:
            print(f"  mismatch pid {m['pid']} {m['services']}: "
                  f"token holds {len(m['extra_in_token'])} more than predicted")
        verification.update(
            exact=counts["exact"], mismatch=counts["mismatch"],
            denied=counts["token_denied"], checked=total,
            measured_accounts={f"{a}|{s}": len(v) for (a, s), v in measured.items()},
            mismatch_detail=mismatches,
        )
    else:
        print("  not elevated: skipping token verification, using the shipped table")

    print("\nhostsplit: solving every host group exactly")
    instances = frontier.build_instances(services)
    multi = [i for i in instances if len(i.atoms) > 1]
    print(f"  {len(instances)} host cells, {len(multi)} with more than one grant set")
    curves = []
    for inst in instances:
        start = time.time()
        curve = optimize.exact_curve(inst, full_table)
        curves.append(curve)
        if len(inst.atoms) > 1:
            print(f"  {inst.label.split('|')[0]:<46} atoms={len(inst.atoms):>2} "
                  f"excess {curve[0]:>4} -> 0 at k={curve.index(0) + 1:<3} "
                  f"({time.time() - start:.1f}s)")

    grouped_procs, grouped_excess = frontier.grouped_baseline(instances, full_table)
    split_procs, split_excess = frontier.split_baseline(instances)
    floor = frontier.zero_excess_floor(curves)
    structural = frontier.structural_floor(instances, full_table)
    assert floor == structural, f"solver says {floor}, structure says {structural}"
    curve = frontier.machine_frontier(curves, instances)
    regroup = frontier.regroup_floor(services, full_table)

    # The floor must be exactly where the exact frontier first reaches zero,
    # and no smaller budget may reach zero.  If either fails, the claim is bad.
    by_budget = dict(curve)
    assert by_budget[floor] == 0, "floor does not reach zero excess"
    assert all(v > 0 for k, v in curve if k < floor), "a smaller budget reaches zero"
    assert grouped_procs == min(by_budget), "grouped mode is not the smallest budget"
    assert by_budget[grouped_procs] == grouped_excess, "grouped baseline disagrees"

    print(f"\nWindows grouped mode : {grouped_procs:>3} processes, "
          f"{grouped_excess:>5} excess privilege grants")
    print(f"Windows split mode   : {split_procs:>3} processes, "
          f"{split_excess:>5} excess privilege grants")
    print(f"hostsplit zero-excess: {floor:>3} processes, "
          f"{0:>5} excess privilege grants")
    print(f"  (floor if -k groups were also reassigned: {regroup} processes)")

    ws = collect.private_working_sets()
    sizes = sorted(ws.values())
    mem = {
        "sampled": len(sizes),
        "min_bytes": sizes[0] if sizes else 0,
        "median_bytes": int(statistics.median(sizes)) if sizes else 0,
        "total_bytes": sum(sizes),
    }
    saved = split_procs - floor
    print(f"\nprivate working set of {mem['sampled']} live hosts: "
          f"min {mem['min_bytes'] // 1024} KB, median {mem['median_bytes'] // 1024} KB")
    print(f"{saved} processes eliminated at zero excess: at least "
          f"{saved * mem['min_bytes'] / 1048576:.1f} MB, "
          f"typically {saved * mem['median_bytes'] / 1048576:.1f} MB")

    print("\nhostsplit: plan at the zero-excess floor")
    hosts_plan = plan.build_plan(instances, curves, floor, full_table)
    plan_excess = sum(len(v) for h in hosts_plan for v in h["excess"].values())
    plan_services = sum(len(h["services"]) for h in hosts_plan)
    assert plan_excess == 0, "plan at the floor still grants extra privileges"
    assert len(hosts_plan) == floor, "plan does not use exactly the floor"
    assert plan_services == len(services), "plan lost or duplicated a service"
    print(f"  {len(hosts_plan)} hosts, {plan_services} services, "
          f"{plan_excess} excess privilege grants")
    print(plan.render(hosts_plan, limit=3))

    results = {
        "services": len(services),
        "declared": len(declared),
        "undeclared": len(services) - len(declared),
        "groups": len({s.group for s in services}),
        "cells": len(instances),
        "verification": verification,
        "baselines": {
            "grouped": {"processes": grouped_procs, "excess": grouped_excess},
            "split": {"processes": split_procs, "excess": split_excess},
        },
        "zero_excess_floor": floor,
        "regroup_floor": regroup,
        "frontier": curve,
        "memory": mem,
        "instances": [
            {"label": i.label, "atoms": len(i.atoms),
             "services": sum(a.weight for a in i.atoms), "curve": c}
            for i, c in zip(instances, curves) if len(i.atoms) > 1
        ],
        "plan_at_floor": hosts_plan,
        "elapsed_seconds": round(time.time() - t0, 1),
    }
    with open("results.json", "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=1, default=str)
    print(f"\nwrote results.json in {results['elapsed_seconds']}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
