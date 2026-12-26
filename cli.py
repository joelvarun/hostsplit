"""hostsplit command line: inspect the frontier or emit a plan at a budget.

    python cli.py frontier
    python cli.py plan --processes 120
"""

import argparse
import sys

from hostsplit import collect, frontier, optimize, plan, privmodel


def load(verbose=True):
    services = collect.read_services()
    table = dict(privmodel.MEASURED_FULL_SETS)
    if collect.is_elevated():
        from hostsplit import verify
        table.update(verify.measure_full_sets(services, collect.running_hosts()))
    instances = frontier.build_instances(services)
    curves = []
    for inst in instances:
        curves.append(optimize.exact_curve(inst, table))
        if verbose and len(inst.atoms) > 1:
            print(f"  solved {inst.label}", file=sys.stderr)
    return services, instances, curves, table


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("frontier", help="print host processes against excess grants")
    p = sub.add_parser("plan", help="print a grouping plan at a process budget")
    p.add_argument("--processes", type=int, required=True)
    args = parser.parse_args(argv)

    services, instances, curves, table = load()
    if args.command == "frontier":
        grouped = frontier.grouped_baseline(instances, table)
        print(f"{'processes':>10}  {'excess grants':>14}")
        for procs, excess in frontier.machine_frontier(curves, instances):
            mark = ""
            if procs == grouped[0]:
                mark = "  <- Windows grouped mode"
            if procs == frontier.zero_excess_floor(curves):
                mark = "  <- zero excess reached here"
            print(f"{procs:>10}  {excess:>14}{mark}")
        print(f"{len(services):>10}  {0:>14}  <- Windows split mode")
        return 0

    hosts = plan.build_plan(instances, curves, args.processes, table)
    total = sum(len(v) for h in hosts for v in h["excess"].values())
    print(f"{len(hosts)} host processes, {total} excess privilege grants")
    print(plan.render(hosts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
