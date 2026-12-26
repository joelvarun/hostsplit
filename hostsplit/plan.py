"""Turn a process budget into a concrete, deployable grouping plan."""

from . import optimize, privmodel


def allocate(curves, budget):
    """Spend a process budget across instances to minimise total excess.

    Returns (total_excess, [k per instance]).  Same min-plus DP as
    machine_frontier, but it keeps the argmin so the choice can be rendered.
    """
    base = len(curves)
    states = {base: (0, ())}
    for curve in curves:
        nxt = {}
        for used, (cost, picks) in states.items():
            for k in range(1, len(curve) + 1):
                total = used + (k - 1)
                if total > budget:
                    break
                value = cost + curve[k - 1]
                if total not in nxt or value < nxt[total][0]:
                    nxt[total] = (value, picks + (k,))
        states = nxt
    reachable = [s for s in states if s <= budget]
    if not reachable:
        raise ValueError(f"budget {budget} is below the minimum of {base} processes")
    best = min(reachable, key=lambda s: (states[s][0], s))
    cost, picks = states[best]
    return cost, list(picks)


def build_plan(instances, curves, budget, full_table=None):
    """Concrete host assignment at the given budget."""
    _, picks = allocate(curves, budget)
    hosts = []
    for inst, k in zip(instances, picks):
        _, groups = optimize.solve_exact(inst, k, full_table)
        for n, block in enumerate(groups, 1):
            members = [inst.atoms[i].own for i in block]
            grant = privmodel.granted(members, inst.account, inst.sid_type, full_table)
            services = sorted(s for i in block for s in inst.atoms[i].services)
            hosts.append(
                {
                    "group": inst.label.split("|")[0],
                    "subgroup": f"{inst.label.split('|')[0]}-{n}" if k > 1 else inst.label.split("|")[0],
                    "account": inst.account,
                    "services": services,
                    "granted": sorted(grant),
                    "excess": {
                        s: sorted(privmodel.excess(inst.atoms[i].own, grant))
                        for i in block
                        for s in inst.atoms[i].services
                    },
                }
            )
    return hosts


def render(hosts, limit=None):
    """Human-readable plan.  Only groups that get split are worth printing."""
    lines = []
    split = [h for h in hosts if len(h["services"]) > 1]
    split.sort(key=lambda h: (-len(h["services"]), h["subgroup"]))
    for host in split[:limit]:
        worst = max((len(v) for v in host["excess"].values()), default=0)
        lines.append(
            f"  {host['subgroup']:<34} {host['account']:<14} "
            f"{len(host['services']):>2} services, "
            f"{len(host['granted']):>2} privileges granted, worst excess {worst}"
        )
        for name in host["services"]:
            extra = len(host["excess"][name])
            lines.append(f"      {name:<32} +{extra}")
    singles = len(hosts) - len(split)
    lines.append(f"  ... and {singles} hosts running a single service each")
    return "\n".join(lines)
