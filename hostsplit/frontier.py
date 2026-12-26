"""Machine-wide frontier: host processes against excess privilege grants."""

import collections

from . import optimize, privmodel

# Services may only share a process when the host token they would need is the
# same identity: same account, same service SID type, same protection level.
# Windows additionally keys processes by the -k group name, and hostsplit keeps
# that, so a plan only ever splits a group Windows already defined.
CellKey = collections.namedtuple("CellKey", "group account sid_type protected")


def cell_key(svc):
    return CellKey(svc.group, svc.account, svc.sid_type, svc.protected)


def build_instances(services):
    """One Instance per (group, account, SID type, protection) cell."""
    cells = collections.defaultdict(lambda: collections.defaultdict(list))
    for svc in services:
        cells[cell_key(svc)][svc.own].append(svc.name)
    out = []
    for key, by_priv in sorted(cells.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        atoms = [
            optimize.Atom(own=own, weight=len(names), services=sorted(names))
            for own, names in sorted(
                by_priv.items(), key=lambda kv: (kv[0] is not None, sorted(kv[1]))
            )
        ]
        out.append(
            optimize.Instance(
                label=f"{key.group}|{key.account}|sid{key.sid_type}|p{key.protected}",
                account=key.account,
                sid_type=key.sid_type,
                atoms=atoms,
            )
        )
    return out


def grouped_baseline(instances, full_table=None):
    """What Windows does on a machine with 3.5 GB of RAM or less: one process
    per group, so every cell collapses to a single host."""
    processes = len(instances)
    total = sum(
        optimize.true_excess(inst, [list(range(len(inst.atoms)))], full_table)
        for inst in instances
    )
    return processes, total


def split_baseline(instances):
    """What Windows does above 3.5 GB: one process per service.  Zero excess,
    at the cost of one host process per service."""
    return sum(sum(a.weight for a in inst.atoms) for inst in instances), 0


def zero_excess_floor(curves):
    """Fewest processes that still grant nothing extra, read off the exact
    per-instance curves: the first budget at which an instance reaches zero."""
    return sum(c.index(0) + 1 for c in curves)


def structural_floor(instances, full_table=None):
    """The same number derived in closed form, as a check on the solver.

    A host grants nothing extra only if every member already declares exactly
    what the host holds, which forces the members' declarations to be equal.
    One exception: a service that declares no RequiredPrivileges has no stated
    need and so is never over-privileged, and it drags the host to the
    account's full set anyway, so it can share with a service that declares
    exactly that full set at no cost.  That merges one pair per cell.
    """
    total = 0
    for inst in instances:
        full = privmodel.full_set_for(inst.account, inst.sid_type, full_table)
        owns = [a.own for a in inst.atoms]
        count = len(owns)
        if any(o is None for o in owns) and any(o == full for o in owns):
            count -= 1
        total += count
    return total


def machine_frontier(curves, instances):
    """Min-plus convolution of the per-instance curves.

    curves[i][k-1] is the least excess instance i can reach with k processes,
    so the machine-wide optimum at budget K is the cheapest way to spend K
    processes across the instances.
    """
    base = len(instances)
    best = {base: 0}
    for curve, inst in zip(curves, instances):
        nxt = {}
        for used, cost in best.items():
            for k in range(1, len(curve) + 1):
                total = used + (k - 1)
                value = cost + curve[k - 1]
                if total not in nxt or value < nxt[total]:
                    nxt[total] = value
        best = nxt
    out = sorted(best.items())
    # The curve is non-increasing in budget by construction; enforce it so a
    # larger budget never looks worse than a smaller one.
    running = None
    clean = []
    for procs, cost in out:
        running = cost if running is None else min(running, cost)
        clean.append((procs, running))
    return clean


def per_service_worst(instances, assignment, full_table=None):
    """Largest number of extra privileges handed to any single service."""
    worst = 0
    for inst, groups in zip(instances, assignment):
        for block in groups:
            members = [inst.atoms[i].own for i in block]
            grant = privmodel.granted(members, inst.account, inst.sid_type, full_table)
            for i in block:
                extra = len(privmodel.excess(inst.atoms[i].own, grant))
                worst = max(worst, extra)
    return worst


def regroup_floor(services, full_table=None):
    """Zero-excess floor if services may also be moved between -k groups.

    hostsplit plans do not do this: a -k group name is also a key into the
    Svchost registry list and can carry per-group settings, so reassigning one
    changes more than the token.  The number is still worth reporting, because
    it is the floor the privilege structure alone allows.
    """
    classes = {(s.account, s.sid_type, s.protected, s.own) for s in services}
    cells = {(s.account, s.sid_type, s.protected) for s in services}
    merges = 0
    for cell in cells:
        owns = {c[3] for c in classes if c[:3] == cell}
        full = privmodel.full_set_for(cell[0], cell[1], full_table)
        if None in owns and full in owns:
            merges += 1
    return len(classes) - merges
