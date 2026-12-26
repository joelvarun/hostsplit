r"""Exact minimum excess privilege for one host group at every process budget.

A group of services that may legally share a process is an `Instance`.  Pick a
partition of its members into at most k processes; each process grants the set
privmodel.granted() returns, and every member pays for whatever that set holds
beyond its own declaration.  Minimising the total is a facility location
problem whose facilities are the achievable grant sets:

    minimise  sum_a  w_a * |U(a) \ own_a|
    s.t.      at most k distinct grant sets are opened
              an atom may only use a grant set that contains its own

Restricting facilities to the union closure of the members' declarations loses
nothing.  Any realisable partition maps to a solution of equal cost (assign
each block to the grant set it actually produces), and any solution maps back
to a partition of no greater cost, so the two optima coincide.

HiGHS proves optimality; the assignment variables stay continuous because for a
fixed set of open facilities the cheapest assignment is already integral.
"""

import collections
import itertools

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import coo_matrix

from . import privmodel

Instance = collections.namedtuple("Instance", "label account sid_type atoms")
Atom = collections.namedtuple("Atom", "own weight services")


def union_closure(sets):
    """Every set reachable by unioning the given sets together."""
    seen = set(sets)
    frontier = set(sets)
    while frontier:
        fresh = set()
        for a in frontier:
            for b in sets:
                merged = a | b
                if merged not in seen:
                    fresh.add(merged)
        seen |= fresh
        frontier = fresh
    return seen


def facilities_for(inst, full_table=None):
    """Candidate grant sets for an instance, cheapest first."""
    declared = [a.own | privmodel.NEVER_STRIPPED for a in inst.atoms if a.own is not None]
    pool = union_closure(declared) if declared else set()
    if any(a.own is None for a in inst.atoms):
        pool.add(privmodel.full_set_for(inst.account, inst.sid_type, full_table))
    return sorted(pool, key=len)


def _cost(atom, facility):
    if atom.own is None:
        return 0
    return atom.weight * len(facility - (atom.own | privmodel.NEVER_STRIPPED))


def _allowed(atom, facility, full):
    if atom.own is None:
        return facility == full
    return (atom.own | privmodel.NEVER_STRIPPED) <= facility


def solve_exact(inst, k, full_table=None):
    """Minimum total excess grants using at most k processes.

    Returns (objective, groups) where groups is a list of atom-index lists.
    """
    atoms = inst.atoms
    facs = facilities_for(inst, full_table)
    full = privmodel.full_set_for(inst.account, inst.sid_type, full_table)
    allowed = [[j for j, f in enumerate(facs) if _allowed(a, f, full)] for a in atoms]
    n_fac = len(facs)
    pairs = [(i, j) for i, row in enumerate(allowed) for j in row]
    index = {p: n for n, p in enumerate(pairs)}
    n_var = n_fac + len(pairs)

    obj = np.zeros(n_var)
    for (i, j), n in index.items():
        obj[n_fac + n] = _cost(atoms[i], facs[j])

    rows, cols, vals, low, high = [], [], [], [], []
    r = 0
    for i in range(len(atoms)):                      # each atom assigned once
        for j in allowed[i]:
            rows.append(r); cols.append(n_fac + index[(i, j)]); vals.append(1.0)
        low.append(1.0); high.append(1.0); r += 1
    for (i, j), n in index.items():                  # only to an open facility
        rows += [r, r]; cols += [n_fac + n, j]; vals += [1.0, -1.0]
        low.append(-np.inf); high.append(0.0); r += 1
    for j in range(n_fac):                           # process budget
        rows.append(r); cols.append(j); vals.append(1.0)
    low.append(0.0); high.append(float(k)); r += 1

    integrality = np.zeros(n_var)
    integrality[:n_fac] = 1
    res = milp(
        c=obj,
        constraints=LinearConstraint(
            coo_matrix((vals, (rows, cols)), shape=(r, n_var)), low, high
        ),
        integrality=integrality,
        bounds=Bounds(0, 1),
        options={"presolve": True},
    )
    if res.status != 0:
        raise RuntimeError(f"{inst.label}: solver status {res.status}: {res.message}")

    buckets = collections.defaultdict(list)
    for (i, j), n in index.items():
        if res.x[n_fac + n] > 0.5:
            buckets[j].append(i)
    return int(round(res.fun)), [sorted(v) for v in buckets.values()]


def true_excess(inst, groups, full_table=None):
    """Excess grants actually produced by a partition, straight from the model."""
    total = 0
    for block in groups:
        members = [inst.atoms[i].own for i in block]
        grant = privmodel.granted(members, inst.account, inst.sid_type, full_table)
        for i in block:
            atom = inst.atoms[i]
            total += atom.weight * len(privmodel.excess(atom.own, grant))
    return total


def exact_curve(inst, full_table=None, progress=None):
    """min excess for k = 1 .. len(atoms), each proven optimal."""
    curve = []
    for k in range(1, len(inst.atoms) + 1):
        value, groups = solve_exact(inst, k, full_table)
        checked = true_excess(inst, groups, full_table)
        assert checked == value, f"{inst.label} k={k}: {checked} != {value}"
        curve.append(value)
        if progress:
            progress(inst, k, value)
        if value == 0:
            curve.extend([0] * (len(inst.atoms) - k))
            break
    return curve


def _partitions(items):
    if not items:
        yield []
        return
    first, rest = items[0], items[1:]
    for part in _partitions(rest):
        for i in range(len(part)):
            yield part[:i] + [[first] + part[i]] + part[i + 1:]
        yield [[first]] + part


def brute_force_curve(inst, full_table=None):
    """Reference curve by enumerating every partition.  Small instances only."""
    best = [None] * len(inst.atoms)
    for part in _partitions(list(range(len(inst.atoms)))):
        cost = true_excess(inst, part, full_table)
        k = len(part) - 1
        if best[k] is None or cost < best[k]:
            best[k] = cost
    out, running = [], None
    for value in best:
        running = value if running is None else min(running, value)
        out.append(running)
    return out
