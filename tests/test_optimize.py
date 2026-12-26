"""The MILP is only worth trusting if it agrees with exhaustive enumeration."""

import itertools
import random

import pytest

from hostsplit import collect, frontier, optimize, privmodel

ACCOUNT = ("localsystem", 1)
FULL = privmodel.MEASURED_FULL_SETS[ACCOUNT]
POOL = sorted(FULL - privmodel.NEVER_STRIPPED)


def make_instance(sets, weights=None, label="test"):
    weights = weights or [1] * len(sets)
    atoms = [
        optimize.Atom(
            own=None if s is None else frozenset(s),
            weight=w,
            services=[f"svc{i}"] * w,
        )
        for i, (s, w) in enumerate(zip(sets, weights))
    ]
    return optimize.Instance(label=label, account=ACCOUNT[0], sid_type=ACCOUNT[1], atoms=atoms)


def test_identical_declarations_share_one_host_for_free():
    inst = make_instance([POOL[:3], POOL[:3], POOL[:3]])
    assert optimize.solve_exact(inst, 1)[0] == 0


def test_nested_declarations_pay_the_difference():
    # one service needs 1 privilege, the other needs 4; sharing costs the gap
    inst = make_instance([POOL[:1], POOL[:4]])
    assert optimize.solve_exact(inst, 1)[0] == 3
    assert optimize.solve_exact(inst, 2)[0] == 0


def test_disjoint_declarations_pay_both_ways():
    inst = make_instance([POOL[:2], POOL[2:4]])
    assert optimize.solve_exact(inst, 1)[0] == 4


def test_weight_scales_the_cost():
    inst = make_instance([POOL[:1], POOL[:4]], weights=[5, 1])
    assert optimize.solve_exact(inst, 1)[0] == 15


def test_undeclared_service_raises_the_whole_host():
    extra = len(FULL - (frozenset(POOL[:2]) | privmodel.NEVER_STRIPPED))
    inst = make_instance([POOL[:2], None])
    assert optimize.solve_exact(inst, 1)[0] == extra
    assert optimize.solve_exact(inst, 2)[0] == 0


def test_undeclared_services_are_never_charged_themselves():
    inst = make_instance([None, None, None])
    assert optimize.solve_exact(inst, 1)[0] == 0


@pytest.mark.parametrize("seed", range(12))
def test_matches_brute_force_on_random_instances(seed):
    rng = random.Random(seed)
    n = rng.randint(2, 6)
    sets = []
    for _ in range(n):
        if rng.random() < 0.15:
            sets.append(None)
        else:
            k = rng.randint(0, 5)
            sets.append(rng.sample(POOL, k))
    weights = [rng.randint(1, 3) for _ in range(n)]
    inst = make_instance(sets, weights)
    assert optimize.exact_curve(inst) == optimize.brute_force_curve(inst)


def test_curve_is_non_increasing():
    rng = random.Random(99)
    sets = [rng.sample(POOL, rng.randint(1, 6)) for _ in range(7)]
    curve = optimize.exact_curve(make_instance(sets))
    assert all(a >= b for a, b in zip(curve, curve[1:]))
    assert curve[-1] == 0


def test_min_plus_convolution_adds_up():
    a = make_instance([POOL[:1], POOL[:4]], label="a")
    b = make_instance([POOL[:2], POOL[2:4]], label="b")
    curves = [optimize.exact_curve(a), optimize.exact_curve(b)]
    curve = dict(frontier.machine_frontier(curves, [a, b]))
    assert curve[2] == curves[0][0] + curves[1][0]
    assert curve[4] == 0
    # spending the third process where it helps most
    assert curve[3] == min(curves[0][0], curves[1][0])


def _svc(name, own, group="g"):
    return collect.Service(
        name=name, group=group, own=None if own is None else frozenset(own),
        account="localsystem", sid_type=1, protected=0, split_disable=0, dll=None,
    )


def test_build_instances_folds_identical_declarations_into_one_atom():
    instances = frontier.build_instances(
        [_svc("a", POOL[:1]), _svc("b", POOL[:1]), _svc("c", POOL[:4])]
    )
    assert len(instances) == 1
    assert len(instances[0].atoms) == 2
    assert frontier.structural_floor(instances) == 2
    assert optimize.solve_exact(instances[0], 2)[0] == 0


def test_build_instances_splits_incompatible_accounts():
    svcs = [_svc("a", POOL[:1]), _svc("b", POOL[:1])]
    svcs[1] = svcs[1]._replace(account="localservice")
    instances = frontier.build_instances(svcs)
    assert len(instances) == 2
    assert frontier.structural_floor(instances) == 2


def test_undeclared_service_is_its_own_atom():
    instances = frontier.build_instances([_svc("a", POOL[:1]), _svc("b", None)])
    assert len(instances[0].atoms) == 2
    assert frontier.structural_floor(instances) == 2


def test_undeclared_merges_free_with_a_full_declarer():
    """A service declaring everything the account has costs nothing to host
    alongside a service that declares nothing, because neither gains."""
    full = sorted(FULL)
    instances = frontier.build_instances(
        [_svc("full", full), _svc("none", None), _svc("small", POOL[:1])]
    )
    assert len(instances[0].atoms) == 3
    assert frontier.structural_floor(instances) == 2
    curves = [optimize.exact_curve(i) for i in instances]
    assert frontier.zero_excess_floor(curves) == 2
    assert frontier.structural_floor(instances) == frontier.zero_excess_floor(curves)


def test_structural_floor_agrees_with_the_solver_on_random_instances():
    rng = random.Random(7)
    for _ in range(8):
        n = rng.randint(2, 6)
        svcs = []
        for i in range(n):
            if rng.random() < 0.25:
                own = None
            elif rng.random() < 0.25:
                own = sorted(FULL)
            else:
                own = rng.sample(POOL, rng.randint(0, 5))
            svcs.append(_svc(f"s{i}", own))
        instances = frontier.build_instances(svcs)
        curves = [optimize.exact_curve(i) for i in instances]
        assert frontier.structural_floor(instances) == frontier.zero_excess_floor(curves)
