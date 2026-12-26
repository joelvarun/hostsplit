"""Check the privilege model against the tokens of live svchost processes.

This is the part that makes the rest trustworthy: if the model cannot predict
the token of a running host, every number downstream is fiction.
"""

import collections

from . import collect, privmodel


def measure_full_sets(services, hosts):
    """Re-measure the unstripped privilege set per (account, SID type).

    A host whose services all omit RequiredPrivileges gets no stripping at all,
    so its token is exactly the account's full set.
    """
    by_name = {s.name.lower(): s for s in services}
    found = {}
    for pid, names in hosts.items():
        svcs = [by_name.get(n.lower()) for n in names]
        if not svcs or any(s is None for s in svcs):
            continue
        if not all(s.own is None for s in svcs):
            continue
        privs = collect.token_privileges(pid)
        if not privs:
            continue
        key = (svcs[0].account, svcs[0].sid_type)
        if key not in found or len(privs) > len(found[key]):
            found[key] = privs
    return found


def verify_live(services, hosts, full_table=None):
    """Predict every live host token and compare with reality."""
    by_name = {s.name.lower(): s for s in services}
    table = full_table or privmodel.MEASURED_FULL_SETS
    result = collections.Counter()
    mismatches = []
    for pid, names in sorted(hosts.items()):
        svcs = [by_name.get(n.lower()) for n in names]
        if not svcs or any(s is None for s in svcs):
            result["unknown_service"] += 1
            continue
        actual = collect.token_privileges(pid)
        if actual is None:
            result["token_denied"] += 1
            continue
        predicted = privmodel.granted(
            [s.own for s in svcs], svcs[0].account, svcs[0].sid_type, table
        )
        if predicted == actual:
            result["exact"] += 1
        else:
            result["mismatch"] += 1
            mismatches.append(
                {
                    "pid": pid,
                    "services": names,
                    "extra_in_token": sorted(actual - predicted),
                    "missing_from_token": sorted(predicted - actual),
                }
            )
    return result, mismatches
