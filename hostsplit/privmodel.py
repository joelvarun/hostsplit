"""The privilege model svchost actually implements.

Derived by reading the token of every live svchost process on a real machine and
comparing it against the registry configuration of the services it hosts.  The
three rules below reproduce 98 of 99 live process tokens exactly; see
verify_model.py for the check.

Rule 1  A host process token holds the union of the RequiredPrivileges declared
        by the services configured into it.
Rule 2  SeChangeNotifyPrivilege is never stripped, declared or not.
Rule 3  If any hosted service omits RequiredPrivileges entirely, nothing is
        stripped: the token keeps the full privilege set of the service account.

Rule 3 is the one that matters.  A single undeclared service raises the whole
host to the account's full set, so co-hosting a two-privilege service with an
undeclared one hands it every privilege LocalSystem has.
"""

NEVER_STRIPPED = frozenset({"sechangenotifyprivilege"})

# Full (unstripped) privilege set per (account, ServiceSidType), measured from
# live tokens of hosts whose services all omit RequiredPrivileges.  collect.py
# re-measures these when running elevated; this table is the fallback.
MEASURED_FULL_SETS = {
    ("localsystem", 1): (
        "seassignprimarytokenprivilege seauditprivilege sebackupprivilege"
        " sechangenotifyprivilege secreateglobalprivilege secreatepagefileprivilege"
        " secreatepermanentprivilege secreatesymboliclinkprivilege sedebugprivilege"
        " sedelegatesessionuserimpersonateprivilege seimpersonateprivilege"
        " seincreasebasepriorityprivilege seincreasequotaprivilege"
        " seincreaseworkingsetprivilege seloaddriverprivilege selockmemoryprivilege"
        " semanagevolumeprivilege seprofilesingleprocessprivilege serestoreprivilege"
        " sesecurityprivilege seshutdownprivilege sesystemenvironmentprivilege"
        " sesystemprofileprivilege sesystemtimeprivilege setakeownershipprivilege"
        " setcbprivilege setimezoneprivilege seundockprivilege"
    ),
    ("localsystem", 0): (
        "sechangenotifyprivilege seincreaseworkingsetprivilege seshutdownprivilege"
        " setimezoneprivilege seundockprivilege"
    ),
    ("localservice", 1): (
        "seassignprimarytokenprivilege seauditprivilege sechangenotifyprivilege"
        " secreateglobalprivilege seimpersonateprivilege seincreasequotaprivilege"
        " seincreaseworkingsetprivilege seshutdownprivilege sesystemtimeprivilege"
        " setimezoneprivilege seundockprivilege"
    ),
    ("networkservice", 1): (
        "seassignprimarytokenprivilege seauditprivilege sechangenotifyprivilege"
        " secreateglobalprivilege seimpersonateprivilege seincreasequotaprivilege"
        " seincreaseworkingsetprivilege seshutdownprivilege setimezoneprivilege"
        " seundockprivilege"
    ),
}
MEASURED_FULL_SETS = {k: frozenset(v.split()) for k, v in MEASURED_FULL_SETS.items()}


def full_set_for(account, sid_type, table=None):
    """Full privilege set for an account, falling back across SID types."""
    table = MEASURED_FULL_SETS if table is None else table
    for key in ((account, sid_type), (account, 1), (account, 0)):
        if key in table:
            return table[key]
    # Unknown account (a per-service NT SERVICE\ identity): assume it is capped
    # by LocalService, the least privileged of the three built-in accounts.
    return table.get(("localservice", 1), NEVER_STRIPPED)


def granted(members, account, sid_type, table=None):
    """Privileges the host token holds when `members` share one process.

    members is a sequence of frozensets, or None for a service that declares no
    RequiredPrivileges at all.
    """
    if any(m is None for m in members):
        return full_set_for(account, sid_type, table)
    out = frozenset().union(*members) if members else frozenset()
    return out | NEVER_STRIPPED


def excess(member, group_grant):
    """Privileges granted to one service beyond what it declared.

    A service that declares nothing has no stated need, so it is never counted
    as over-privileged; it is the thing that over-privileges its neighbours.
    """
    if member is None:
        return frozenset()
    return group_grant - (member | NEVER_STRIPPED)
