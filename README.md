# hostsplit

Plans which Windows services may share an svchost.exe process, by solving the
privilege cost of every possible grouping exactly instead of choosing between
the two settings Windows ships.

## The problem

Windows runs most of its services inside shared `svchost.exe` host processes.
Which services share a process decides how much privilege each one gets, because
a host process holds one token for everything inside it.

Windows resolves that tradeoff with a single branch. On a machine with 3.5 GB of
RAM or less it uses the `-k` groups it ships, so services share hosts. Above that
it sets `SvcHostSplitDisable` aside and gives almost every service its own
process. There is no third option, and nothing in between is computed.

Both ends are bad in a measurable way. On the machine this was developed on:

* Grouped mode puts 247 services into 81 host processes and hands out **2082
  privilege grants that the receiving service never asked for**.
* Split mode grants nothing extra, but spends **247 processes** doing it, which is
  64 more than the privilege structure actually requires.

The interior of that tradeoff is where the useful answers live, and no tool
computes it.

## What hostsplit does

1. Reads the live service configuration out of the registry: the `-k` group,
   `RequiredPrivileges`, `ObjectName`, `ServiceSidType` and `LaunchProtected` for
   every service hosted by svchost.
2. Checks its model of svchost's privilege behaviour against the tokens of the
   running host processes, so the rest of the numbers rest on observed behaviour
   rather than on documentation.
3. Solves each host group exactly, for every possible process count, as a
   facility location problem over the achievable grant sets.
4. Combines the per-group results into a machine-wide frontier with a min-plus
   convolution, and emits a concrete grouping plan at any point on it.

hostsplit only ever splits a group Windows already defined. It never moves a
service between `-k` groups, because a group name is also a key into the Svchost
registry list and can carry its own settings. It reports the floor that
cross-group reassignment would reach, but does not plan one.

hostsplit reads the system and writes a plan. It does not modify any service.

## The privilege rule, checked against live tokens

The interesting part is that svchost's real behaviour is not the obvious one.
Reading the token of every running host process and comparing it against the
registry gives three rules:

1. A host token holds the union of the `RequiredPrivileges` its services declare.
2. `SeChangeNotifyPrivilege` is never stripped, declared or not.
3. **If any hosted service omits `RequiredPrivileges` entirely, nothing is
   stripped at all** and the token keeps the account's full privilege set.

Rule 3 does the damage. 59 of the 247 services on this machine declare nothing.
One of them in a group raises every other service in that group to all 28
LocalSystem privileges, however modest its own declaration was. In Windows'
shipped `netsvcs` group, `ShellHWDetection` declares 2 privileges and would
receive 28, because `Winmgmt` and four others next to it declare none.

Together the three rules predict **98 of 99 live host tokens exactly**. The
remaining process holds 3 privileges more than predicted, consistent with
svchost computing the union at launch over services that are configured for the
group but not currently running.

The optimizer exploits rule 3 rather than just suffering it: the plan it
produces puts the five undeclared `netsvcs` services in the same host as
`Schedule`, which declares all 28 privileges anyway, so that host costs nothing
even though it grants everything.

## Why this is worth doing

* The baseline is not a straw man. It is what Microsoft ships, and one end of it
  is genuinely optimal: 81 processes is the fewest possible.
* The answer is exact, not heuristic. HiGHS proves optimality at every process
  count, and an exhaustive partition enumeration agrees with the solver on every
  instance small enough to enumerate.
* The input is real. 247 services, 66 groups, read from a running machine, with
  the privilege model validated against that machine's own process tokens.
* The cost of grouping is combinatorial, not nested. Of the 5995 pairs of
  distinct privilege sets on this machine, 4000 are neither disjoint nor nested,
  so there is no cheap ordering trick that gets the answer.

## Architecture

FigJam board: https://www.figma.com/board/CSR0WGzsH2y581svaL6b42

The diagram shows how hostsplit goes from the live registry and the live process
list to a grouping plan, with the token verification step gating everything
downstream of the privilege model.

Algorithm, at the level of one host group:

```mermaid
graph TD
  A["Services in one group, account, SID type, protection"] --> B["Fold identical declarations into atoms"]
  B --> C["Candidate grant sets: the union closure of the atoms"]
  C --> D["Facility location: assign atoms to grant sets, at most k open"]
  D --> E["HiGHS solves to proven optimality"]
  E --> F["Cost curve: least excess at k = 1, 2, 3, ..."]
  F --> G["Min-plus convolution across all 81 groups"]
  G --> H["Machine frontier and the plan at any budget"]
```

The reduction that makes it exact: restricting candidate grant sets to the union
closure of the members' declarations loses nothing. Any real partition maps to a
solution of equal cost by assigning each block to the grant set it actually
produces, and any solution maps back to a partition of no greater cost, so the
two optima coincide.

## Results

![Before vs After](docs/before_after.png)

The metric is **excess privilege grants**: one count for every pair of a service
and a privilege that its host process holds but the service never declared. It
is the thing shared hosting actually costs, and it is exact, not estimated.

The baseline is Windows itself, at both of its settings. Grouped mode reaches
the fewest possible host processes, 81, and pays 2082 excess grants for it.
Split mode pays nothing, and spends 247 processes.

The matched comparison is the right-hand panel: at the same zero excess grants
that split mode achieves, hostsplit needs **183 host processes instead of 247**,
a reduction of 64 processes, or 26 percent, with identical privilege exposure.
The private working set of the live host processes on this machine runs from
140 KB to a median of 570 KB, so removing 64 of them frees at least 8.8 MB and
typically around 36 MB. Memory is the smaller half of the result; the point is
that split mode buys its zero-privilege outcome at a price that is 64 processes
too high.

The left-hand panel is the part Windows never computes. The curve is steep at
the grouped end, so the first few processes are worth far more than the last
ones:

| host processes | excess privilege grants | versus grouped mode |
| --- | --- | --- |
| 81 (Windows grouped) | 2082 | baseline |
| 85 | 1078 | 48 percent less, for 4 more processes |
| 90 | 691 | 67 percent less, for 9 more processes |
| 100 | 398 | 81 percent less |
| 120 | 172 | 92 percent less |
| 183 (hostsplit floor) | 0 | all of it |
| 247 (Windows split) | 0 | all of it, 64 processes later |

Four extra processes remove roughly half the excess privilege on the machine.
That is the decision a RAM threshold cannot express.

If services were also allowed to move between `-k` groups, the zero-excess floor
would fall to 123 processes. hostsplit reports that number but does not plan it,
because reassigning a group name changes more than the token.

## How to run it

Requires Windows and Python 3.9 or later. Run from an elevated prompt to get the
live token verification; without elevation hostsplit falls back to the privilege
table measured here and skips the check.

```
pip install -r requirements.txt
python demo.py
python make_chart.py
```

`demo.py` reads the machine, verifies the model, solves every group, writes
`results.json`, and takes about four minutes on a laptop. `make_chart.py` turns
that file into `docs/before_after.png`.

To look at the frontier or get a plan at a specific budget:

```
python cli.py frontier
python cli.py plan --processes 120
```

To run the correctness checks, which include comparing the solver against
exhaustive enumeration of every partition:

```
python -m pytest tests -q
```

## Example output

From a real run on Windows 11, 247 svchost services:

```
hostsplit: reading live service configuration
  247 services hosted by svchost.exe
  188 declare RequiredPrivileges, 59 do not
  66 distinct -k groups

hostsplit: checking the privilege model against 99 live hosts
  token predicted exactly for 98 of 99 processes
  mismatch pid 10592 ['RasMan']: token holds 3 more than predicted

hostsplit: solving every host group exactly
  81 host cells, 16 with more than one grant set
  netsvcs                                atoms=34 excess  809 -> 0 at k=33  (32.0s)
  localsystemnetworkrestricted           atoms=28 excess  651 -> 0 at k=28 (205.0s)
  localservicenetworkrestricted          atoms= 9 excess  108 -> 0 at k=9    (0.2s)
  localservice                           atoms= 8 excess  133 -> 0 at k=8    (0.1s)
  dcomlaunch                             atoms= 6 excess   90 -> 0 at k=6    (0.1s)
  unistacksvcgroup                       atoms= 4 excess  153 -> 0 at k=4    (0.0s)

Windows grouped mode :  81 processes,  2082 excess privilege grants
Windows split mode   : 247 processes,     0 excess privilege grants
hostsplit zero-excess: 183 processes,     0 excess privilege grants
  (floor if -k groups were also reassigned: 123 processes)

private working set of 100 live hosts: min 140 KB, median 570 KB
64 processes eliminated at zero excess: at least 8.8 MB, typically 36 MB
```

The plan at the floor, showing the three largest hosts it keeps together:

```
  183 hosts, 247 services, 0 excess privilege grants
  unistacksvcgroup       localsystem   9 services,  5 privileges granted, worst excess 0
      CDPUserSvc_1b58a6                +0
      CloudBackupRestoreSvc_1b58a6     +0
      MessagingService_1b58a6          +0
      OneSyncSvc                       +0
      OneSyncSvc_1b58a6                +0
      PimIndexMaintenanceSvc_1b58a6    +0
      UnistoreSvc_1b58a6               +0
      UserDataSvc_1b58a6               +0
      WpnUserService_1b58a6            +0
  netsvcs-1              localsystem   6 services, 28 privileges granted, worst excess 0
      Schedule                         +0
      Winmgmt                          +0
      XblGameSave                      +0
      dcsvc                            +0
      dmwappushservice                 +0
      nvagent                          +0
  ... and 154 hosts running a single service each
```

The `netsvcs-1` host is the rule 3 exploit: five services that declare nothing
and one that declares everything, sharing a host that grants all 28 LocalSystem
privileges at a cost of zero, because none of the six is getting anything it was
not already going to get.

## Notes

* Numbers in this README come from one Windows 11 machine. Service inventories
  differ, so rerun `demo.py` to get yours.
* `exact_curve` stops at the first process count that reaches zero excess, since
  the curve cannot go below it.
* The slowest group on this machine, `localsystemnetworkrestricted`, has 28
  atoms and a candidate pool of 4069 grant sets, and takes about 205 seconds for
  the whole curve.
