"""Read the live machine: svchost service configuration and running hosts."""

import collections
import ctypes
import ctypes.wintypes as wt
import re
import subprocess
import winreg

from . import privmodel

SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"

Service = collections.namedtuple(
    "Service", "name group own account sid_type protected split_disable dll"
)

_ACCOUNT_FIX = (("nt authority\\", ""), ("nt service\\", "svc:"))


def _normalise_account(raw):
    acct = (raw or "LocalSystem").strip().lower()
    for src, dst in _ACCOUNT_FIX:
        acct = acct.replace(src, dst)
    return acct


def _value(key, name):
    try:
        return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def read_services():
    """Every service configured to run inside svchost.exe.

    `own` is a frozenset of lower-cased privilege names, or None when the
    service declares no RequiredPrivileges value at all.  Two normalisations
    happen here and both matter:

    * The registry spells privilege names inconsistently
      (SeCreatePageFilePrivilege in the registry, SeCreatePagefilePrivilege
      from LookupPrivilegeName), so names are case-folded.
    * SeChangeNotifyPrivilege is never stripped, so declaring it says nothing.
      Folding it into every declaration makes two services that differ only by
      that privilege genuinely interchangeable, which they are.
    """
    root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY)
    out = []
    for i in range(winreg.QueryInfoKey(root)[0]):
        try:
            name = winreg.EnumKey(root, i)
        except OSError:
            break
        try:
            key = winreg.OpenKey(root, name)
        except OSError:
            continue
        image = _value(key, "ImagePath")
        if not isinstance(image, str) or "svchost" not in image.lower():
            continue
        match = re.search(r"-k\s+(\S+)", image)
        raw_priv = _value(key, "RequiredPrivileges")
        dll = None
        try:
            dll = _value(winreg.OpenKey(key, "Parameters"), "ServiceDll")
        except OSError:
            pass
        out.append(
            Service(
                name=name,
                group=(match.group(1).lower() if match else "(ungrouped)"),
                own=None if raw_priv is None else (
                    frozenset(p.lower() for p in raw_priv) | privmodel.NEVER_STRIPPED
                ),
                account=_normalise_account(_value(key, "ObjectName")),
                sid_type=_value(key, "ServiceSidType") or 0,
                protected=_value(key, "LaunchProtected") or 0,
                split_disable=_value(key, "SvcHostSplitDisable") or 0,
                dll=dll,
            )
        )
    return out


# --- live process side -----------------------------------------------------

_K32 = ctypes.WinDLL("kernel32", use_last_error=True)
_ADV = ctypes.WinDLL("advapi32", use_last_error=True)
_QUERY_LIMITED = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_PRIVILEGES = 3


class _LUID(ctypes.Structure):
    _fields_ = [("Low", wt.DWORD), ("High", wt.LONG)]


class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _LUID), ("Attributes", wt.DWORD)]


_K32.OpenProcess.restype = wt.HANDLE
_K32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
_ADV.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
_ADV.GetTokenInformation.argtypes = [
    wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)
]
_ADV.LookupPrivilegeNameW.argtypes = [
    wt.LPCWSTR, ctypes.POINTER(_LUID), wt.LPWSTR, ctypes.POINTER(wt.DWORD)
]


def is_elevated():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def token_privileges(pid):
    """Lower-cased privilege names held by a process token, or None if denied."""
    proc = _K32.OpenProcess(_QUERY_LIMITED, False, pid)
    if not proc:
        return None
    token = wt.HANDLE()
    try:
        if not _ADV.OpenProcessToken(proc, _TOKEN_QUERY, ctypes.byref(token)):
            return None
        need = wt.DWORD(0)
        _ADV.GetTokenInformation(token, _TOKEN_PRIVILEGES, None, 0, ctypes.byref(need))
        buf = ctypes.create_string_buffer(need.value)
        if not _ADV.GetTokenInformation(
            token, _TOKEN_PRIVILEGES, buf, need, ctypes.byref(need)
        ):
            return None
        count = ctypes.cast(buf, ctypes.POINTER(wt.DWORD))[0]
        array = ctypes.cast(
            ctypes.byref(buf, ctypes.sizeof(wt.DWORD)),
            ctypes.POINTER(_LUID_AND_ATTRIBUTES),
        )
        names = set()
        for i in range(count):
            size = wt.DWORD(256)
            name = ctypes.create_unicode_buffer(256)
            if _ADV.LookupPrivilegeNameW(
                None, ctypes.byref(array[i].Luid), name, ctypes.byref(size)
            ):
                names.add(name.value.lower())
        return frozenset(names)
    finally:
        if token:
            _K32.CloseHandle(token)
        _K32.CloseHandle(proc)


def running_hosts():
    """pid -> list of service names, for every live svchost process."""
    out = subprocess.run(
        ["tasklist", "/svc", "/fo", "csv"], capture_output=True, text=True
    ).stdout
    hosts = {}
    for line in out.splitlines():
        if not line.lower().startswith('"svchost'):
            continue
        cols = [c.strip('"') for c in line.split('","')]
        if len(cols) < 3:
            continue
        names = [s.strip() for s in cols[2].split(",") if s.strip() and s != "N/A"]
        hosts[int(cols[1])] = names
    return hosts


def private_working_sets():
    """pid -> private working set in bytes for every live svchost process."""
    script = (
        "Get-CimInstance Win32_PerfRawData_PerfProc_Process "
        "-Filter \"Name like 'svchost%'\" | "
        "Select-Object IDProcess,WorkingSetPrivate | ConvertTo-Json -Compress"
    )
    import json

    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True
    ).stdout
    data = json.loads(out) if out.strip() else []
    if isinstance(data, dict):
        data = [data]
    return {int(r["IDProcess"]): int(r["WorkingSetPrivate"]) for r in data}
