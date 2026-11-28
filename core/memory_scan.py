import ctypes
import hashlib
import json
import os
import struct
import subprocess
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from ctypes import wintypes
from datetime import datetime


# ---------------------------------------------------------------------------
# Windows API constants
# ---------------------------------------------------------------------------
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
PROCESS_ALL_ACCESS = 0x1F0FFF

MEM_COMMIT = 0x1000
MEM_FREE = 0x10000

PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
READABLE_PROT = (0x02, 0x04, 0x20, 0x40, 0x80)

MAX_USER_ADDRESS = 0x7FFFFFFF0000
MAX_REGIONS = 50000
SCAN_THREADS = 8


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
_LOG_PATH = os.path.join(os.path.expanduser('~'), 'Documents', 'voidcheck_debug.log')


def _log(msg):
    try:
        with open(_LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(f'{datetime.now().isoformat()} MEM: {msg}\n')
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Win32 API setup
# ---------------------------------------------------------------------------
_K32 = ctypes.windll.kernel32
_PSAPI = ctypes.windll.psapi
_ADVAPI = ctypes.windll.advapi32

_K32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_K32.OpenProcess.restype = wintypes.HANDLE
_K32.CloseHandle.argtypes = [wintypes.HANDLE]
_K32.CloseHandle.restype = wintypes.BOOL
_K32.VirtualQueryEx.argtypes = [
    wintypes.HANDLE, wintypes.LPCVOID, ctypes.c_void_p, ctypes.c_size_t,
]
_K32.VirtualQueryEx.restype = ctypes.c_size_t
_K32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE, wintypes.LPCVOID, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
]
_K32.ReadProcessMemory.restype = wintypes.BOOL
_K32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
_K32.QueryFullProcessImageNameW.restype = wintypes.BOOL
_K32.GetCurrentProcess.argtypes = []
_K32.GetCurrentProcess.restype = wintypes.HANDLE
_K32.OpenProcessToken.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
]
_K32.OpenProcessToken.restype = wintypes.BOOL

if hasattr(_K32, 'K32EnumProcesses'):
    _K32.K32EnumProcesses.argtypes = [
        ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _K32.K32EnumProcesses.restype = wintypes.BOOL
else:
    _K32.K32EnumProcesses = _PSAPI.EnumProcesses

_PSAPI.EnumProcessModules.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE),
    wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
]
_PSAPI.EnumProcessModules.restype = wintypes.BOOL
_PSAPI.GetModuleBaseNameW.argtypes = [
    wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD,
]
_PSAPI.GetModuleBaseNameW.restype = wintypes.DWORD
_PSAPI.GetModuleInformation.argtypes = [
    wintypes.HANDLE, wintypes.HMODULE, ctypes.c_void_p, wintypes.DWORD,
]
_PSAPI.GetModuleInformation.restype = wintypes.BOOL


# ---------------------------------------------------------------------------
# Win32 structures (must be before API argtypes)
# ---------------------------------------------------------------------------
class LUID(ctypes.Structure):
    _fields_ = [
        ("LowPart", wintypes.DWORD),
        ("HighPart", wintypes.LONG),
    ]


_ADVAPI.LookupPrivilegeValueW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID),
]
_ADVAPI.LookupPrivilegeValueW.restype = wintypes.BOOL
_ADVAPI.AdjustTokenPrivileges.argtypes = [
    wintypes.HANDLE, wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD,
    ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
]
_ADVAPI.AdjustTokenPrivileges.restype = wintypes.BOOL


# ---------------------------------------------------------------------------
# Win32 structures
# ---------------------------------------------------------------------------
class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", wintypes.LPVOID),
        ("AllocationBase", wintypes.LPVOID),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", wintypes.LPVOID),
        ("SizeOfImage", wintypes.DWORD),
        ("EntryPoint", wintypes.LPVOID),
    ]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [
        ("PrivilegeCount", wintypes.DWORD),
        ("Luid", LUID),
        ("Attributes", wintypes.DWORD),
    ]


# ---------------------------------------------------------------------------
# Privilege escalation (SeDebugPrivilege)
# ---------------------------------------------------------------------------
_se_debug_enabled = False


def enable_se_debug_privilege():
    global _se_debug_enabled
    if _se_debug_enabled:
        return True

    try:
        kernel32 = ctypes.WinDLL('kernel32')
        advapi32 = ctypes.WinDLL('advapi32')

        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.OpenProcessToken.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
        ]
        kernel32.OpenProcessToken.restype = wintypes.BOOL

        token = wintypes.HANDLE()
        TOKEN_QUERY = 0x0008
        if not kernel32.OpenProcessToken(
            kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
        ):
            return False

        advapi32.LookupPrivilegeValueW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID),
        ]
        advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL

        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, 'SeDebugPrivilege', ctypes.byref(luid)):
            kernel32.CloseHandle(token)
            return False

        SE_PRIVILEGE_ENABLED = 0x00000002
        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Luid = luid
        tp.Attributes = SE_PRIVILEGE_ENABLED

        advapi32.AdjustTokenPrivileges.argtypes = [
            wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(TOKEN_PRIVILEGES),
            wintypes.DWORD, ctypes.POINTER(TOKEN_PRIVILEGES),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

        result = advapi32.AdjustTokenPrivileges(
            token, False, ctypes.byref(tp), ctypes.sizeof(tp), None, None
        )
        kernel32.CloseHandle(token)
        _se_debug_enabled = bool(result)
        return _se_debug_enabled

    except Exception:
        return False


# ---------------------------------------------------------------------------
# Cheat profiles (memory signatures)
# ---------------------------------------------------------------------------
CHEAT_PROFILES = {
    'vape': {
        'name': 'Vape (Lite/Regular)',
        'signatures': [b'vapeclient', b'vape lite', b'blc.client'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'liquidbounce': {
        'name': 'LiquidBounce',
        'signatures': [b'liquidbounce', b'liquidbounceold'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'wurst': {
        'name': 'Wurst',
        'signatures': [b'wurst'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'meteor': {
        'name': 'Meteor Client',
        'signatures': [b'meteorclient'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'future': {
        'name': 'Future Client',
        'signatures': [b'future client'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'rise': {
        'name': 'Rise Client',
        'signatures': [b'rise client'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'impact': {
        'name': 'Impact Client',
        'signatures': [b'impact client'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'aristois': {
        'name': 'Aristois',
        'signatures': [b'aristois'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'novoline': {
        'name': 'Novoline',
        'signatures': [b'novoline'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'tenacity': {
        'name': 'Tenacity',
        'signatures': [b'tenacity'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'astolfo': {
        'name': 'Astolfo',
        'signatures': [b'astolfo'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'flux': {
        'name': 'Flux Client',
        'signatures': [b'flux client'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'inertia': {
        'name': 'Inertia Client',
        'signatures': [b'inertia client'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'entropy': {
        'name': 'Entropy Client',
        'signatures': [b'entropy client'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'sapphire': {
        'name': 'Sapphire Client',
        'signatures': [b'sapphire client'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'doomsday': {
        'name': 'Doomsday',
        'signatures': [b'doomsday'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'artibal2': {
        'name': 'Artibal2 Client',
        'signatures': [b'artibal2', b'artibal'],
        'confidence': 'HIGH',
        'requires_all': False,
    },
    'moon': {
        'name': 'Moon Client',
        'signatures': [b'moon client'],
        'confidence': 'MEDIUM',
        'requires_all': False,
    },
    'lune': {
        'name': 'Lune Client',
        'signatures': [b'lune'],
        'confidence': 'MEDIUM',
        'requires_all': False,
    },
    'dream': {
        'name': 'Dream Client',
        'signatures': [b'dream'],
        'confidence': 'MEDIUM',
        'requires_all': False,
    },
    'sigma': {
        'name': 'Sigma Client',
        'signatures': [b'sigma'],
        'confidence': 'MEDIUM',
        'requires_all': False,
    },
    'generic_general': {
        'name': 'Generic Cheat (Auto/Script)',
        'signatures': [
            b'killaura', b'aimassist', b'autoclicker',
            b'triggerbot', b'reachhack',
        ],
        'confidence': 'LOW',
        'requires_all': False,
    },
}


CHEAT_SIGNATURES = {
    'client_names': [
        b'artibal2', b'artibal', b'doomsday',
        b'liquidbounce', b'novoline', b'nightx', b'vapeclient',
        b'wurst', b'meteorclient', b'impact client', b'aristois',
        b'inertia client', b'future client', b'rise client',
        b'moon client', b'tenacity', b'astolfo', b'flux client',
        b'entropy client', b'sapphire client', b'akrien',
    ],
    'detection_terms': [
        b'cheat', b'hack', b'client.name', b'LiquidBounce', b'Novoline',
        b'ClickGui', b'clickgui', b'killaura', b'aimassist', b'triggerbot',
        b'fastplace', b'fastbreak', b'nofall', b'speedmine', b'antibot',
        b'scaffold', b'fly', b'speed', b'antikb', b'velocity',
    ],
}


# ---------------------------------------------------------------------------
# Java agent detection
# ---------------------------------------------------------------------------
_JAVA_AGENT_TERMS = (
    '-javaagent', '-Xbootclasspath', '-Djava.library.path',
    '-Dfml.ignoreInvalidMinecraftCertificates',
    '-Dfml.ignorePatchDiscrepancies',
)

_AGENT_RISK_KEYWORDS = {
    'critical': ['inject', 'hook', 'classloader', 'transform', 'reflect'],
    'high': ['agent', 'attach', 'instrumentation', 'modify', 'patch'],
}


def detect_java_agent(pid, cmdline):
    if not cmdline:
        return []

    findings = []
    low = cmdline.lower()

    for term in _JAVA_AGENT_TERMS:
        if term.lower() not in low:
            continue

        risk = 'low'
        for level, keywords in _AGENT_RISK_KEYWORDS.items():
            for kw in keywords:
                if kw in low:
                    risk = level
                    break
            if risk != 'low':
                break

        findings.append({
            'term': term,
            'command_line': cmdline[:200],
            'risk': risk,
        })

    return findings


# ---------------------------------------------------------------------------
# Red-name database (from GitHub Gist)
# ---------------------------------------------------------------------------
_RED_NAMES_CACHE = set()
_RED_NAMES_LOADED = False

_RED_NAMES_GIST_URL = (
    'https://gist.githubusercontent.com/'
    'IOPODL/8487494183e47a7e9d66c93a9a54efb0/raw/rednames.txt'
)


def _load_red_names():
    global _RED_NAMES_CACHE, _RED_NAMES_LOADED
    if _RED_NAMES_LOADED:
        return _RED_NAMES_CACHE
    _RED_NAMES_LOADED = True

    urls = [_RED_NAMES_GIST_URL]

    env_url = os.environ.get('HOLYCHECK_CHECKMODS_RED_URL', '')
    if env_url:
        urls.append(env_url)

    env_urls = os.environ.get('HOLYCHECK_CHECKMODS_RED_URLS', '')
    if env_urls:
        urls.extend(u.strip() for u in env_urls.split(';') if u.strip())

    for url in urls:
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'HolyCheck/1.0'})
            with urllib.request.urlopen(req, timeout=15) as resp:
                content = resp.read().decode('utf-8', errors='replace')
            for line in content.splitlines():
                line = line.strip()
                if line and not line.startswith('#'):
                    _RED_NAMES_CACHE.add(line.lower())
        except Exception:
            pass

    _log(f'_load_red_names: loaded {len(_RED_NAMES_CACHE)} cheat names')
    return _RED_NAMES_CACHE


def is_red_name(name):
    if not name:
        return False, None
    red = _load_red_names()
    low = name.lower()
    for cheat in red:
        if cheat in low:
            return True, cheat
    return False, None


# ---------------------------------------------------------------------------
# Module hash verification
# ---------------------------------------------------------------------------
CHEAT_MODULE_HASHES = {}


def compute_file_sha256(filepath, chunk_size=65536):
    sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest()
    except (OSError, PermissionError):
        return None


def verify_module_hashes(module_paths):
    sha256_to_known = {}
    for cid, info in CHEAT_MODULE_HASHES.items():
        for h in info.get('hashes', []):
            sha256_to_known[h] = {
                'id': cid,
                'name': info['name'],
                'confidence': info.get('confidence', 'MEDIUM'),
            }

    if not sha256_to_known:
        return []

    results = []
    for path in module_paths:
        if not os.path.isfile(path):
            continue
        file_hash = compute_file_sha256(path)
        if file_hash and file_hash in sha256_to_known:
            known = sha256_to_known[file_hash]
            results.append({
                'path': path,
                'sha256': file_hash,
                'cheat_id': known['id'],
                'cheat_name': known['name'],
                'confidence': known['confidence'],
            })
    return results


# ---------------------------------------------------------------------------
# Process discovery
# ---------------------------------------------------------------------------
def _find_java_powershell():
    try:
        cmd = [
            'powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass',
            '-Command',
            'Get-CimInstance Win32_Process | '
            'Where-Object { $_.Name -like "*java*" } | '
            'Select-Object ProcessId,CommandLine | ConvertTo-Json',
        ]
        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=15,
            check=False, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if not r.stdout.strip():
            return []

        data = json.loads(r.stdout)
        if not isinstance(data, list):
            data = [data]

        return [
            {'pid': d['ProcessId'], 'cmdline': d.get('CommandLine', '')}
            for d in data
            if d.get('ProcessId', 0) > 4
        ]
    except Exception:
        return []


def _find_java_winapi():
    kernel32 = ctypes.windll.kernel32
    size = 1024

    while True:
        arr = (wintypes.DWORD * size)()
        needed = wintypes.DWORD()

        if not kernel32.K32EnumProcesses(
            ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(needed)
        ):
            return []

        count = needed.value // ctypes.sizeof(wintypes.DWORD)
        if count < size or size >= 65536:
            return _filter_java_pids(kernel32, [arr[i] for i in range(count)])

        size *= 2


def _filter_java_pids(kernel32, pids):
    processes = []
    for pid in pids:
        if pid <= 4:
            continue

        handle = kernel32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
        )
        if not handle:
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            continue

        try:
            buf = ctypes.create_unicode_buffer(260)
            sz = wintypes.DWORD(260)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(sz)):
                name = os.path.basename(buf.value).lower()
                if 'java' in name:
                    processes.append({'pid': pid, 'cmdline': ''})
        finally:
            kernel32.CloseHandle(handle)

    return processes


def _find_java_wmic():
    try:
        r = subprocess.run(
            [
                'wmic', 'process', 'where',
                'name like "%java%"', 'get',
                'ProcessId,CommandLine', '/format:csv',
            ],
            capture_output=True, text=True, timeout=15,
            check=False, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        processes = []
        for line in (r.stdout or '').splitlines():
            if 'CommandLine' in line or 'Node' in line or not line.strip():
                continue
            parts = line.rsplit(',', 1)
            pid_str = parts[-1].strip().strip('"')
            cmd = parts[0].split(',', 1)[-1].rsplit(',', 1)[0].strip().strip('"') if ',' in line else ''
            try:
                pid = int(pid_str)
                if pid > 4:
                    processes.append({'pid': pid, 'cmdline': cmd})
            except (ValueError, IndexError):
                pass
        return processes
    except Exception:
        return []


def find_java_processes():
    processes = _find_java_powershell()
    if not processes:
        with ThreadPoolExecutor(max_workers=1) as ex:
            future = ex.submit(_find_java_winapi)
            try:
                processes = future.result()
            except Exception:
                processes = []
    if not processes:
        processes = _find_java_wmic()
    return processes


# ---------------------------------------------------------------------------
# Process handle management
# ---------------------------------------------------------------------------
def open_process(pid):
    kernel32 = ctypes.windll.kernel32

    for access in [PROCESS_ALL_ACCESS, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, PROCESS_QUERY_LIMITED_INFORMATION]:
        handle = kernel32.OpenProcess(access, False, pid)
        if handle:
            _log(f'open_process PID {pid}: handle={handle}')
            return handle

    _log(f'open_process PID {pid}: FAILED')
    return None


# ---------------------------------------------------------------------------
# Memory enumeration
# ---------------------------------------------------------------------------
def enumerate_memory(handle, pid=None, readable_only=True):
    MEM_COMMIT = 0x1000
    MEM_FREE = 0x10000
    PAGE_GUARD = 0x100
    PAGE_NOACCESS = 0x01
    READABLE_PROT = (0x02, 0x04, 0x20, 0x40, 0x80)
    MIN_REGION_SIZE = 4096
    MAX_REGION_SIZE = 256 * 1024 * 1024
    regions = []
    addr = 0

    _log(f'enumerate_memory PID {pid}: handle={handle} type={type(handle).__name__}')

    while True:
        mbi = MEMORY_BASIC_INFORMATION()
        ret = _K32.VirtualQueryEx(
            handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)
        )
        if ret == 0:
            break

        base = mbi.BaseAddress
        if base is None:
            base_val = 0
        elif isinstance(base, int):
            base_val = base
        else:
            try:
                base_val = base.value if base.value is not None else 0
            except AttributeError:
                base_val = int(base)

        size = mbi.RegionSize
        next_addr = base_val + size if size > 0 else base_val + 4096

        if size == 0:
            if next_addr <= 0 or next_addr >= MAX_USER_ADDRESS:
                break
            addr = next_addr
            continue

        if mbi.State == MEM_COMMIT and base_val > 0:
            if size >= MIN_REGION_SIZE and size <= MAX_REGION_SIZE:
                if not readable_only or (
                    mbi.Protect
                    and (mbi.Protect & PAGE_GUARD) == 0
                    and (mbi.Protect & PAGE_NOACCESS) == 0
                    and mbi.Protect in READABLE_PROT
                ):
                    regions.append({
                        'base': base_val,
                        'size': size,
                        'state': mbi.State,
                        'protect': mbi.Protect,
                    })

        if next_addr <= 0 or next_addr >= MAX_USER_ADDRESS:
            break
        addr = next_addr

        if len(regions) > MAX_REGIONS:
            break

    _log(f'enumerate_memory PID {pid}: total_regions={len(regions)}')
    return regions


def read_memory(handle, address, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = _K32.ReadProcessMemory(
        handle, ctypes.c_void_p(address), buf, size, ctypes.byref(got)
    )
    if ok and got.value > 0:
        return buf.raw[:got.value]
    return None


# ---------------------------------------------------------------------------
# Module enumeration
# ---------------------------------------------------------------------------
def enum_modules(handle):
    psapi = ctypes.windll.psapi
    try:
        h_mods = (wintypes.HMODULE * 4096)()
        needed = wintypes.DWORD()

        if not psapi.EnumProcessModules(
            handle, h_mods, ctypes.sizeof(h_mods), ctypes.byref(needed)
        ):
            return []

        count = needed.value // ctypes.sizeof(wintypes.HMODULE)
        modules = []
        for i in range(count):
            mod = h_mods[i]
            name_buf = ctypes.create_unicode_buffer(260)
            psapi.GetModuleBaseNameW(handle, mod, name_buf, 260)

            mod_info = MODULEINFO()
            psapi.GetModuleInformation(
                handle, mod, ctypes.byref(mod_info), ctypes.sizeof(mod_info)
            )

            modules.append({
                'name': name_buf.value or '',
                'base': hex(mod_info.lpBaseOfDll) if mod_info.lpBaseOfDll else '',
                'size': mod_info.SizeOfImage,
            })

        return modules
    except Exception:
        return []


def detect_hidden_modules(handle, visible_modules):
    visible_names = {m['name'].lower() for m in visible_modules}

    try:
        all_mods = (wintypes.HMODULE * 1024)()
        needed = wintypes.DWORD()
        psapi = ctypes.windll.psapi

        if not psapi.EnumProcessModules(
            handle, all_mods, ctypes.sizeof(all_mods), ctypes.byref(needed)
        ):
            return []

        count = needed.value // ctypes.sizeof(wintypes.HMODULE)
        hidden = []

        for i in range(count):
            mod = all_mods[i]
            name_buf = ctypes.create_unicode_buffer(260)
            psapi.GetModuleBaseNameW(handle, mod, name_buf, 260)
            name = (name_buf.value or '').lower()

            if name and name not in visible_names:
                mod_info = MODULEINFO()
                psapi.GetModuleInformation(
                    handle, mod, ctypes.byref(mod_info), ctypes.sizeof(mod_info)
                )
                hidden.append({
                    'name': name_buf.value,
                    'base': hex(mod_info.lpBaseOfDll) if mod_info.lpBaseOfDll else '',
                    'size': mod_info.SizeOfImage,
                })

        return hidden
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Cheat identification
# ---------------------------------------------------------------------------
def identify_cheats(findings):
    detected = []
    matched_profiles = set()
    all_sigs = [f.get('signature', '').encode('latin-1') for f in findings]

    # Check against known cheat profiles
    for profile_id, profile in CHEAT_PROFILES.items():
        if profile_id in matched_profiles:
            continue

        required = profile.get('signatures', [])
        if profile.get('requires_all'):
            matched = all(
                any(psig in sig for sig in all_sigs)
                for psig in required
            )
        else:
            min_match = profile.get('min_match', 1)
            match_count = sum(
                1 for psig in required
                if any(psig in sig for sig in all_sigs)
            )
            matched = match_count >= min_match

        if matched:
            matched_profiles.add(profile_id)
            detected.append({
                'profile': profile['name'],
                'id': profile_id,
                'confidence': profile['confidence'],
            })

    # Check against red-name database
    for f in findings:
        sig = f.get('signature', '')
        hit, cheat = is_red_name(sig)
        if hit and cheat not in matched_profiles:
            matched_profiles.add(cheat)
            detected.append({
                'profile': f'RedName: {cheat}',
                'id': cheat,
                'confidence': 'HIGH',
            })

    return detected


# ---------------------------------------------------------------------------
# Memory scanning helpers
# ---------------------------------------------------------------------------
def _utf16_variants(bts):
    le = bytearray()
    be = bytearray()
    for b in bts:
        le.extend([b, 0])
        be.extend([0, b])
    return [bytes(le), bytes(be)]


def _search_variants(sig):
    variants = {sig}

    for v in _utf16_variants(sig):
        if v != sig:
            variants.add(v)

    if not sig:
        return list(variants)

    first = sig[0]
    if 97 <= first <= 122:
        cap = bytes([first - 32]) + sig[1:]
        variants.add(cap)
        for v in _utf16_variants(cap):
            variants.add(v)
    if 65 <= first <= 90:
        low = bytes([first + 32]) + sig[1:]
        variants.add(low)
        for v in _utf16_variants(low):
            variants.add(v)

    return list(variants)


def scan_memory_region(handle, region, signatures):
    findings = []
    CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB (was 32 MB, too slow for 5000+ regions)
    base = region['base']
    size = region['size']
    offset = 0

    while offset < size:
        chunk_size = min(size - offset, CHUNK_SIZE)
        data = read_memory(handle, base + offset, chunk_size)

        if data and len(data) > 0:
            for cat, sigs in signatures.items():
                for sig in sigs:
                    for variant in _search_variants(sig):
                        pos = 0
                        while True:
                            p = data.find(variant, pos)
                            if p == -1:
                                break
                            findings.append({
                                'address': hex(base + offset + p),
                                'signature': sig.decode('latin-1', 'replace'),
                                'category': cat,
                            })
                            pos = p + 1

        offset += chunk_size

    return findings


# ---------------------------------------------------------------------------
# Injection detection
# ---------------------------------------------------------------------------
_DLL_API_GROUPS = {
    'process_mem': [
        'OpenProcess', 'VirtualAllocEx', 'WriteProcessMemory',
        'CreateRemoteThread', 'ReadProcessMemory',
    ],
    'hook': ['SetWindowsHookEx', 'CallNextHookEx', 'UnhookWindowsHookEx'],
    'inject': ['LoadLibraryA', 'GetProcAddress', 'LdrLoadDll', 'LdrUnloadDll'],
    'input': [
        'GetAsyncKeyState', 'GetKeyState', 'keybd_event',
        'mouse_event', 'SendInput',
    ],
    'debug': [
        'DebugActiveProcess', 'DebugSetProcessKillOnExit', 'WaitForDebugEvent',
    ],
}

_INJECTION_RISK = {
    'inject': 'high',
    'process_mem': 'high',
}


def detect_injection(handle, modules, mem_regions=None):
    indicators = []
    if mem_regions is None:
        mem_regions = enumerate_memory(handle)

    for r in mem_regions:
        if not (r['state'] & MEM_COMMIT and r['protect'] in READABLE_PROT):
            continue
        if r['size'] > 1024 * 1024:
            continue

        data = read_memory(handle, r['base'], min(r['size'], 4096))
        if not data:
            continue

        max_risk = 'low'
        matched_groups = []

        for api_group, apis in _DLL_API_GROUPS.items():
            for api in apis:
                if api.encode() in data:
                    group_risk = _INJECTION_RISK.get(api_group, 'medium')
                    if group_risk == 'high' or (
                        group_risk == 'medium' and max_risk == 'low'
                    ):
                        max_risk = group_risk
                    if api_group not in matched_groups:
                        matched_groups.append(api_group)
                    break

        if matched_groups:
            indicators.append({
                'type': f'suspicious_region_{"_".join(matched_groups)}',
                'address': hex(r['base']),
                'size': r['size'],
                'risk': max_risk,
            })

    return indicators


def detect_hidden_processes():
    return []


# ---------------------------------------------------------------------------
# Main entry point: full memory forensics
# ---------------------------------------------------------------------------
def full_memory_forensics(scan_minecraft_only=True, progress_cb=None):
    _log('full_memory_forensics start')
    enable_se_debug_privilege()

    if progress_cb:
        progress_cb(0, 'finding Java processes...')

    processes = find_java_processes()
    _log(f'find_java_processes returned {len(processes)} procs')

    if not processes:
        _log('no java processes found, returning early')
        return {
            'timestamp': datetime.now().isoformat(),
            'java_processes': [],
            'findings': [],
            'cheat_detected': False,
            'overall_risk': 'none',
        }

    if progress_cb:
        progress_cb(10, f'found {len(processes)} Java processes')

    java_pids = [p for p in processes if p['pid'] > 4]
    results = []
    all_findings = []
    all_detected_profiles = set()
    total = len(java_pids)

    for idx, proc in enumerate(java_pids):
        pid = proc['pid']
        cmdline = proc.get('cmdline', '')

        handle = open_process(pid)
        _log(f'PID {pid}: open_process handle={handle}')

        if not handle:
            _log(f'PID {pid}: cannot open, skipping')
            if progress_cb:
                pct = 10 + int(((idx + 1) / total) * 80)
                progress_cb(pct, f'PID {pid}: cannot open')
            continue

        try:
            proc_result = _analyze_process(
                handle, pid, cmdline, idx, total, progress_cb
            )
            results.append(proc_result)
            all_findings.extend(proc_result['memory_findings'])

            for c in _identify_process_cheats(proc_result):
                all_detected_profiles.add(c['id'])
        finally:
            _K32.CloseHandle(handle)

    # Determine overall risk level
    has_high_cheat = any(
        CHEAT_PROFILES.get(cid, {}).get('confidence') == 'HIGH'
        for cid in all_detected_profiles
    )
    has_tech_indicator = any(
        len(r.get('hidden_modules', [])) > 0 or
        any(i.get('risk') in ('high', 'critical') for i in r.get('injection_indicators', [])) or
        any(a.get('risk') in ('high', 'critical') for a in r.get('java_agent', []))
        for r in results
    )

    cheat_detected = bool(has_high_cheat or (all_detected_profiles and has_tech_indicator))

    if cheat_detected:
        overall_risk = 'critical' if has_high_cheat else 'high'
    elif has_tech_indicator:
        overall_risk = 'high'
    elif all_findings:
        overall_risk = 'low'
    else:
        overall_risk = 'none'

    _log(f'full_memory_forensics done: {len(results)} findings, cheat={cheat_detected}, risk={overall_risk}')

    if progress_cb:
        progress_cb(100, 'memory forensics complete')

    return {
        'timestamp': datetime.now().isoformat(),
        'java_processes': java_pids,
        'findings': results,
        'cheat_detected': cheat_detected,
        'overall_risk': overall_risk,
    }


def _analyze_process(handle, pid, cmdline, idx, total, progress_cb):
    kernel32 = ctypes.windll.kernel32

    # Get process name
    buf = ctypes.create_unicode_buffer(260)
    sz = wintypes.DWORD(260)
    name = ''
    if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(sz)):
        name = os.path.basename(buf.value)
    _log(f'PID {pid}: name={name}')

    if progress_cb:
        pct = 10 + int(((idx + 0.1) / total) * 80)
        progress_cb(pct, f'PID {pid}: enumerating modules...')

    # Enumerate modules and memory regions
    modules = enum_modules(handle)
    _log(f'PID {pid}: enum_modules returned {len(modules)} modules')

    mem_regions = enumerate_memory(handle, pid)
    _log(f'PID {pid}: enumerate_memory returned {len(mem_regions)} regions')

    # Scan memory regions for cheat signatures (multithreaded)
    sig_findings = []
    total_regions = len(mem_regions)
    pid_pct_start = 10 + int((idx / total) * 80)
    pid_pct_range = int(((idx + 1) / total) * 80) - pid_pct_start

    _log(f'PID {pid}: scanning {total_regions} regions with {SCAN_THREADS} threads...')

    completed = [0]
    lock = threading.Lock()

    def _scan_one(region):
        result = scan_memory_region(handle, region, CHEAT_SIGNATURES)
        with lock:
            completed[0] += 1
            cnt = completed[0]
        if progress_cb and cnt % 50 == 0:
            sub = int((cnt / total_regions) * pid_pct_range)
            progress_cb(pid_pct_start + sub, f'PID {pid}: scanned {cnt}/{total_regions}...')
        return result

    with ThreadPoolExecutor(max_workers=SCAN_THREADS) as pool:
        futures = [pool.submit(_scan_one, r) for r in mem_regions]
        for fut in futures:
            try:
                sig_findings.extend(fut.result())
            except Exception:
                pass

    _log(f'PID {pid}: scan_memory_region found {len(sig_findings)} sig findings')

    if progress_cb:
        progress_cb(pid_pct_start + pid_pct_range, f'PID {pid}: analyzing...')

    # Additional detection methods
    hidden = detect_hidden_modules(handle, modules)
    _log(f'PID {pid}: hidden={len(hidden)} injection indicators')

    injection = detect_injection(handle, modules, mem_regions=mem_regions)
    _log(f'PID {pid}: injection={len(injection)}')

    java_agent = detect_java_agent(pid, cmdline)
    _log(f'PID {pid}: java_agent={len(java_agent)}')

    return {
        'pid': pid,
        'name': name,
        'modules': modules,
        'memory_findings': sig_findings,
        'hidden_modules': hidden,
        'injection_indicators': injection,
        'java_agent': java_agent,
        'cheat_detected': False,  # Updated after identification
    }


def _identify_process_cheats(proc_result):
    cheats = identify_cheats(proc_result['memory_findings'])
    _log(f'PID {proc_result["pid"]}: identify_cheats={[c["id"] for c in cheats]}')
    proc_result['cheat_detected'] = len(cheats) > 0
    return cheats


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------
def process_list():
    processes = find_java_processes()
    return [
        {'pid': p['pid'], 'cmdline': p.get('cmdline', '')[:200]}
        for p in processes
    ]
