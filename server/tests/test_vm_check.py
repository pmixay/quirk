"""VM / sandbox detection (stage ``vm_check``) on realistic evidence sets.

Each scenario mirrors what the agent reports on that kind of machine. Plain
Windows PCs (VBS / WSL2 / Docker hosts, VirtualBox / VMware hosts, cheap
custom PCs, Surface, ARM64) must never reach warning or detect; default
guests of every hypervisor must be detected; hardened setups land on warning
or detect depending on what is left.
"""

from __future__ import annotations

import base64
import struct

from quirk_server.analysis import STAGE_TITLES, vm
from quirk_server.plan import PLAN
from quirk_server.report import score, verdict_for

# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------

GUEST_PRIV = (0x00002E7F, 0x003B8030)  # Hyper-V child partition (Linux dmesg "privilege flags")
ROOT_PRIV = (0x00003FFF, 0x002BB9FF)  # root: CreatePartitions (bit 0) and CpuManagement (bit 12) set


def sig_leaf(base: int, sig: bytes, top: int) -> dict:
    ebx, ecx, edx = struct.unpack("<III", sig.ljust(12, b"\0"))
    return {"leaf": base, "subleaf": 0, "eax": top, "ebx": ebx, "ecx": ecx, "edx": edx}


def leaf(n: int, eax: int = 0, ebx: int = 0, ecx: int = 0, edx: int = 0) -> dict:
    return {"leaf": n, "subleaf": 0, "eax": eax, "ebx": ebx, "ecx": ecx, "edx": edx}


def cpu(*, brand: str = "AMD Ryzen 7 5800X 8-Core Processor", vendor: str = "AuthenticAMD", hv_bit: bool = False,
        leaves: list[dict] | None = None) -> dict:
    return {"supported": True, "vendor": vendor, "brand": brand, "max_basic_leaf": 16, "hypervisor_bit": hv_bit,
            "leaves": [leaf(1, 0xA20F12)] + (leaves or [])}


def hyperv_cpu(priv: tuple[int, int], *, nested: bool = False, extra: list[dict] | None = None, brand: str | None = None) -> dict:
    leaves = [sig_leaf(0x40000000, b"Microsoft Hv", 0x4000000C), leaf(0x40000001, 0x31237648),
              leaf(0x40000003, priv[0], priv[1], 2, 0xBFFFFBB2), leaf(0x40000004, 0x1E2C if nested else 0x0E2C)]
    return cpu(brand=brand or "12th Gen Intel(R) Core(TM) i7-12700K", vendor="GenuineIntel", hv_bit=True,
               leaves=leaves + (extra or []))


def timing(cpuid_median: int, baseline: int = 300, rdtsc: int = 32) -> dict:
    return {"samples": 200, "rdtsc": {"min": rdtsc, "median": rdtsc + 2, "p90": rdtsc + 6},
            "cpuid": {"min": int(cpuid_median * 0.9), "median": cpuid_median, "p90": int(cpuid_median * 1.2)},
            "baseline": {"min": baseline - 20, "median": baseline, "p90": baseline + 30}, "baseline_ops": 100}


def smbios(**fields) -> dict:
    return {"available": True, "version": "3.4", **fields}


def acpi(sig: str, oem: str, table: str, creator: str = "AMI", markers: list[str] | None = None) -> dict:
    return {"signature": sig, "oem_id": oem, "oem_table_id": table, "creator_id": creator, "length": 512, "markers": markers or []}


def dev(iid: str, desc: str = "", cls: str = "", service: str = "") -> dict:
    hwid = iid.rsplit("\\", 1)[0]
    return {"instance_id": iid, "description": desc, "friendly_name": "", "class": cls, "service": service,
            "manufacturer": "", "hardware_ids": [hwid]}


def pci(ven: str, did: str, desc: str, cls: str = "System", service: str = "") -> dict:
    return dev(f"PCI\\VEN_{ven}&DEV_{did}&SUBSYS_00000000&REV_00\\3&267A616A&0&{ven[:2]}", desc, cls, service)


def svc(name: str, state: str = "running", driver: bool = True) -> dict:
    return {"name": name, "display_name": name, "driver": driver, "state": state}


def nic(desc: str, mac: str, pnp: str, gateway: bool = True) -> dict:
    return {"guid": "{0}", "description": desc, "mac": mac, "if_type": 6, "has_gateway": gateway, "pnp_instance_id": pnp}


def sz(name: str, text: str, kind: int = 1) -> dict:
    data = (text + "\0").encode("utf-16-le")
    return {"name": name, "kind": kind, "data": base64.b64encode(data).decode(), "data_len": len(data)}


def dword(name: str, value: int) -> dict:
    return {"name": name, "kind": 4, "data": base64.b64encode(struct.pack("<I", value)).decode(), "data_len": 4}


def key(path: str, *values: dict) -> dict:
    return {"path": path, "last_write_filetime": 0, "values": list(values), "error": None}


def missing(path: str) -> dict:
    return {"path": path, "last_write_filetime": 0, "values": [], "error": "not_found"}


def registry(*keys: dict) -> list[dict]:
    present = {k["path"].lower() for k in keys}
    absent = [missing(p) for p in [*vm.GUEST_KEYS, *vm.HOST_KEYS] if p.lower() not in present]
    return [{"user_sid": "S-1-5-21-1", "keys": list(keys) + absent, "truncated": False, "errors": []}]


def host(*, cpus: int = 16, ram: int = 32768, disk_gb: int = 1000, user: str = "steve", arch: str = "x64",
         session: str = "Console", remote: bool = False) -> dict:
    return {"native_arch": arch, "firmware_type": "uefi", "logical_cpus": cpus, "ram_mb": ram, "system_disk_bytes": disk_gb * 10**9,
            "username": user, "user_profile": f"C:\\Users\\{user}", "computer_name": "DESKTOP-7Q2M1X", "remote_session": remote,
            "session_name": session}


#: Devices of a real desktop (Alder Lake + RTX 3070 + Realtek 2.5G + Samsung NVMe).
REAL_DEVICES = [
    pci("8086", "4668", "Intel(R) Host Bridge/DRAM Registers"),
    pci("8086", "7AA3", "Intel(R) SMBus Controller"),
    pci("8086", "7AE0", "Intel(R) USB 3.20 eXtensible Host Controller", "USB", "USBXHCI"),
    pci("10DE", "2484", "NVIDIA GeForce RTX 3070", "Display", "nvlddmkm"),
    pci("10DE", "228B", "High Definition Audio Controller", "MEDIA", "HDAudBus"),
    pci("10EC", "8125", "Realtek PCIe 2.5GbE Family Controller", "Net", "rt640x64"),
    pci("144D", "A80A", "Standard NVM Express Controller", "SCSIAdapter", "stornvme"),
    pci("8086", "7A84", "Intel(R) LPC Controller"),
    pci("8086", "7ABD", "Intel(R) PCI Express Root Port"),
    pci("8086", "7AB8", "Intel(R) PCI Express Root Port"),
    pci("8086", "7A88", "Intel(R) Serial IO I2C Host Controller"),
    pci("8086", "7AD0", "Intel(R) Smart Sound Technology"),
    pci("8086", "7AF0", "Intel(R) Wi-Fi 6E AX211 160MHz", "Net", "Netwtw10"),
    dev("SCSI\\DISK&VEN_NVME&PROD_SAMSUNG_SSD_980\\5&1A2B3C&0&000000", "Samsung SSD 980 PRO 1TB", "DiskDrive", "disk"),
    dev("ACPI\\PNP0A08\\0", "PCI Express Root Complex", "System", "pci"),
    dev("ROOT\\BASICRENDER\\0000", "Microsoft Basic Render Driver", "System", "BasicRender"),
]
REAL_ADAPTER = nic("Realtek PCIe 2.5GbE Family Controller", "04-7C-16-AA-BB-CC", "PCI\\VEN_10EC&DEV_8125&SUBSYS_7D251462&REV_05\\4&2B6A&0&00E4")
REAL_SMBIOS = smbios(bios_vendor="American Megatrends International, LLC.", bios_version="1.A0", bios_date="11/09/2023",
                     system_manufacturer="Micro-Star International Co., Ltd.", system_product="MS-7D25", system_version="1.0",
                     system_serial="To be filled by O.E.M.", system_sku="To be filled by O.E.M.", system_family="To be filled by O.E.M.",
                     board_manufacturer="Micro-Star International Co., Ltd.", board_product="PRO Z690-A WIFI DDR4(MS-7D25)",
                     chassis_manufacturer="Micro-Star International Co., Ltd.", chassis_type=3,
                     processor_manufacturer="Intel(R) Corporation", processor_version="12th Gen Intel(R) Core(TM) i7-12700K",
                     memory_devices=["Kingston | KF3200C16D4/16GX", "Kingston | KF3200C16D4/16GX"],
                     strings=["Default string", "To be filled by O.E.M.", "J1A1", "CPU FAN", "ALASKA"])
REAL_ACPI = [acpi("FACP", "ALASKA", "A M I"), acpi("APIC", "ALASKA", "A M I"), acpi("DSDT", "ALASKA", "A M I", "INTL"),
             acpi("FPDT", "ALASKA", "A M I"), acpi("MCFG", "ALASKA", "A M I", "MSFT"), acpi("SSDT", "INTEL", "PtidDevc", "INTL")]
REAL_BIOS_KEYS = [
    key("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", sz("BIOSVendor", "American Megatrends International, LLC."),
        sz("SystemManufacturer", "Micro-Star International Co., Ltd."), sz("SystemProductName", "MS-7D25"),
        sz("BaseBoardProduct", "PRO Z690-A WIFI DDR4(MS-7D25)"), sz("SystemSKU", "To be filled by O.E.M.")),
    key("HKLM\\HARDWARE\\DESCRIPTION\\System", sz("SystemBiosVersion", "ALASKA - 1072009", 7)),
    key("HKLM\\HARDWARE\\ACPI\\DSDT\\ALASKA"), key("HKLM\\HARDWARE\\ACPI\\DSDT\\ALASKA\\A_M_I_"),
]
#: Inbox Hyper-V guest components exist (stopped) on every Windows install.
INBOX_STOPPED = [svc(n, "stopped", d) for n, d in (("vmicheartbeat", False), ("vmickvpexchange", False), ("vmicshutdown", False),
                                                   ("vmictimesync", False), ("vmicvss", False), ("storvsc", True), ("netvsc", True),
                                                   ("hyperkbd", True), ("HyperVideo", True))]


def real_pc(**over) -> dict:
    raw = {"kind": "vm_check", "cpu": cpu(), "timing": timing(160), "smbios": REAL_SMBIOS, "acpi": REAL_ACPI,
           "devices": list(REAL_DEVICES), "devices_truncated": False,
           "services": [svc("nvlddmkm"), svc("rt640x64"), svc("Dhcp", driver=False)] + INBOX_STOPPED,
           "processes": ["explorer.exe", "javaw.exe", "discord.exe", "steam.exe", "svchost.exe"],
           "adapters": [REAL_ADAPTER], "registry": registry(*REAL_BIOS_KEYS), "host": host(), "errors": []}
    raw.update(over)
    return raw


def findings(raw: dict) -> list[dict]:
    return vm.analyze(raw).to_dict()["findings"]


def levels(raw: dict) -> list[str]:
    return [f["severity"] for f in findings(raw)]


def stage_score(raw: dict) -> int:
    return score([(f["severity"], f"vm_check:{f['category']}") for f in findings(raw)])


def assert_clean(raw: dict) -> None:
    fs = findings(raw)
    assert not [f for f in fs if f["severity"] != "info"], fs
    assert verdict_for(stage_score(raw)) == "clean", fs


def the_detect(raw: dict) -> dict:
    fs = [f for f in findings(raw) if f["severity"] == "detect"]
    assert len(fs) == 1, findings(raw)
    return fs[0]


def no_dash(fs: list[dict]) -> None:
    for f in fs:
        for text in (f["title"], f["detail"]):
            assert "\u2014" not in text and "\u00b7" not in text, text


# ---------------------------------------------------------------------------
# Plan / protocol wiring
# ---------------------------------------------------------------------------


def test_vm_check_runs_first_with_a_complete_spec():
    assert PLAN[0].kind == "vm_check"
    assert STAGE_TITLES["vm_check"] == "Virtual machine"
    spec = PLAN[0].build(None)
    assert spec["kind"] == "vm_check" and spec["timing_samples"] > 0
    assert all(set(r) == {"keys", "max_depth", "max_keys", "max_values_per_key", "max_value_bytes"} for r in spec["registry"])
    keys = [k for r in spec["registry"] for k in r["keys"]]
    assert "HKLM\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters" in keys
    assert "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS" in keys
    assert "QEMU0002" in spec["acpi_markers"]


def test_empty_result_is_clean():
    assert findings({"kind": "vm_check"}) == []


# ---------------------------------------------------------------------------
# Plain Windows: must stay clean
# ---------------------------------------------------------------------------


def test_windows11_vbs_wsl2_docker_host_is_clean():
    """VBS + HVCI + WSL2 + Docker Desktop + Windows Sandbox feature: the OS is
    the Hyper-V root partition. Hypervisor bit, "Microsoft Hv", slow CPUID,
    00:15:5D vEthernet adapters, mounted VHDX / ISO and the stopped inbox
    Hyper-V guest services must not count."""
    raw = real_pc(
        cpu=hyperv_cpu(ROOT_PRIV),
        timing=timing(2400),
        devices=REAL_DEVICES + [
            dev("ROOT\\VMS_MP\\0000", "Hyper-V Virtual Ethernet Adapter", "Net", "VMSMP"),
            dev("ROOT\\VMS_MP\\0001", "Hyper-V Virtual Ethernet Adapter #2", "Net", "VMSMP"),
            dev("ROOT\\VMS_VSMP\\0000", "Hyper-V Virtual Switch Extension Adapter", "Net", "VMSVSM"),
            dev("ROOT\\VID\\0000", "Microsoft Hyper-V Virtualization Infrastructure Driver", "System", "Vid"),
            dev("ROOT\\VMBUS\\0000", "Microsoft Hyper-V Virtual Machine Bus Provider", "System", "vmbusr"),
            dev("ROOT\\VPCIVSP\\0000", "Microsoft Hyper-V PCI Server", "System", "vpcivsp"),
            dev("SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK\\2&1F4ADFFE&0&000001", "Microsoft Virtual Disk", "DiskDrive", "disk"),
            dev("SCSI\\CDROM&VEN_MSFT&PROD_VIRTUAL_DVD-ROM\\2&1F4ADFFE&0&000002", "Microsoft Virtual DVD-ROM", "CDROM", "cdrom"),
            dev("ROOT\\VDRVROOT\\0000", "Microsoft Virtual Drive Enumerator", "System", "vdrvroot"),
        ],
        services=[svc("nvlddmkm"), svc("vmbusr"), svc("vmbus"), svc("Vid"), svc("VMSMP"), svc("hvservice"),
                  svc("vmcompute", driver=False), svc("vmms", driver=False), svc("WslService", driver=False),
                  svc("LxssManager", driver=False), svc("com.docker.service", driver=False), svc("CmService", driver=False),
                  svc("hns", driver=False), svc("HvHost", driver=False)] + INBOX_STOPPED,
        processes=["explorer.exe", "javaw.exe", "vmmem", "vmmemwsl", "vmwp.exe", "vmcompute.exe", "wslservice.exe",
                   "docker desktop.exe", "com.docker.backend.exe"],
        adapters=[REAL_ADAPTER,
                  nic("Hyper-V Virtual Ethernet Adapter", "00-15-5D-A1-B2-C3", "ROOT\\VMS_MP\\0000", gateway=False),
                  nic("Hyper-V Virtual Ethernet Adapter #2", "00-15-5D-0F-1E-2D", "ROOT\\VMS_MP\\0001", gateway=False)],
        registry=registry(*REAL_BIOS_KEYS,
                          key("HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", dword("EnableVirtualizationBasedSecurity", 1)),
                          key("HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                              dword("Enabled", 1))),
    )
    assert_clean(raw)
    a = vm.assess(raw)
    assert a.cpu.hv_root and not a.cpu.hv_guest and a.level is None
    rep = vm.analyze(raw).to_dict()
    assert dict(rep["summary"])["Hypervisor"].startswith("Hyper-V root partition")
    infos = [f["title"] for f in rep["findings"]]
    assert infos == ["Virtualization software is installed on this PC"]
    detail = rep["findings"][0]["detail"]
    assert "WSL" in detail and "Docker Desktop" in detail


def test_virtualbox_and_vmware_host_is_info_only():
    """A real PC that hosts VirtualBox and VMware Workstation (with a VM
    running): host-only / vmnet adapters (0A:00:27, 00:50:56 on ROOT\\), host
    drivers, VMCI host device and captured USB devices are context only."""
    raw = real_pc(
        devices=REAL_DEVICES + [
            dev("ROOT\\NET\\0000", "VirtualBox Host-Only Ethernet Adapter", "Net", "VBoxNetAdp6"),
            dev("USB\\VID_046D&PID_C52B\\5&2F1A&0&3", "VirtualBox USB", "USB", "VBoxUSB"),
            dev("ROOT\\VMWARE\\0000", "VMware Virtual Ethernet Adapter for VMnet1", "Net", "VMnetAdapter"),
            dev("ROOT\\VMWARE\\0001", "VMware Virtual Ethernet Adapter for VMnet8", "Net", "VMnetAdapter"),
            dev("ROOT\\VMWVMCIHOSTDEV\\0000", "VMware VMCI Host Device", "System", "vmci"),
        ],
        services=[svc("nvlddmkm"), svc("VBoxSup"), svc("VBoxNetLwf"), svc("VBoxUSBMon"), svc("VBoxNetAdp6"), svc("VBoxUSB"),
                  svc("VBoxSDS", "stopped", False), svc("vmx86"), svc("hcmon"), svc("VMnetAdapter"), svc("VMnetBridge"),
                  svc("VMnetuserif"), svc("vmci"), svc("vsock"), svc("vmrawdsk", "stopped"), svc("VMAuthdService", driver=False),
                  svc("VMUSBArbService", driver=False), svc("VMnetDHCP", driver=False)] + INBOX_STOPPED,
        processes=["explorer.exe", "javaw.exe", "virtualbox.exe", "vboxsvc.exe", "virtualboxvm.exe", "vmware.exe",
                   "vmware-vmx.exe", "vmware-authd.exe", "vmnat.exe"],
        adapters=[REAL_ADAPTER,
                  nic("VirtualBox Host-Only Ethernet Adapter", "0A-00-27-00-00-0D", "ROOT\\NET\\0000", gateway=False),
                  nic("VMware Virtual Ethernet Adapter for VMnet8", "00-50-56-C0-00-08", "ROOT\\VMWARE\\0001", gateway=False),
                  nic("VMware Virtual Ethernet Adapter for VMnet1", "00-50-56-C0-00-01", "ROOT\\VMWARE\\0000", gateway=False)],
        registry=registry(*REAL_BIOS_KEYS, key("HKLM\\SOFTWARE\\Oracle\\VirtualBox", sz("InstallDir", "C:\\Program Files\\Oracle\\VirtualBox\\")),
                          key("HKLM\\SOFTWARE\\VMware, Inc.\\VMware Workstation", sz("InstallPath", "C:\\Program Files (x86)\\VMware\\"))),
    )
    assert_clean(raw)
    titles = [f["title"] for f in findings(raw)]
    assert titles == ["Virtualization software is installed on this PC", "A virtual machine was running during the check"]
    detail = findings(raw)[0]["detail"]
    assert "VirtualBox" in detail and "VMware Workstation" in detail
    ignored = [e for e in vm.assess(raw).evidence if e.family == "mac"]
    assert ignored and all(e.note for e in ignored)


def test_cheap_custom_pc_with_placeholder_strings_is_clean():
    """2 cores, 4 GB, 64 GB disk, "To be filled by O.E.M." / "System
    manufacturer", no GPU driver, no thermal zone / fan / battery, an old
    RTL8139 PCI card, Q35-era chipset ids: weak context only, no finding."""
    raw = real_pc(
        smbios=smbios(bios_vendor="American Megatrends Inc.", bios_version="0401", system_manufacturer="System manufacturer",
                      system_product="System Product Name", system_serial="System Serial Number", board_manufacturer="ASUSTeK Computer INC.",
                      board_product="P5KPL-AM", strings=["To be filled by O.E.M.", "Default string"]),
        devices=[pci("8086", "29C0", "Intel(R) 82G33/G31/P35/P31 Express DRAM Controller"),
                 pci("8086", "2918", "Intel(R) ICH9 LPC Interface Controller"),
                 pci("10EC", "8139", "Realtek RTL8139/810x Family Fast Ethernet NIC", "Net", "RTL8023xp"),
                 pci("1002", "9442", "Microsoft Basic Display Adapter", "Display", "BasicDisplay"),
                 dev("SCSI\\DISK&VEN_KINGSTON&PROD_SA400S37120G\\4&1", "KINGSTON SA400S37120G", "DiskDrive", "disk")],
        adapters=[nic("Realtek RTL8139/810x Family Fast Ethernet NIC", "00-1A-92-3B-4C-5D", "PCI\\VEN_10EC&DEV_8139&SUBSYS_813910EC&REV_10\\4&1")],
        host=host(cpus=2, ram=4096, disk_gb=64),
        timing=timing(210, baseline=320),
    )
    assert findings(raw) == []
    weak = [e for e in vm.assess(raw).evidence if e.strength == vm.WEAK]
    assert len(weak) >= 4


def test_surface_and_arm64_emulation_are_clean():
    surface = real_pc(smbios=smbios(bios_vendor="Microsoft Corporation", bios_version="15.11.140", system_manufacturer="Microsoft Corporation",
                                    system_product="Surface Pro 9", system_family="Surface", board_manufacturer="Microsoft Corporation",
                                    board_product="Surface Pro 9"),
                      cpu=hyperv_cpu(ROOT_PRIV))
    assert_clean(surface)
    assert findings(surface) == []
    # x64 emulation on ARM64 (Snapdragon): emulated CPUID must not count.
    arm = real_pc(host=host(arch="arm64"), cpu=hyperv_cpu(GUEST_PRIV, brand="Virtual CPU @ 3.40GHz"), timing=timing(5000))
    assert_clean(arm)
    assert all(e.note for e in vm.assess(arm).evidence if e.family == "cpuid")


def test_hidden_hypervisor_timing_alone_is_not_reported():
    """Bare-metal hypervisors of security products (Kaspersky, Avast) hide the
    hypervisor bit but CPUID still exits: timing alone stays silent."""
    raw = real_pc(timing=timing(2600))
    a = vm.assess(raw)
    assert [e.family for e in a.evidence if e.strength == vm.MEDIUM] == ["timing"]
    assert a.level is None and findings(raw) == []


def test_root_partition_ignores_hyperv_guest_looking_artifacts():
    """Even if a Hyper-V host showed VMBus children, running integration
    services or a 00:15:5D adapter on VMBus, they are not counted while CPUID
    says root partition and the firmware is real."""
    raw = real_pc(
        cpu=hyperv_cpu(ROOT_PRIV), timing=timing(2400),
        devices=REAL_DEVICES + [dev("VMBUS\\{F8615163-DF3E-46C5-913F-F2D2F965ED0E}\\{1A2B}", "Microsoft Hyper-V Network Adapter", "Net", "netvsc")],
        services=[svc("vmicheartbeat", driver=False), svc("netvsc")],
        adapters=[REAL_ADAPTER, nic("Microsoft Hyper-V Network Adapter", "00-15-5D-01-02-03", "VMBUS\\{F8615163-DF3E-46C5-913F-F2D2F965ED0E}\\{1A2B}")],
        registry=registry(*REAL_BIOS_KEYS, key("HKLM\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters", sz("HostName", "X"))),
    )
    assert_clean(raw)
    hv = [e for e in vm.assess(raw).evidence if e.vendor == "Hyper-V"]
    assert hv and all(e.note.startswith("ignored: this PC is a Hyper-V host") for e in hv)


def test_remote_desktop_session_is_info():
    raw = real_pc(host=host(remote=True, session="RDP-Tcp#3"))
    assert_clean(raw)
    assert [f["title"] for f in findings(raw)] == ["Scanner runs in a Remote Desktop session"]


# ---------------------------------------------------------------------------
# Default guests: detect
# ---------------------------------------------------------------------------


def virtualbox_guest() -> dict:
    return {
        "kind": "vm_check",
        "cpu": cpu(hv_bit=True, leaves=[sig_leaf(0x40000000, b"VBoxVBoxVBox", 0x40000006)]),
        "timing": timing(1900),
        "smbios": smbios(version="2.5", bios_vendor="innotek GmbH", bios_version="VirtualBox", bios_date="12/01/2006",
                         system_manufacturer="innotek GmbH", system_product="VirtualBox", system_version="1.2", system_serial="0",
                         system_family="Virtual Machine", board_manufacturer="Oracle Corporation", board_product="VirtualBox",
                         chassis_manufacturer="Oracle Corporation", oem_strings=["vboxVer_7.0.12", "vboxRev_159484"],
                         strings=["innotek GmbH", "VirtualBox", "Oracle Corporation", "vboxVer_7.0.12", "vboxRev_159484"]),
        "acpi": [acpi("FACP", "VBOX", "VBOXFACP", "ASL"), acpi("APIC", "VBOX", "VBOXAPIC", "ASL"), acpi("DSDT", "VBOX", "VBOXBIOS", "INTL")],
        "devices": [pci("8086", "1237", "Intel 82441FX Pentium(R) Pro Processor to PCI bridge"),
                    pci("8086", "7000", "Intel 82371SB PCI to ISA bridge"),
                    pci("80EE", "CAFE", "VirtualBox Guest Service", "System", "VBoxGuest"),
                    pci("15AD", "0405", "VirtualBox Graphics Adapter (WDDM)", "Display", "VBoxWddm"),
                    pci("8086", "100E", "Intel(R) PRO/1000 MT Desktop Adapter", "Net", "E1G60"),
                    pci("106B", "003F", "Standard OpenHCD USB Host Controller", "USB", "usbohci"),
                    pci("8086", "2829", "Standard SATA AHCI Controller", "HDC", "storahci"),
                    dev("SCSI\\DISK&VEN_VBOX&PROD_HARDDISK\\4&2617AEAE&0&000000", "VBOX HARDDISK", "DiskDrive", "disk"),
                    dev("SCSI\\CDROM&VEN_VBOX&PROD_CD-ROM\\4&2617AEAE&0&010000", "VBOX CD-ROM", "CDROM", "cdrom"),
                    dev("USB\\VID_80EE&PID_0021\\5&1", "USB Input Device", "HIDClass", "HidUsb")],
        "services": [svc("VBoxGuest"), svc("VBoxMouse"), svc("VBoxSF"), svc("VBoxWddm"), svc("VBoxService", driver=False)] + INBOX_STOPPED,
        "processes": ["explorer.exe", "vboxservice.exe", "vboxtray.exe", "javaw.exe"],
        "adapters": [nic("Intel(R) PRO/1000 MT Desktop Adapter", "08-00-27-4F-2A-11", "PCI\\VEN_8086&DEV_100E&SUBSYS_001E8086&REV_02\\3&267A616A&0&18")],
        "registry": registry(key("HKLM\\HARDWARE\\DESCRIPTION\\System", sz("SystemBiosVersion", "VBOX   - 1", 7),
                                 sz("VideoBiosVersion", "Oracle VM VirtualBox VBE Adapter version 7.0.12", 7)),
                             key("HKLM\\SOFTWARE\\Oracle\\VirtualBox Guest Additions", sz("Version", "7.0.12")),
                             key("HKLM\\HARDWARE\\ACPI\\DSDT\\VBOX__"), key("HKLM\\HARDWARE\\ACPI\\DSDT\\VBOX__\\VBOXBIOS")),
        "host": host(cpus=2, ram=4096, disk_gb=50, user="user"),
        "errors": [],
    }


def test_virtualbox_guest_is_detected():
    raw = virtualbox_guest()
    f = the_detect(raw)
    assert f["title"] == "Scanner is running inside a virtual machine (VirtualBox)"
    for word in ("innotek", "PCI\\VEN_80EE", "VBoxGuest", "vboxservice.exe", "08-00-27"):
        assert word in f["detail"], word
    a = vm.assess(raw)
    assert {"firmware", "pci", "devices", "drivers", "tools", "mac", "cpuid"} <= set(a.strong)
    assert verdict_for(stage_score(raw)) == "cheater"
    assert "Hardware profile typical of a virtual machine" in [x["title"] for x in findings(raw)]
    no_dash(findings(raw))


def vmware_guest() -> dict:
    return {
        "kind": "vm_check",
        "cpu": cpu(brand="Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz", vendor="GenuineIntel", hv_bit=True,
                   leaves=[sig_leaf(0x40000000, b"VMwareVMware", 0x40000010), leaf(0x40000010, 2904000, 66000)]),
        "timing": timing(1600),
        "smbios": smbios(bios_vendor="VMware, Inc.", bios_version="VMW71.00V.21100432.B64.2301110304", system_manufacturer="VMware, Inc.",
                         system_product="VMware7,1", system_serial="VMware-56 4d 8a 1b 7c 2e 3f 40-9a 51 b2 c3 d4 e5 f6 07",
                         board_manufacturer="Intel Corporation", board_product="440BX Desktop Reference Platform",
                         chassis_manufacturer="No Enclosure", memory_devices=["VMware Virtual RAM | VMW-8192MB"]),
        "acpi": [acpi("FACP", "VMWARE", "EFIFACP", "VMW"), acpi("APIC", "VMWARE", "EFIAPIC", "VMW"),
                 acpi("WAET", "VMWARE", "VMW WAET", "VMW"), acpi("DSDT", "PTLTD", "Custom", "MSFT")],
        "devices": [pci("8086", "7190", "Intel 82443BX Pentium(R) II Processor to PCI Bridge"),
                    pci("8086", "7110", "Intel 82371AB/EB PCI to ISA bridge (ISA mode)"),
                    pci("15AD", "0405", "VMware SVGA 3D", "Display", "vm3dmp"),
                    pci("15AD", "0740", "VMware VMCI Bus Device", "System", "vmci"),
                    pci("15AD", "07A0", "PCI Express Root Port", "System", "pci"),
                    pci("15AD", "07B0", "vmxnet3 Ethernet Adapter", "Net", "vmxnet3ndis6"),
                    pci("15AD", "07C0", "VMware PVSCSI Controller", "SCSIAdapter", "pvscsi"),
                    dev("SCSI\\DISK&VEN_VMWARE&PROD_VIRTUAL_DISK\\5&1982005&0&000000", "VMware Virtual disk SCSI Disk Device", "DiskDrive", "disk"),
                    dev("SCSI\\CDROM&VEN_NECVMWAR&PROD_VMWARE_SATA_CD01\\5&2", "NECVMWar VMware SATA CD01", "CDROM", "cdrom"),
                    dev("USB\\VID_0E0F&PID_0003&MI_00\\7&1", "USB Input Device", "HIDClass", "HidUsb")],
        "services": [svc("vm3dmp"), svc("vmci"), svc("vmhgfs"), svc("vmmouse"), svc("vmusbmouse"), svc("vmxnet3ndis6"), svc("pvscsi"),
                     svc("vsock"), svc("VMTools", driver=False), svc("VGAuthService", driver=False), svc("vmvss", "stopped", False)] + INBOX_STOPPED,
        "processes": ["explorer.exe", "vmtoolsd.exe", "vm3dservice.exe", "vgauthservice.exe"],
        "adapters": [nic("vmxnet3 Ethernet Adapter", "00-0C-29-AB-CD-EF", "PCI\\VEN_15AD&DEV_07B0&SUBSYS_07B015AD&REV_01\\FF565000B0")],
        "registry": registry(key("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", sz("SystemManufacturer", "VMware, Inc."), sz("SystemProductName", "VMware7,1")),
                             key("HKLM\\SOFTWARE\\VMware, Inc.\\VMware Tools", sz("InstallPath", "C:\\Program Files\\VMware\\VMware Tools\\")),
                             key("HKLM\\HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0",
                                 sz("Identifier", "VMware  Virtual disk    2.0"))),
        "host": host(cpus=4, ram=8192, disk_gb=60, user="admin"),
        "errors": [],
    }


def test_vmware_guest_is_detected():
    raw = vmware_guest()
    f = the_detect(raw)
    assert f["title"] == "Scanner is running inside a virtual machine (VMware)"
    assert "VMwareVMware" in f["detail"] or "VMware7,1" in f["detail"]
    assert {"firmware", "pci", "devices", "drivers", "tools", "mac", "cpuid"} <= set(vm.assess(raw).strong)
    no_dash(findings(raw))


def hyperv_guest(*, cpu_data: dict | None = None) -> dict:
    vmbus = "VMBUS\\{%s}\\{9C9A7F1B-4A2C-4D3E-8F10-1A2B3C4D5E6F}"
    return {
        "kind": "vm_check",
        "cpu": cpu_data or hyperv_cpu(GUEST_PRIV),
        "timing": timing(2200),
        "smbios": smbios(bios_vendor="Microsoft Corporation", bios_version="Hyper-V UEFI Release v4.1", system_manufacturer="Microsoft Corporation",
                         system_product="Virtual Machine", system_version="Hyper-V UEFI Release v4.1",
                         system_serial="0000-0001-2345-6789-0123-4567-89", system_family="Virtual Machine",
                         board_manufacturer="Microsoft Corporation", board_product="Virtual Machine", chassis_manufacturer="Microsoft Corporation"),
        "acpi": [acpi("FACP", "VRTUAL", "MICROSFT", "MSFT"), acpi("WAET", "VRTUAL", "MICROSFT", "MSFT"),
                 acpi("DSDT", "MSFTVM", "DSDT01", "MSFT", markers=["VMBus"])],
        "devices": [dev("ACPI\\MSFT1000\\0", "Microsoft Hyper-V Virtual Machine Bus", "System", "vmbus"),
                    dev(vmbus % "F8615163-DF3E-46C5-913F-F2D2F965ED0E", "Microsoft Hyper-V Network Adapter", "Net", "netvsc"),
                    dev(vmbus % "BA6163D9-04A1-4D29-B605-72E2FFB1DC7F", "Microsoft Hyper-V SCSI Controller", "SCSIAdapter", "storvsc"),
                    dev(vmbus % "DA0A7802-E377-4AAC-8E77-0558EB1073F8", "Microsoft Hyper-V Video", "Display", "HyperVideo"),
                    dev(vmbus % "57164F39-9115-4E78-AB55-382F3BD5422D", "Microsoft Hyper-V Heartbeat", "System", ""),
                    dev("SCSI\\DISK&VEN_MSFT&PROD_VIRTUAL_DISK\\000000", "Microsoft Virtual Disk", "DiskDrive", "disk")],
        "services": [svc("vmicheartbeat", driver=False), svc("vmickvpexchange", driver=False), svc("vmicshutdown", driver=False),
                     svc("vmictimesync", driver=False), svc("vmicvss", driver=False), svc("storvsc"), svc("netvsc"), svc("hyperkbd"),
                     svc("HyperVideo"), svc("vmbus")],
        "processes": ["explorer.exe", "javaw.exe"],
        "adapters": [nic("Microsoft Hyper-V Network Adapter", "00-15-5D-01-0A-0B", vmbus % "F8615163-DF3E-46C5-913F-F2D2F965ED0E")],
        "registry": registry(key("HKLM\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters", sz("HostName", "HV-HOST01.lan"),
                                 sz("PhysicalHostName", "HV-HOST01"), sz("VirtualMachineName", "Win11-clean"))),
        "host": host(cpus=4, ram=8192, disk_gb=127, user="player"),
        "errors": [],
    }


def test_hyperv_guest_is_detected():
    raw = hyperv_guest()
    f = the_detect(raw)
    assert f["title"] == "Scanner is running inside a virtual machine (Hyper-V)"
    assert "child partition" in f["detail"] and "HV-HOST01" in f["detail"]
    a = vm.assess(raw)
    assert a.cpu.hv_guest and not a.hv_gate
    assert {"firmware", "devices", "drivers", "tools", "mac", "cpuid"} <= set(a.strong)


def test_hyperv_guest_running_vbs_itself_is_still_detected():
    """A Windows 11 guest with VBS on (nested virtualization exposed) boots its
    own hypervisor and becomes a root partition. With the nested flag, and even
    without it (firmware says "Virtual Machine"), guest artifacts count."""
    for nested in (True, False):
        raw = hyperv_guest(cpu_data=hyperv_cpu(ROOT_PRIV, nested=nested))
        a = vm.assess(raw)
        assert a.cpu.hv_root and not a.hv_gate
        f = the_detect(raw)
        assert "nested" in f["detail"].lower()
        assert ("cpuid" in a.strong) == nested


def qemu_guest() -> dict:
    return {
        "kind": "vm_check",
        "cpu": hyperv_cpu(GUEST_PRIV, brand="Common KVM processor", extra=[sig_leaf(0x40000100, b"KVMKVMKVM", 0x40000101)]),
        "timing": timing(3100),
        "smbios": smbios(version="3.0", bios_vendor="EFI Development Kit II / OVMF", bios_version="4.2023.08-3", system_manufacturer="QEMU",
                         system_product="Standard PC (Q35 + ICH9, 2009)", system_version="pc-q35-8.1", processor_manufacturer="QEMU",
                         processor_version="pc-q35-8.1", memory_devices=["QEMU | Not Specified"]),
        "acpi": [acpi("FACP", "BOCHS", "BXPC", "BXPC"), acpi("APIC", "BOCHS", "BXPC", "BXPC"), acpi("WAET", "BOCHS", "BXPC", "BXPC"),
                 acpi("DSDT", "BOCHS", "BXPC", "BXPC", markers=["QEMU0002"])],
        "devices": [pci("8086", "29C0", "Intel(R) 82G33/G31/P35/P31 Express DRAM Controller"),
                    pci("8086", "2918", "Intel(R) ICH9 LPC Interface Controller"),
                    pci("1AF4", "1041", "Red Hat VirtIO Ethernet Adapter", "Net", "netkvm"),
                    pci("1AF4", "1048", "Red Hat VirtIO SCSI pass-through controller", "SCSIAdapter", "vioscsi"),
                    pci("1AF4", "1045", "VirtIO Balloon Driver", "System", "BALLOON"),
                    pci("1B36", "000C", "PCI Express Root Port", "System", "pci"),
                    pci("1234", "1111", "Microsoft Basic Display Adapter", "Display", "BasicDisplay"),
                    dev("ACPI\\QEMU0002\\0", "QEMU FwCfg Device", "System", "fwcfg"),
                    dev("SCSI\\DISK&VEN_QEMU&PROD_QEMU_HARDDISK\\00000", "QEMU QEMU HARDDISK SCSI Disk Device", "DiskDrive", "disk"),
                    dev("USB\\VID_0627&PID_0001\\28754-0000:00:04.0-1", "USB Input Device", "HIDClass", "HidUsb")],
        "services": [svc("netkvm"), svc("vioscsi"), svc("BALLOON"), svc("fwcfg"), svc("vioser"), svc("QEMU-GA", driver=False)] + INBOX_STOPPED,
        "processes": ["explorer.exe", "qemu-ga.exe", "blnsvr.exe"],
        "adapters": [nic("Red Hat VirtIO Ethernet Adapter", "52-54-00-12-34-56", "PCI\\VEN_1AF4&DEV_1041&SUBSYS_11001AF4&REV_01\\3&13C0B0C5&0&90")],
        "registry": registry(),
        "host": host(cpus=4, ram=8192, disk_gb=64, user="Administrator"),
        "errors": [],
    }


def test_qemu_kvm_guest_is_detected():
    raw = qemu_guest()
    f = the_detect(raw)
    assert f["title"] == "Scanner is running inside a virtual machine (QEMU/KVM)"
    a = vm.assess(raw)
    assert {"firmware", "pci", "devices", "drivers", "tools", "mac", "cpuid"} <= set(a.strong)
    texts = " ".join(e.text for e in a.evidence)
    assert "KVMKVMKVM" in texts and "Common KVM processor" in texts and "QEMU0002" in texts


def test_windows_sandbox_is_detected():
    vmbus = "VMBUS\\{%s}\\{1}"
    raw = {
        "kind": "vm_check", "cpu": hyperv_cpu(GUEST_PRIV), "timing": timing(2000),
        "smbios": smbios(bios_vendor="Microsoft Corporation", bios_version="Hyper-V UEFI Release v4.1",
                         system_manufacturer="Microsoft Corporation", system_product="Virtual Machine"),
        "devices": [dev(vmbus % "F8615163-DF3E-46C5-913F-F2D2F965ED0E", "Microsoft Hyper-V Network Adapter", "Net", "netvsc"),
                    dev(vmbus % "BA6163D9-04A1-4D29-B605-72E2FFB1DC7F", "Microsoft Hyper-V SCSI Controller", "SCSIAdapter", "storvsc")],
        "services": [svc("CExecSvc", driver=False), svc("netvsc"), svc("storvsc")],
        "processes": ["explorer.exe", "cexecsvc.exe"],
        "adapters": [nic("Microsoft Hyper-V Network Adapter", "00-15-5D-5A-6B-7C", vmbus % "F8615163-DF3E-46C5-913F-F2D2F965ED0E")],
        "registry": registry(), "host": host(user="WDAGUtilityAccount", cpus=4, ram=4096, disk_gb=40), "errors": [],
    }
    f = the_detect(raw)
    assert f["title"] == "Scanner is running inside Windows Sandbox"
    assert "WDAGUtilityAccount" in f["detail"]
    # Only the sandbox user and the child partition: still conclusive.
    minimal = {"kind": "vm_check", "cpu": hyperv_cpu(GUEST_PRIV), "host": host(user="WDAGUtilityAccount")}
    assert the_detect(minimal)["title"] == "Scanner is running inside Windows Sandbox"


def test_cloud_vm_is_detected():
    raw = {"kind": "vm_check", "cpu": cpu(hv_bit=True, leaves=[sig_leaf(0x40000000, b"KVMKVMKVM", 0x40000001)]),
           "smbios": smbios(bios_vendor="Amazon EC2", system_manufacturer="Amazon EC2", system_product="g4dn.xlarge"),
           "devices": [pci("1D0F", "EC20", "Amazon Elastic Network Adapter (ENA)", "Net", "ena"),
                       pci("1D0F", "8061", "Standard NVM Express Controller", "SCSIAdapter", "stornvme")],
           "host": host()}
    assert the_detect(raw)["title"] == "Scanner is running inside a virtual machine (Amazon EC2)"


# ---------------------------------------------------------------------------
# Hardened setups
# ---------------------------------------------------------------------------


def hardened_vmware(*, extras: bool) -> dict:
    """VMware with SMBIOS.reflectHost (host's Dell strings), hypervisor.cpuid.v0
    = FALSE (hypervisor bit hidden), VMwareHardenedLoader-style patched ACPI
    OEM ids, no VMware Tools, MAC changed, e1000e NIC, renamed disk. The
    emulated platform (VMware PCI ids, 440BX chipset) cannot be changed."""
    raw = {
        "kind": "vm_check",
        "cpu": cpu(brand="Intel(R) Core(TM) i9-13900K", vendor="GenuineIntel", hv_bit=False,
                   leaves=[leaf(0x40000000, 0x20, 0x756E6547, 0x6C65746E, 0x49656E69)]),
        "smbios": smbios(bios_vendor="Dell Inc.", bios_version="1.21.0", system_manufacturer="Dell Inc.", system_product="OptiPlex 7090",
                         system_serial="8XK2LM3", board_manufacturer="Dell Inc.", board_product="0J37VM"),
        "devices": [pci("8086", "7190", "Intel 82443BX Pentium(R) II Processor to PCI Bridge"),
                    pci("8086", "7110", "Intel 82371AB/EB PCI to ISA bridge (ISA mode)"),
                    pci("15AD", "0405", "Microsoft Basic Display Adapter", "Display", "BasicDisplay"),
                    pci("15AD", "0740", "Base System Device", "Unknown", ""),
                    pci("15AD", "07A0", "PCI Express Root Port", "System", "pci"),
                    pci("8086", "10D3", "Intel(R) 82574L Gigabit Network Connection", "Net", "e1i68x64"),
                    dev("SCSI\\DISK&VEN_NVME&PROD_SAMSUNG_SSD_980\\5&1", "Samsung SSD 980 1TB", "DiskDrive", "disk")],
        "services": [svc("e1i68x64")] + INBOX_STOPPED,
        "processes": ["explorer.exe", "javaw.exe"],
        "adapters": [nic("Intel(R) 82574L Gigabit Network Connection", "B8-CA-3A-11-22-33", "PCI\\VEN_8086&DEV_10D3&SUBSYS_07D015AD&REV_00\\FF5")],
        "registry": registry(key("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", sz("SystemManufacturer", "Dell Inc."))),
        "host": host(cpus=8, ram=16384, disk_gb=256),
        "errors": [],
    }
    if extras:
        # The WAET table survives string patching, the boot-time registry
        # copy still has the real OEM id, and CPUID exits are measurable.
        raw["acpi"] = [acpi("FACP", "DELL", "CBX3", "MSFT"), acpi("WAET", "DELL", "CBX3", "MSFT"), acpi("DSDT", "DELL", "CBX3", "MSFT")]
        raw["registry"] = registry(key("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", sz("SystemManufacturer", "Dell Inc.")),
                                   key("HKLM\\HARDWARE\\ACPI\\DSDT\\PTLTD_"), key("HKLM\\HARDWARE\\ACPI\\DSDT\\PTLTD_\\__CUSTOM"))
        raw["timing"] = timing(2400)
    return raw


def test_hardened_vmware_with_platform_traces_is_detected():
    raw = hardened_vmware(extras=True)
    a = vm.assess(raw)
    assert a.strong == ["pci"] and set(a.medium) == {"firmware", "timing"}
    f = the_detect(raw)
    assert f["title"] == "Scanner is running inside a virtual machine (VMware)"
    assert "spoofed" in f["detail"] and "hides the hypervisor" in f["detail"] and "patched at runtime" in f["detail"]
    no_dash(findings(raw))
    # A loader that patches the live tables but not the boot-time registry
    # copy leaves the VMware OEM id there: strong firmware evidence.
    raw["registry"][0]["keys"].append(key("HKLM\\HARDWARE\\ACPI\\FADT\\VMWARE"))
    assert vm.assess(raw).strong == ["firmware", "pci"]


def test_hardened_vmware_with_only_pci_traces_is_a_warning():
    raw = hardened_vmware(extras=False)
    fs = findings(raw)
    assert [f["severity"] for f in fs if f["severity"] != "info"] == ["warning"]
    w = next(f for f in fs if f["severity"] == "warning")
    assert w["title"] == "Possible virtual machine (VMware PCI devices)"
    assert "440BX" in w["detail"] and "spoofed" in w["detail"]
    assert verdict_for(stage_score(raw)) == "suspicious"


def test_hidden_hypervisor_with_emulated_nic_is_a_warning():
    raw = real_pc(timing=timing(2400), devices=REAL_DEVICES + [pci("8086", "100F", "Intel(R) PRO/1000 MT Network Connection", "Net", "E1G60")])
    fs = findings(raw)
    assert [f["title"] for f in fs if f["severity"] == "warning"] == ["Signs of a hidden virtual machine"]
    assert not [f for f in fs if f["severity"] == "detect"]


def test_single_strong_artifact_is_a_warning_not_a_detect():
    raw = real_pc(adapters=[nic("Intel(R) Ethernet Connection I219-V", "08-00-27-11-22-33", "PCI\\VEN_8086&DEV_15BC&SUBSYS_86721043&REV_00\\3&1")])
    fs = findings(raw)
    assert [f["severity"] for f in fs] == ["warning"]
    assert fs[0]["title"] == "Possible virtual machine (VirtualBox network adapter MAC)"
    # A user can set any MAC on a real PC: no claims about spoofed firmware.
    assert "spoofed" not in fs[0]["detail"] and "hides the hypervisor" not in fs[0]["detail"]


def test_unknown_hypervisor_signature_is_medium():
    raw = real_pc(cpu=cpu(hv_bit=True, leaves=[sig_leaf(0x40000000, b"SomeHvVendor", 0x40000005)]))
    a = vm.assess(raw)
    assert a.medium == ["cpuid"] and a.level == "info"
