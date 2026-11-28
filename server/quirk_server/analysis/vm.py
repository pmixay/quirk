"""Virtual machine / sandbox detection (task ``vm_check``, first in the plan).

A player can defeat a screenshare by running the scanner inside a clean
virtual machine (or Windows Sandbox) while cheating on the host. The agent
reports raw evidence (CPUID registers, firmware strings, present devices,
running drivers, processes, adapters, registry keys); this module weighs it.
Every rule, its strength and its known false positives are documented in
``docs/vm-detection.md``.

Evidence is grouped into independent *families* (firmware, PCI ids, virtual
disks and buses, guest drivers, guest tools, MAC, CPUID, Windows Sandbox,
timing, hardware profile). Each item is

* ``strong``: produced only by a virtual platform, no known plain-Windows
  false positive;
* ``medium``: typical of virtual machines or anti-detection setups, rare on
  real PCs;
* ``weak``: context that is common on real PCs (cheap hardware, placeholder
  SMBIOS strings); never raises the level on its own.

Levels (one finding carries the decision and lists the evidence):

* ``detect``: strong evidence from two or more families, or strong evidence
  from one family plus medium evidence from two other families;
* ``warning``: strong evidence from one family, or medium evidence from two
  families;
* ``info``: one medium family (except timing alone), host-side
  virtualization software, a VM running during the check, Remote Desktop.

Hyper-V root partition: with VBS / HVCI / Credential Guard / Hyper-V / WSL2 /
Docker / Windows Sandbox enabled, Windows itself runs on the hypervisor, so
the CPUID hypervisor bit is set, leaf 0x40000000 says "Microsoft Hv" and
CPUID exits are slow. The root partition holds the CreatePartitions /
CpuManagement privileges (CPUID 0x40000003 EBX bits 0 / 12, Hyper-V TLFS);
it is never flagged, and Hyper-V *guest* artifacts on a root partition are
ignored unless the firmware itself says "virtual machine" or the hypervisor
reports that it runs nested.
"""

from __future__ import annotations

import base64
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ..report import StageReport
from .context import AnalysisContext

STRONG, MEDIUM, WEAK = "strong", "medium", "weak"
_RANK = {WEAK: 0, MEDIUM: 1, STRONG: 2}

FAMILY_LABELS = {
    "firmware": "Firmware",
    "pci": "PCI ids",
    "devices": "Virtual disks and buses",
    "drivers": "Guest drivers",
    "tools": "Guest tools",
    "mac": "Network adapter MAC",
    "cpuid": "CPUID",
    "sandbox": "Windows Sandbox",
    "timing": "CPU timing",
    "hardware": "Hardware profile",
}
#: Short phrase per family for warning titles.
FAMILY_PHRASES = {
    "firmware": "firmware strings",
    "pci": "PCI devices",
    "devices": "virtual disks or buses",
    "drivers": "guest drivers",
    "tools": "guest tools",
    "mac": "network adapter MAC",
    "cpuid": "CPUID signature",
}

# ---------------------------------------------------------------------------
# Spec (sent to the agent; see plan._vm_check)
# ---------------------------------------------------------------------------

TIMING_SAMPLES = 200

#: Guest tools / integration keys: key path -> (vendor, label).
GUEST_KEYS = {
    "HKLM\\SOFTWARE\\Oracle\\VirtualBox Guest Additions": ("VirtualBox", "VirtualBox Guest Additions installed"),
    "HKLM\\SOFTWARE\\VMware, Inc.\\VMware Tools": ("VMware", "VMware Tools installed"),
    "HKLM\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters": ("Hyper-V", "Hyper-V guest parameters written by the host"),
    "HKLM\\SOFTWARE\\Parallels\\Parallels Tools": ("Parallels", "Parallels Tools installed"),
    "HKLM\\SOFTWARE\\Citrix\\XenTools": ("Xen", "Citrix Xen tools installed"),
    "HKLM\\SOFTWARE\\XenSource": ("Xen", "XenSource tools installed"),
}

#: Host-side virtualization software keys: key path -> product.
HOST_KEYS = {
    "HKLM\\SOFTWARE\\Oracle\\VirtualBox": "VirtualBox",
    "HKLM\\SOFTWARE\\VMware, Inc.\\VMware Workstation": "VMware Workstation / Player",
    "HKLM\\SOFTWARE\\VMware, Inc.\\VMware Player": "VMware Workstation / Player",
}

BIOS_KEYS = (
    "HKLM\\HARDWARE\\DESCRIPTION\\System",
    "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS",
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemInformation",
)
VBS_KEYS = (
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
)
ACPI_REGISTRY_KEYS = tuple(f"HKLM\\HARDWARE\\ACPI\\{t}" for t in ("DSDT", "FADT", "RSDT", "FACS"))
SCSI_DEVICEMAP_KEY = "HKLM\\HARDWARE\\DEVICEMAP\\Scsi"

#: Byte strings searched inside every ACPI table body (case-sensitive). Only
#: long, vendor-specific strings: they survive patched OEM ids.
ACPI_MARKERS = {
    "VirtualBox": "VirtualBox",
    "innotek": "VirtualBox",
    "VMware": "VMware",
    "VMWARE": "VMware",
    "QEMU0001": "QEMU/KVM",
    "QEMU0002": "QEMU/KVM",
    "BOCHS": "QEMU/KVM",
    "Parallels": "Parallels",
    "VRTUAL": "Hyper-V",
    "VMBus": "Hyper-V",
    "Hyper_V_Gen_Counter": "Hyper-V",
}


def build_spec() -> dict[str, Any]:
    return {
        "kind": "vm_check",
        "registry": [
            {"keys": [*BIOS_KEYS, *VBS_KEYS, *GUEST_KEYS, *HOST_KEYS], "max_depth": 0, "max_keys": 64,
             "max_values_per_key": 64, "max_value_bytes": 512},
            # Subkeys are the boot-time OEM / table ids; table bodies are not needed.
            {"keys": list(ACPI_REGISTRY_KEYS), "max_depth": 2, "max_keys": 64, "max_values_per_key": 1, "max_value_bytes": 0},
            {"keys": [SCSI_DEVICEMAP_KEY], "max_depth": 4, "max_keys": 96, "max_values_per_key": 16, "max_value_bytes": 256},
        ],
        "timing_samples": TIMING_SAMPLES,
        "acpi_markers": list(ACPI_MARKERS),
        "max_devices": 3000,
        "max_services": 4000,
        "max_processes": 2000,
    }


# ---------------------------------------------------------------------------
# Rule tables
# ---------------------------------------------------------------------------

#: Hypervisor signatures of CPUID leaf 0x40000000 (+ n * 0x100), whitespace
#: collapsed.
HV_SIGNATURES = {
    "Microsoft Hv": "Hyper-V",
    "VMwareVMware": "VMware",
    "VBoxVBoxVBox": "VirtualBox",
    "KVMKVMKVM": "QEMU/KVM",
    "Linux KVM Hv": "QEMU/KVM",
    "TCGTCGTCGTCG": "QEMU (TCG emulation)",
    "XenVMMXenVMM": "Xen",
    "prl hyperv": "Parallels",
    "lrpepyh vr": "Parallels",
    "bhyve bhyve": "bhyve",
    "ACRNACRNACRN": "ACRN",
    "QNXQVMBSQG": "QNX hypervisor",
    "HAXMHAXMHAXM": "Intel HAXM",
    "UnisysSpar64": "Unisys s-Par",
    "VirtualApple": "Apple Virtualization",
    "Jailhouse": "Jailhouse",
}

#: CPU brand strings of QEMU's named CPU models (real Intel brands always
#: carry "(R)", real AMD EPYC brands a model number).
QEMU_BRANDS = re.compile(
    r"^QEMU Virtual CPU|^Common (32-bit )?KVM processor|^Intel (Core|Xeon) Processor \(|^AMD EPYC(-\w+)? Processor"
    r"|\((Penryn|Nehalem|Conroe|Merom) Class|\(Gen \d Class Opteron\)|\(Nehalem-C\)",
    re.IGNORECASE,
)

#: Firmware strings (SMBIOS fields, BIOS registry values, ACPI OEM ids).
FIRMWARE_STRONG: list[tuple[re.Pattern[str], str]] = [
    (re.compile(p, re.IGNORECASE), v)
    for p, v in [
        (r"virtualbox|innotek|\bvbox", "VirtualBox"),
        (r"vmware", "VMware"),
        (r"440bx desktop reference platform", "VMware"),
        (r"\bqemu\b|\bbochs\b|\bbxpc", "QEMU/KVM"),
        (r"standard pc \((i440fx|q35)", "QEMU/KVM"),
        (r"\bkvm\b", "QEMU/KVM"),
        (r"proxmox", "QEMU/KVM (Proxmox)"),
        (r"\bovirt\b|\brhev\b|red hat enterprise virtualization", "QEMU/KVM (oVirt / RHV)"),
        (r"openstack", "QEMU/KVM (OpenStack)"),
        (r"nutanix", "Nutanix AHV"),
        (r"amazon ec2", "Amazon EC2"),
        (r"google compute engine", "Google Compute Engine"),
        (r"digitalocean", "DigitalOcean"),
        (r"alibaba cloud", "Alibaba Cloud"),
        (r"tencent cloud", "Tencent Cloud"),
        (r"\bhetzner\b", "Hetzner Cloud"),
        (r"\bvultr\b", "Vultr"),
        (r"scaleway", "Scaleway"),
        (r"parallels|\bprls\b", "Parallels"),
        (r"\bxen\b|hvm domu", "Xen"),
        (r"\bbhyve\b", "bhyve"),
        (r"hyper-v|\bvrtual\b", "Hyper-V"),
    ]
]
#: Only checked on BIOS vendor / version: virtual firmware builds that also
#: exist (rarely) on real boards (coreboot payloads, development boards).
FIRMWARE_MEDIUM: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bseabios\b", re.IGNORECASE), "QEMU/KVM"),
    (re.compile(r"\bovmf\b|edk ?ii|efi development kit", re.IGNORECASE), "QEMU/KVM (OVMF)"),
]
#: Placeholder strings common on real cheap / custom PCs (weak context).
PLACEHOLDERS = re.compile(
    r"^(to be filled by o\.?e\.?m\.?|default string|system manufacturer|system product name|o\.?e\.?m\.?|"
    r"not applicable|not specified|none|unknown|0+|123456789)$",
    re.IGNORECASE,
)

#: PCI vendor ids that only exist on virtual hardware.
PCI_VENDORS = {
    "80EE": ("VirtualBox", STRONG, "VirtualBox virtual device"),
    "15AD": ("VMware", STRONG, "VMware virtual device (also VirtualBox VMSVGA)"),
    "1AF4": ("QEMU/KVM", STRONG, "virtio device (Red Hat, QEMU/KVM)"),
    "1B36": ("QEMU/KVM", STRONG, "QEMU (Red Hat) virtual device"),
    "1AB8": ("Parallels", STRONG, "Parallels virtual device"),
    "5853": ("Xen", STRONG, "Xen platform device"),
    "1D0F": ("Amazon EC2", STRONG, "Amazon (AWS Nitro) device"),
    "1AE0": ("Google Compute Engine", STRONG, "Google Compute Engine virtual NIC"),
    "1414": ("Hyper-V", MEDIUM, "Microsoft Hyper-V virtual PCI device"),
}
#: Emulated legacy chipsets and devices: (vendor, device) -> (vm, strength, label).
PCI_DEVICES = {
    ("1234", "1111"): ("QEMU/KVM", STRONG, "Bochs / QEMU standard VGA"),
    ("8086", "1237"): ("QEMU/KVM or VirtualBox", STRONG, "Intel 440FX host bridge (1996 chipset, cannot run Windows 10/11)"),
    ("8086", "7000"): ("QEMU/KVM or VirtualBox", STRONG, "Intel PIIX3 ISA bridge (1995 chipset)"),
    ("8086", "7010"): ("QEMU/KVM or VirtualBox", STRONG, "Intel PIIX3 IDE controller (1995 chipset)"),
    ("8086", "7020"): ("QEMU/KVM", STRONG, "Intel PIIX3 USB controller (1995 chipset)"),
    ("8086", "7110"): ("VMware or VirtualBox", STRONG, "Intel PIIX4 ISA bridge (1997 chipset)"),
    ("8086", "7111"): ("VMware or VirtualBox", STRONG, "Intel PIIX4 IDE controller (1997 chipset)"),
    ("8086", "7112"): ("VMware", STRONG, "Intel PIIX4 USB controller (1997 chipset)"),
    ("8086", "7113"): ("VMware or VirtualBox", STRONG, "Intel PIIX4 power management (1997 chipset)"),
    ("8086", "7190"): ("VMware", STRONG, "Intel 440BX host bridge (1998 chipset, cannot run Windows 10/11)"),
    ("8086", "7191"): ("VMware", STRONG, "Intel 440BX AGP bridge (1998 chipset)"),
    ("8086", "7192"): ("VMware", STRONG, "Intel 440BX host bridge (1998 chipset)"),
    ("106B", "003F"): ("VirtualBox", STRONG, "Apple KeyLargo USB controller (PowerPC Mac part, emulated by VirtualBox)"),
    ("8086", "100E"): ("VirtualBox", MEDIUM, "Intel 82540EM network card (VirtualBox default NIC, 2002 hardware)"),
    ("8086", "100F"): ("VMware", MEDIUM, "Intel 82545EM network card (VMware e1000, 2002 hardware)"),
    ("1022", "2000"): ("VirtualBox or VMware", MEDIUM, "AMD PCnet network card (emulated, 1990s hardware)"),
    ("1274", "1371"): ("VMware or VirtualBox", MEDIUM, "Ensoniq ES1371 sound card (emulated, 1998 hardware)"),
    ("8086", "2415"): ("VirtualBox", MEDIUM, "Intel 82801AA AC'97 audio (emulated, 1999 hardware)"),
    ("1013", "00B8"): ("QEMU/KVM", MEDIUM, "Cirrus Logic GD5446 VGA (emulated, 1996 hardware)"),
    ("5333", "8811"): ("Hyper-V", MEDIUM, "S3 Trio VGA (Hyper-V generation 1 emulated video)"),
    ("1011", "0009"): ("Hyper-V", MEDIUM, "DEC 21140 network card (Hyper-V legacy adapter)"),
    ("8086", "29C0"): ("QEMU/KVM", WEAK, "Intel 82G33/P35 host bridge (QEMU Q35, also real 2007 boards)"),
    ("8086", "2918"): ("QEMU/KVM", WEAK, "Intel ICH9 LPC (QEMU Q35, also real 2007 boards)"),
    ("10EC", "8139"): ("QEMU/KVM", WEAK, "Realtek RTL8139 network card (QEMU default NIC, also cheap PCI cards)"),
}
_PCI_ID = re.compile(r"^PCI\\VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})", re.IGNORECASE)

#: Hyper-V VMBus device classes offered to guests (netvsc, storvsc, IDE
#: accelerator, synthetic video / keyboard / mouse, integration services,
#: dynamic memory, vPCI, RDV, guest services).
_VMBUS_GUEST_CLASSES = (
    "F8615163-DF3E-46C5-913F-F2D2F965ED0E", "BA6163D9-04A1-4D29-B605-72E2FFB1DC7F", "32412632-86CB-44A2-9B5C-50D1417354F5",
    "DA0A7802-E377-4AAC-8E77-0558EB1073F8", "F912AD6D-2B17-48EA-BD65-F927A61C7684", "CFA8B69E-5B4A-4CC0-B98B-8BA1A1F3F95A",
    "57164F39-9115-4E78-AB55-382F3BD5422D", "0E0B6031-5213-4934-818B-38D90CED39DB", "9527E630-D0AE-497B-ADCE-E80AB0175CAF",
    "A9A0F4E7-5A45-4D96-B827-8A841E8C03E6", "35FA2E29-EA23-4236-96AE-3A6EBACBA440", "525074DC-8985-46E2-8057-A307DC18A502",
    "44C4F61D-4444-4400-9D52-802E27EDE19F", "276AACF4-AC15-426C-98DD-7521AD3F01FE", "34D14BE3-DEE4-41C8-9AE7-6B174977C192",
)
#: Present-device instance ids: (regex, vendor, strength, label).
DEVICE_RULES: list[tuple[re.Pattern[str], str, str, str]] = [
    (re.compile(p, re.IGNORECASE), v, s, label)
    for p, v, s, label in [
        (r"^(IDE|SCSI)\\(DISK|CDROM)[^\\]*VBOX", "VirtualBox", STRONG, "VirtualBox virtual disk or CD-ROM"),
        (r"^(IDE|SCSI)\\CDROM[^\\]*NECVMWAR", "VMware", STRONG, "VMware virtual CD-ROM"),
        (r"^(IDE|SCSI)\\(DISK|CDROM)[^\\]*VMWARE", "VMware", STRONG, "VMware virtual disk or CD-ROM"),
        (r"^(IDE|SCSI)\\(DISK|CDROM)[^\\]*QEMU", "QEMU/KVM", STRONG, "QEMU virtual disk or CD-ROM"),
        (r"^SCSI\\DISK&VEN_RED_HAT", "QEMU/KVM", STRONG, "virtio disk"),
        (r"^(IDE|SCSI)\\DISK[^\\]*XENSRC|^(XENBUS|XENVBD|XENVIF|XEN)\\", "Xen", STRONG, "Xen virtual device"),
        (r"^IDE\\DISKVIRTUAL_HD", "Hyper-V", STRONG, "Hyper-V virtual IDE disk"),
        (r"^IDE\\CDROMMSFT_VIRTUAL_CD", "Hyper-V", STRONG, "Hyper-V virtual IDE CD-ROM"),
        (r"^ACPI\\QEMU000[0-9A-F]", "QEMU/KVM", STRONG, "QEMU firmware device (fw_cfg / pvpanic)"),
        (r"^ACPI\\VBOX", "VirtualBox", STRONG, "VirtualBox ACPI device"),
        (r"^ACPI\\(VMBUS|MSFT1000)\\", "Hyper-V", STRONG, "Hyper-V VMBus (guest side)"),
        (r"^ACPI\\HYPER_V_GEN_COUNTER", "Hyper-V", STRONG, "Hyper-V generation counter"),
        (r"^VMBUS\\\{(" + "|".join(_VMBUS_GUEST_CLASSES) + r")\}", "Hyper-V", STRONG, "Hyper-V synthetic device on VMBus"),
        (r"^VMBUS\\", "Hyper-V", MEDIUM, "VMBus device"),
        (r"^USB\\VID_80EE&", "VirtualBox", STRONG, "VirtualBox virtual USB device"),
        (r"^USB\\VID_0627&PID_0001", "QEMU/KVM", STRONG, "QEMU USB tablet"),
        (r"^USB\\VID_0E0F&", "VMware", MEDIUM, "VMware virtual USB device"),
    ]
]
#: Disk identifiers under HARDWARE\DEVICEMAP\Scsi.
SCSI_IDENTIFIERS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(p, re.IGNORECASE), v)
    for p, v in [(r"\bvbox\b", "VirtualBox"), (r"vmware", "VMware"), (r"\bqemu\b", "QEMU/KVM"), (r"red hat", "QEMU/KVM"),
                 (r"xensrc", "Xen"), (r"^virtual hd", "Hyper-V")]
]
#: Names of devices driven by guest drivers (display adapters, pointing
#: devices, paravirtual NICs and controllers).
GUEST_DEVICE_NAMES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(p, re.IGNORECASE), v)
    for p, v in [
        (r"virtualbox graphics adapter|virtualbox guest", "VirtualBox"),
        (r"vmware svga|vmware (usb )?pointing device|vmxnet|vmware vmci bus|vmware pvscsi", "VMware"),
        (r"red hat virtio|\bvirtio\b|\bqxl\b|^qemu ", "QEMU/KVM"),
        ((r"microsoft hyper-v (video|network adapter|scsi controller|s3 cap|heartbeat|data exchange|guest shutdown"
          r"|time synchronization|volume shadow copy|remote desktop virtualization|dynamic memory|virtual pci bus)"), "Hyper-V"),
        (r"\bparallels\b", "Parallels"),
        (r"\bxen(server)? pv\b|citrix pv|xen platform", "Xen"),
    ]
]
_SOFTWARE_DEVICE = re.compile(r"^(ROOT|SWD|SW)\\", re.IGNORECASE)

#: Guest-only drivers and services (lower case) -> vendor. Counted only while
#: running: several (Hyper-V integration services, storvsc, netvsc,
#: hyperkbd, HyperVideo) ship with every Windows install but only start in a
#: guest. Ambiguous names that VMware Workstation also installs on hosts
#: (vmci, vsock, vmrawdsk) are left out.
GUEST_DRIVERS = {
    **dict.fromkeys(["vboxguest", "vboxmouse", "vboxsf", "vboxwddm", "vboxvideo", "vboxvideow8", "vboxservice"], "VirtualBox"),
    **dict.fromkeys(["vmhgfs", "vmmouse", "vmusbmouse", "vm3dmp", "vm3dmp_loader", "vm3dservice", "vmxnet3ndis6", "vmxnet",
                     "pvscsi", "vmmemctl", "vmtools", "vgauthservice", "vmvss", "vmx_svga"], "VMware"),
    **dict.fromkeys(["vioscsi", "viostor", "netkvm", "balloon", "vioser", "viorng", "vioinput", "viofs", "viogpudo", "pvpanic",
                     "fwcfg", "qemufwcfg", "qemupciserial", "qxl", "qxldod", "qemu-ga", "spice-agent", "vdservice",
                     "balloonservice", "virtiofssvc"], "QEMU/KVM"),
    **dict.fromkeys(["vmicheartbeat", "vmickvpexchange", "vmicshutdown", "vmictimesync", "vmicvss", "vmicguestinterface",
                     "vmicrdv", "vmicvmsession", "storvsc", "netvsc", "hyperkbd", "hypervideo", "synth3dvsc"], "Hyper-V"),
    **dict.fromkeys(["prl_fs", "prl_mouf", "prl_tg", "prl_eth5", "prl_pv32", "prl_pv64", "prl_strg", "prl_time", "prl_dd",
                     "prl_boot", "prl_memdev", "prl_tools"], "Parallels"),
    **dict.fromkeys(["xenbus", "xenvbd", "xennet", "xenvif", "xeniface", "xenfilt", "xendisk", "xenpci", "xenhide", "xensvc"], "Xen"),
}

#: Guest tools processes (lower case) -> vendor.
GUEST_PROCESSES = {
    **dict.fromkeys(["vboxservice.exe", "vboxtray.exe", "vboxcontrol.exe"], "VirtualBox"),
    **dict.fromkeys(["vmtoolsd.exe", "vm3dservice.exe", "vgauthservice.exe", "vmacthlp.exe", "vmwaretray.exe", "vmwareuser.exe"], "VMware"),
    **dict.fromkeys(["qemu-ga.exe", "vdagent.exe", "vdservice.exe", "blnsvr.exe", "virtiofs.exe"], "QEMU/KVM"),
    **dict.fromkeys(["prl_cc.exe", "prl_tools.exe", "prl_tools_service.exe", "sharedintapp.exe"], "Parallels"),
    **dict.fromkeys(["xenservice.exe", "xenguestagent.exe", "xensvc.exe"], "Xen"),
}

#: Host-side drivers / services -> (product, counted only while running).
HOST_SERVICES = {
    **dict.fromkeys(["vboxsup", "vboxdrv", "vboxnetadp", "vboxnetadp6", "vboxnetlwf", "vboxnetflt", "vboxusbmon", "vboxsds"],
                    ("VirtualBox", False)),
    **dict.fromkeys(["vmx86", "hcmon", "vmnetadapter", "vmnetbridge", "vmnetuserif", "vmauthdservice", "vmnetdhcp",
                     "vmware nat service"], ("VMware Workstation / Player", False)),
    "vmms": ("Hyper-V (virtual machine management)", False),
    "vmcompute": ("Hyper-V containers / WSL2 / Windows Sandbox (Host Compute Service)", True),
    "cmservice": ("Windows Sandbox / containers (Container Manager)", True),
    "wslservice": ("WSL", False),
    "lxssmanager": ("WSL", False),
    "com.docker.service": ("Docker Desktop", False),
}
HOST_PROCESSES = {
    **dict.fromkeys(["virtualbox.exe", "vboxsvc.exe", "vboxsds.exe"], "VirtualBox"),
    **dict.fromkeys(["vmware.exe", "vmplayer.exe", "vmware-authd.exe", "vmnat.exe", "vmnetdhcp.exe", "vmware-tray.exe",
                     "vmware-usbarbitrator64.exe"], "VMware Workstation / Player"),
    **dict.fromkeys(["docker desktop.exe", "com.docker.backend.exe"], "Docker Desktop"),
    **dict.fromkeys(["wslservice.exe", "wslhost.exe", "vmmemwsl", "vmmemwsl.exe"], "WSL"),
    **dict.fromkeys(["vmmem", "vmmem.exe", "vmwp.exe", "vmcompute.exe"], "Hyper-V (WSL2 / Sandbox / Docker / VMs)"),
}
#: A virtual machine is running on this PC right now (host side).
VM_RUNNING_PROCESSES = {
    "vmware-vmx.exe": "VMware", "virtualboxvm.exe": "VirtualBox", "vboxheadless.exe": "VirtualBox",
    "qemu-system-x86_64.exe": "QEMU", "qemu-system-x86_64w.exe": "QEMU", "qemu-system-i386.exe": "QEMU",
    "qemu-system-i386w.exe": "QEMU", "vmconnect.exe": "Hyper-V (VM console open)",
    "windowssandbox.exe": "Windows Sandbox", "windowssandboxclient.exe": "Windows Sandbox",
    "windowssandboxremotesession.exe": "Windows Sandbox",
}

#: OUIs assigned to virtualization vendors.
MAC_OUIS = {
    "08-00-27": "VirtualBox",
    "00-05-69": "VMware", "00-0C-29": "VMware", "00-1C-14": "VMware", "00-50-56": "VMware",
    "52-54-00": "QEMU/KVM",
    "00-15-5D": "Hyper-V",
    "00-1C-42": "Parallels",
    "00-16-3E": "Xen",
    "00-03-FF": "Microsoft Virtual PC",
}
#: Hardware buses; root-enumerated software adapters (host-only, vmnet,
#: vEthernet, VPN) are never considered.
_BUS_ADAPTER = re.compile(r"^(PCI|USB|VMBUS|XENVIF|XENBUS|SD)\\", re.IGNORECASE)

SANDBOX_USER = "wdagutilityaccount"

#: CPUID timing: CPUID cost / baseline ratio and absolute floor (TSC ticks).
TIMING_RATIO = 2.5
TIMING_MIN_TICKS = 750
RDTSC_TRAPPED_TICKS = 400

LOW_CPUS, LOW_RAM_MB, LOW_DISK_BYTES, FEW_PCI = 2, 4096, 80 * 10**9, 12


# ---------------------------------------------------------------------------
# Evidence model
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Evidence:
    family: str
    strength: str
    vendor: str
    text: str
    #: Set when the item is shown but not counted (e.g. Hyper-V host).
    note: str = ""


@dataclass(slots=True)
class CpuFacts:
    supported: bool = False
    vendor: str = ""
    brand: str = ""
    hv_bit: bool = False
    #: ``(base leaf, signature, vendor label)``.
    signatures: list[tuple[int, str, str]] = field(default_factory=list)
    hv_root: bool = False
    hv_guest: bool = False
    nested: bool = False
    privileges: tuple[int, int] | None = None


@dataclass(slots=True)
class Assessment:
    level: str | None
    evidence: list[Evidence]
    strong: list[str]
    medium: list[str]
    vendor: str
    cpu: CpuFacts
    hv_gate: bool
    host_software: list[tuple[str, str]]
    running_vms: list[str]


def _norm(s: str) -> str:
    return " ".join((s or "").split())


def _oem(s: str) -> str:
    """ACPI OEM id as letters and digits only: the registry copy replaces
    spaces with underscores (``VBOX__``) and real ids contain some
    (``_ASUS_``)."""
    return re.sub(r"[^A-Z0-9]", "", (s or "").upper())


def _sig(ebx: int, ecx: int, edx: int) -> str | None:
    b = struct.pack("<III", ebx & 0xFFFFFFFF, ecx & 0xFFFFFFFF, edx & 0xFFFFFFFF)
    if not any(chr(c).isalpha() for c in b) or not all(c == 0 or 0x20 <= c < 0x7F for c in b):
        return None
    return _norm(b.replace(b"\x00", b" ").decode("ascii"))


def cpu_facts(cpu: dict) -> CpuFacts:
    f = CpuFacts(supported=bool(cpu.get("supported")), vendor=cpu.get("vendor") or "", brand=cpu.get("brand") or "",
                 hv_bit=bool(cpu.get("hypervisor_bit")))
    leaves = {(int(x.get("leaf") or 0)): x for x in cpu.get("leaves") or [] if isinstance(x, dict)}
    for leaf, regs in sorted(leaves.items()):
        if leaf < 0x40000000 or leaf > 0x40000FFF or leaf % 0x100:
            continue
        sig = _sig(int(regs.get("ebx") or 0), int(regs.get("ecx") or 0), int(regs.get("edx") or 0))
        if not sig:
            continue
        vendor = HV_SIGNATURES.get(sig)
        # The base range only counts with the hypervisor bit (Intel returns
        # basic-leaf data there on bare metal); other ranges need a known
        # signature.
        if vendor is None and (leaf != 0x40000000 or not f.hv_bit):
            continue
        f.signatures.append((leaf, sig, vendor or f"unknown hypervisor ({sig})"))
        if vendor == "Hyper-V":
            top = int(regs.get("eax") or 0)
            priv = leaves.get(leaf + 3)
            if priv is not None and top >= leaf + 3:
                eax3, ebx3 = int(priv.get("eax") or 0), int(priv.get("ebx") or 0)
                f.privileges = (eax3, ebx3)
                # CreatePartitions (bit 32) / CpuManagement (bit 44) of the
                # partition privilege mask: root partition only.
                if ebx3 & 1 or ebx3 & (1 << 12):
                    f.hv_root = True
                else:
                    f.hv_guest = True
            rec = leaves.get(leaf + 4)
            if rec is not None and top >= leaf + 4 and int(rec.get("eax") or 0) & (1 << 12):
                f.nested = True
    return f


def _reg_bytes(v: dict) -> bytes:
    try:
        return base64.b64decode(v.get("data") or "")
    except ValueError:
        return b""


def _reg_text(v: dict) -> str:
    data = _reg_bytes(v)
    if v.get("kind") in (1, 2, 7):
        return _norm(data.decode("utf-16-le", "ignore").replace("\x00", " "))
    if v.get("kind") == 4 and len(data) >= 4:
        return str(struct.unpack("<I", data[:4])[0])
    return ""


def _registry_keys(raw: dict) -> dict[str, dict]:
    """``lower-case path -> key`` over every registry read of the result."""
    out: dict[str, dict] = {}
    for r in raw.get("registry") or []:
        for k in (r or {}).get("keys") or []:
            if isinstance(k, dict) and k.get("path"):
                out[k["path"].lower()] = k
    return out


def _present(keys: dict[str, dict], path: str) -> dict | None:
    k = keys.get(path.lower())
    return k if k is not None and not k.get("error") else None


class _Collector:
    def __init__(self) -> None:
        self.items: list[Evidence] = []
        self._seen: set[tuple[str, str]] = set()

    def add(self, family: str, strength: str, vendor: str, text: str, note: str = "") -> None:
        key = (family, text)
        if key in self._seen:
            return
        self._seen.add(key)
        self.items.append(Evidence(family, strength, vendor, text, note))


# ---------------------------------------------------------------------------
# Families
# ---------------------------------------------------------------------------


def _firmware(raw: dict, keys: dict[str, dict], c: _Collector) -> bool:
    """Returns True when the firmware itself claims a Hyper-V virtual machine."""
    sm = raw.get("smbios") or {}
    fields = [
        ("SMBIOS BIOS vendor", sm.get("bios_vendor")), ("SMBIOS BIOS version", sm.get("bios_version")),
        ("SMBIOS system manufacturer", sm.get("system_manufacturer")), ("SMBIOS system product", sm.get("system_product")),
        ("SMBIOS system version", sm.get("system_version")), ("SMBIOS system family", sm.get("system_family")),
        ("SMBIOS system SKU", sm.get("system_sku")), ("SMBIOS system serial", sm.get("system_serial")),
        ("SMBIOS board manufacturer", sm.get("board_manufacturer")), ("SMBIOS board product", sm.get("board_product")),
        ("SMBIOS chassis manufacturer", sm.get("chassis_manufacturer")),
        ("SMBIOS processor manufacturer", sm.get("processor_manufacturer")),
        ("SMBIOS processor version", sm.get("processor_version")),
    ]
    fields += [("SMBIOS memory device", m) for m in sm.get("memory_devices") or []]
    fields += [("SMBIOS OEM string", m) for m in sm.get("oem_strings") or []]
    known = {_norm(v) for _, v in fields if v}
    fields += [("SMBIOS string", s) for s in sm.get("strings") or [] if _norm(s) not in known]
    bios_fields = {"SMBIOS BIOS vendor", "SMBIOS BIOS version"}
    for path in BIOS_KEYS:
        k = _present(keys, path)
        for v in (k or {}).get("values") or []:
            text = _reg_text(v)
            if text:
                label = f"registry {path.removeprefix('HKLM\\')}\\{v.get('name')}"
                fields.append((label, text))
                if v.get("name") in ("BIOSVendor", "BIOSVersion", "SystemBiosVersion"):
                    bios_fields.add(label)
    acpi_oems: dict[str, str] = {}
    for t in raw.get("acpi") or []:
        sig = t.get("signature") or "?"
        for part in ("oem_id", "oem_table_id", "creator_id"):
            if t.get(part):
                fields.append((f"ACPI {sig} {part.replace('_', ' ')}", t[part]))
        if t.get("oem_id"):
            acpi_oems[sig.upper()] = t["oem_id"]
        if sig.upper() == "WAET":
            c.add("firmware", MEDIUM, "", "ACPI WAET table present (Windows ACPI Emulated devices Table, provided by virtual platforms)")
        for m in t.get("markers") or []:
            vendor = ACPI_MARKERS.get(m)
            if vendor:
                c.add("firmware", STRONG, vendor, f"ACPI {sig} table contains '{m}'")
    reg_oems: dict[str, str] = {}
    for path in keys:
        for table in ("dsdt", "fadt", "rsdt", "facs"):
            prefix = f"hklm\\hardware\\acpi\\{table}\\"
            if path.startswith(prefix):
                oem = keys[path]["path"][len(prefix):].split("\\")[0]
                fields.append((f"registry HARDWARE\\ACPI\\{table.upper()} OEM id", oem))
                reg_oems.setdefault({"fadt": "FACP"}.get(table, table.upper()), oem)

    for label, value in fields:
        value = _norm(value or "")
        if not value:
            continue
        for pat, vendor in FIRMWARE_STRONG:
            if pat.search(value):
                c.add("firmware", STRONG, vendor, f"{label}: '{value}'")
                break
        else:
            if label in bios_fields:
                for pat, vendor in FIRMWARE_MEDIUM:
                    if pat.search(value):
                        c.add("firmware", MEDIUM, vendor, f"{label}: '{value}' (virtual machine firmware build)")
                        break

    hyperv_vm = False
    for label, mfr, product in (("system", sm.get("system_manufacturer"), sm.get("system_product")),
                                ("board", sm.get("board_manufacturer"), sm.get("board_product")),
                                ("system family", sm.get("system_manufacturer"), sm.get("system_family"))):
        if re.fullmatch(r"\s*virtual machine\s*", product or "", re.IGNORECASE):
            vendor = "Hyper-V" if "microsoft" in (mfr or "").lower() else "virtual machine"
            hyperv_vm = hyperv_vm or vendor == "Hyper-V"
            c.add("firmware", STRONG, vendor, f"SMBIOS {label} '{_norm(f'{mfr or ''} {product or ''}')}'")
    if any(e.vendor == "Hyper-V" and e.family == "firmware" and e.strength == STRONG for e in c.items):
        hyperv_vm = True

    # Boot-time registry copy vs live firmware table API: a mismatch means
    # the tables are patched at runtime (anti-detection loaders).
    for sig, live in acpi_oems.items():
        boot = reg_oems.get(sig)
        if boot and _oem(boot) and _oem(live) and _oem(boot) != _oem(live):
            c.add("firmware", MEDIUM, "", f"ACPI {sig} OEM id differs: '{boot}' at boot (registry) but '{live}' now (firmware tables patched at runtime)")

    for key in ("system_manufacturer", "system_product"):
        value = _norm(sm.get(key) or "")
        if sm.get("available") and (not value or PLACEHOLDERS.match(value)):
            c.add("hardware", WEAK, "", f"placeholder SMBIOS {key.replace('_', ' ')} '{value}' (common on custom PCs)")
            break
    return hyperv_vm


def _pci(devices: list[dict], c: _Collector) -> int:
    seen: set[tuple[str, str]] = set()
    for d in devices:
        ids = [d.get("instance_id") or ""] + list(d.get("hardware_ids") or [])
        m = next((m for m in (_PCI_ID.match(i) for i in ids) if m), None)
        if not m:
            continue
        ven, dev = m.group(1).upper(), m.group(2).upper()
        if (ven, dev) in seen:
            continue
        seen.add((ven, dev))
        name = d.get("friendly_name") or d.get("description") or ""
        rule = PCI_DEVICES.get((ven, dev)) or PCI_VENDORS.get(ven)
        if rule:
            vendor, strength, label = rule
            c.add("pci", strength, vendor, f"PCI\\VEN_{ven}&DEV_{dev} {label}" + (f" ('{name}')" if name else ""))
    return len(seen)


def _devices(raw: dict, keys: dict[str, dict], running: set[str], c: _Collector) -> None:
    """``running``: guest drivers already reported as running services."""
    for d in raw.get("devices") or []:
        iid = d.get("instance_id") or ""
        name = d.get("friendly_name") or d.get("description") or ""
        for pat, vendor, strength, label in DEVICE_RULES:
            if pat.search(iid):
                hwid = iid.rsplit("\\", 1)[0] if iid.count("\\") >= 2 else iid
                c.add("devices", strength, vendor, f"{label}: {hwid}" + (f" ('{name}')" if name else ""))
                break
        if _SOFTWARE_DEVICE.match(iid):
            continue
        svc = (d.get("service") or "").lower()
        if svc in GUEST_DRIVERS:
            # Covered by the running-driver item unless the service list is
            # missing (agent could not enumerate services).
            if svc not in running:
                c.add("drivers", STRONG, GUEST_DRIVERS[svc], f"device '{name or iid}' uses guest driver {d.get('service')}")
            continue
        for pat, vendor in GUEST_DEVICE_NAMES:
            if name and pat.search(name):
                c.add("drivers", STRONG, vendor, f"device '{name}' is a guest-driver device")
                break
    for path, k in keys.items():
        if not path.startswith(SCSI_DEVICEMAP_KEY.lower()):
            continue
        for v in k.get("values") or []:
            if v.get("name") == "Identifier":
                ident = _reg_text(v)
                for pat, vendor in SCSI_IDENTIFIERS:
                    if pat.search(ident):
                        c.add("devices", STRONG, vendor, f"disk identifier '{ident}' (HARDWARE\\DEVICEMAP\\Scsi)")
                        break


def _drivers(services: list[dict], c: _Collector) -> set[str]:
    running = set()
    for s in services:
        name = (s.get("name") or "").lower()
        if name in GUEST_DRIVERS and s.get("state") == "running":
            running.add(name)
            kind = "driver" if s.get("driver") else "service"
            c.add("drivers", STRONG, GUEST_DRIVERS[name], f"guest {kind} {s.get('name')} running")
    return running


def _tools(raw: dict, keys: dict[str, dict], c: _Collector) -> None:
    for p in raw.get("processes") or []:
        vendor = GUEST_PROCESSES.get((p or "").lower())
        if vendor:
            c.add("tools", STRONG, vendor, f"guest tools process {p} running")
    for path, (vendor, label) in GUEST_KEYS.items():
        k = _present(keys, path)
        if k is None:
            continue
        details = [f"{v.get('name')}={_reg_text(v)}" for v in k.get("values") or []
                   if v.get("name") in ("HostName", "PhysicalHostName", "VirtualMachineName", "Version", "InstallPath") and _reg_text(v)]
        c.add("tools", STRONG, vendor, f"{label}: {path}" + (f" ({', '.join(details)})" if details else ""))


def _mac(adapters: list[dict], c: _Collector) -> None:
    for a in adapters:
        mac = (a.get("mac") or "").upper().replace(":", "-")
        vendor = MAC_OUIS.get(mac[:8])
        if not vendor:
            continue
        pnp = a.get("pnp_instance_id") or ""
        where = "default-route adapter" if a.get("has_gateway") else "adapter"
        text = f"{where} '{a.get('description') or '?'}' MAC {mac} ({vendor} range)"
        if _BUS_ADAPTER.match(pnp):
            c.add("mac", STRONG, vendor, f"{text}, device {pnp.split('\\')[0]}")
        else:
            c.add("mac", WEAK, vendor, text, "ignored: software adapter (host-only / vmnet / vEthernet) or unknown bus")


def _cpuid(f: CpuFacts, arm: bool, c: _Collector) -> None:
    note = "ignored: x64 emulation on an ARM64 PC reports emulated CPUID" if arm else ""
    strength = WEAK if arm else STRONG
    for base, sig, vendor in f.signatures:
        if vendor == "Hyper-V":
            continue
        known = sig in HV_SIGNATURES
        c.add("cpuid", strength if known else (WEAK if arm else MEDIUM), vendor if known else "",
              f"hypervisor signature '{sig}' at CPUID 0x{base:08X}" + ("" if known else " (unknown hypervisor)"), note)
    if f.hv_guest:
        ebx = (f.privileges or (0, 0))[1]
        c.add("cpuid", strength, "Hyper-V",
              f"Hyper-V child partition: CPUID 0x40000003 EBX=0x{ebx:08X} lacks CreatePartitions / CpuManagement (a host would have them)", note)
    if f.nested:
        c.add("cpuid", strength, "Hyper-V", "hypervisor reports it runs nested inside a Hyper-V partition (CPUID 0x40000004 EAX bit 12)", note)
    if f.brand and QEMU_BRANDS.search(f.brand):
        c.add("cpuid", strength, "QEMU/KVM", f"CPU brand '{f.brand}' is a QEMU virtual CPU model", note)


def _sandbox(raw: dict, c: _Collector) -> None:
    host = raw.get("host") or {}
    user = (host.get("username") or "").lower()
    profile = (host.get("user_profile") or "").lower().rstrip("\\")
    if user == SANDBOX_USER or profile.endswith("\\" + SANDBOX_USER):
        c.add("sandbox", STRONG, "Windows Sandbox", f"running as WDAGUtilityAccount (Windows Sandbox user), profile {host.get('user_profile') or '?'}")
    procs = {(p or "").lower() for p in raw.get("processes") or []}
    running = {(s.get("name") or "").lower() for s in raw.get("services") or [] if s.get("state") == "running"}
    if "cexecsvc.exe" in procs or "cexecsvc" in running:
        c.add("sandbox", STRONG, "Windows Sandbox", "Container Execution Agent (CExecSvc) running: inside Windows Sandbox or a Windows container")


def _timing(t: dict | None, f: CpuFacts, arm: bool, c: _Collector) -> None:
    if not t or not t.get("samples"):
        return
    cp, bl, rd = t.get("cpuid") or {}, t.get("baseline") or {}, t.get("rdtsc") or {}
    base = int(bl.get("median") or 0)
    if base <= 0:
        return
    ratio = int(cp.get("median") or 0) / base
    exit_like = ratio >= TIMING_RATIO and int(cp.get("min") or 0) >= TIMING_MIN_TICKS
    trapped = int(rd.get("min") or 0) >= RDTSC_TRAPPED_TICKS
    if not (exit_like or trapped):
        return
    if f.hv_bit or arm:
        # A visible hypervisor (including the Hyper-V root partition of every
        # VBS-enabled PC) explains the cost; timing adds nothing.
        return
    if exit_like:
        c.add("timing", MEDIUM, "", f"CPUID costs {cp.get('median')} TSC ticks (median, {ratio:.1f} x the "
              f"{t.get('baseline_ops') or '?'}-operation baseline) although the CPU reports no hypervisor: hidden hypervisor")
    if trapped:
        c.add("timing", MEDIUM, "", f"RDTSC takes {rd.get('min')} TSC ticks (minimum): the time stamp counter looks trapped by a hypervisor")


def _hardware(raw: dict, n_pci: int, c: _Collector) -> None:
    host = raw.get("host") or {}
    cpus, ram, disk = int(host.get("logical_cpus") or 0), int(host.get("ram_mb") or 0), int(host.get("system_disk_bytes") or 0)
    if 0 < cpus <= LOW_CPUS:
        c.add("hardware", WEAK, "", f"only {cpus} logical CPU(s)")
    if 0 < ram <= LOW_RAM_MB:
        c.add("hardware", WEAK, "", f"only {ram} MB RAM")
    if 0 < disk < LOW_DISK_BYTES:
        c.add("hardware", WEAK, "", f"system disk only {disk // 10**9} GB")
    devices = raw.get("devices") or []
    if devices:
        ids = " ".join((d.get("instance_id") or "").upper() for d in devices)
        if not any(x in ids for x in ("ACPI\\THERMALZONE", "ACPI\\PNP0C0B", "ACPI\\PNP0C0A")):
            c.add("hardware", WEAK, "", "no ACPI thermal zone, fan or battery device (common on desktops)")
        if 0 < n_pci < FEW_PCI:
            c.add("hardware", WEAK, "", f"only {n_pci} distinct PCI device ids")
        displays = [d for d in devices if (d.get("class") or "").lower() == "display"]
        if displays and all("basic display" in (d.get("description") or "").lower() for d in displays):
            c.add("hardware", WEAK, "", "only Microsoft Basic Display Adapter (no GPU driver)")


def _host_context(raw: dict, keys: dict[str, dict]) -> tuple[list[tuple[str, str]], list[str]]:
    found: dict[str, list[str]] = {}
    for s in raw.get("services") or []:
        name = (s.get("name") or "").lower()
        rule = HOST_SERVICES.get(name)
        if rule and (not rule[1] or s.get("state") == "running"):
            found.setdefault(rule[0], []).append(f"{'driver' if s.get('driver') else 'service'} {s.get('name')} ({s.get('state') or '?'})")
    procs = [(p or "").lower() for p in raw.get("processes") or []]
    for p in procs:
        if p in HOST_PROCESSES:
            found.setdefault(HOST_PROCESSES[p], []).append(f"process {p}")
    for path, product in HOST_KEYS.items():
        if _present(keys, path) is not None:
            found.setdefault(product, []).append(f"registry {path}")
    running = sorted({f"{VM_RUNNING_PROCESSES[p]} ({p})" for p in procs if p in VM_RUNNING_PROCESSES})
    return [(k, ", ".join(v[:4]) + (f" and {len(v) - 4} more" if len(v) > 4 else "")) for k, v in found.items()], running


# ---------------------------------------------------------------------------
# Decision
# ---------------------------------------------------------------------------


def assess(raw: dict) -> Assessment:
    keys = _registry_keys(raw)
    host = raw.get("host") or {}
    arm = (host.get("native_arch") or "").lower() in ("arm64", "aarch64")
    f = cpu_facts(raw.get("cpu") or {})
    c = _Collector()
    firmware_hyperv = _firmware(raw, keys, c)
    n_pci = _pci(raw.get("devices") or [], c)
    guest_drivers = _drivers(raw.get("services") or [], c)
    _devices(raw, keys, guest_drivers, c)
    _tools(raw, keys, c)
    _mac(raw.get("adapters") or [], c)
    _cpuid(f, arm, c)
    _sandbox(raw, c)
    _timing(raw.get("timing"), f, arm, c)
    _hardware(raw, n_pci, c)

    # Hyper-V root partition (VBS / Hyper-V / WSL2 / Docker / Sandbox host):
    # Hyper-V guest artifacts are not expected and are not counted, unless
    # the firmware says Hyper-V VM or the hypervisor reports nesting (a VM
    # that runs VBS / Hyper-V itself).
    hv_gate = f.hv_root and not f.nested and not firmware_hyperv
    if hv_gate:
        for e in c.items:
            if e.vendor == "Hyper-V" and e.family != "firmware" and not e.note:
                e.strength, e.note = WEAK, "ignored: this PC is a Hyper-V host (root partition)"

    best: dict[str, int] = {}
    for e in c.items:
        if e.note:
            continue
        best[e.family] = max(best.get(e.family, -1), _RANK[e.strength])
    strong = [fam for fam in FAMILY_LABELS if best.get(fam) == _RANK[STRONG]]
    medium = [fam for fam in FAMILY_LABELS if best.get(fam) == _RANK[MEDIUM]]
    if len(strong) >= 2 or (len(strong) == 1 and len(medium) >= 2):
        level = "detect"
    elif strong or len(medium) >= 2:
        level = "warning"
    elif medium and medium != ["timing"]:
        level = "info"
    else:
        level = None

    counted = [e for e in c.items if not e.note and e.vendor and e.strength != WEAK]
    votes = Counter(e.vendor.split(" (")[0] for e in counted if e.strength == STRONG) or Counter(e.vendor.split(" (")[0] for e in counted)
    vendor = votes.most_common(1)[0][0] if votes else ""
    if "sandbox" in strong:
        vendor = "Windows Sandbox"
    software, running_vms = _host_context(raw, keys)
    return Assessment(level, c.items, strong, medium, vendor, f, hv_gate, software, running_vms)


def _hypervisor_summary(a: Assessment, arm: bool) -> str:
    f = a.cpu
    if not f.supported:
        return "CPUID unavailable"
    if arm:
        return "not evaluated (x64 emulation on an ARM64 PC reports emulated CPUID)"
    if f.hv_root:
        extra = ", nested inside another hypervisor" if f.nested else ""
        return f"Hyper-V root partition (VBS / Hyper-V enabled in this Windows){extra}"
    if f.signatures:
        others = list(dict.fromkeys(v for _, _, v in f.signatures if v != "Hyper-V"))
        if others:
            names = ", ".join(others) + (" with a Hyper-V compatible interface" if f.hv_guest else "")
        else:
            names = "Hyper-V child partition" if f.hv_guest else "Hyper-V"
        guest = f.hv_guest or any(sig in HV_SIGNATURES and v != "Hyper-V" for _, sig, v in f.signatures)
        return f"{names} (guest)" if guest else names
    return "hidden (CPUID hypervisor bit set, no signature)" if f.hv_bit else "none reported by CPUID"


def _evidence_text(a: Assessment, families: list[str]) -> str:
    per_family = 2 if len(families) >= 4 else 3
    parts = []
    for fam in families:
        items = [e for e in a.evidence if e.family == fam and not e.note and e.strength != WEAK]
        # Strongest first, then the items that name the identified vendor.
        items.sort(key=lambda e: (-_RANK[e.strength], e.vendor.split(" (")[0] != a.vendor))
        shown = "; ".join(e.text for e in items[:per_family])
        more = f"; and {len(items) - per_family} more" if len(items) > per_family else ""
        parts.append(f"{FAMILY_LABELS[fam]}: {shown}{more}")
    return ". ".join(parts) + "."


def _spoof_note(raw: dict, a: Assessment) -> str:
    # Only when the platform itself is virtual: a lone MAC or tools artifact
    # can be produced by the user on a real PC.
    if a.level != "detect" and not set(a.strong) & {"firmware", "pci", "devices", "drivers", "cpuid"}:
        return ""
    notes = []
    sm = raw.get("smbios") or {}
    mfr, product = _norm(sm.get("system_manufacturer") or ""), _norm(sm.get("system_product") or "")
    smbios_vm = any(e.family == "firmware" and not e.note and e.text.startswith(("SMBIOS", "registry HARDWARE\\DESCRIPTION", "registry SYSTEM"))
                    for e in a.evidence)
    if a.strong and not smbios_vm and mfr and not PLACEHOLDERS.match(mfr):
        claim = _norm(f"{mfr} {product}")
        notes.append(f"The firmware claims '{claim}' but the hardware is virtual: SMBIOS strings look spoofed.")
    if a.strong and a.cpu.supported and not a.cpu.hv_bit:
        notes.append("The CPU hides the hypervisor (CPUID hypervisor bit cleared), a sign of an anti-detection setup.")
    if a.cpu.hv_root and a.strong:
        notes.append("Hyper-V / VBS runs inside this virtual machine (nested virtualization).")
    return " ".join(notes)


def analyze(raw: dict, ctx: AnalysisContext | None = None) -> StageReport:
    rep = StageReport("vm_check", "Virtual machine")
    a = assess(raw)
    sm = raw.get("smbios") or {}
    host = raw.get("host") or {}

    result = {"detect": f"Virtual machine ({a.vendor or 'unknown'})", "warning": "Possible virtual machine",
              "info": "Weak indicator only"}.get(a.level or "", "No virtual machine found")
    rep.stat("Result", result)
    rep.stat("Hypervisor", _hypervisor_summary(a, (host.get("native_arch") or "").lower() in ("arm64", "aarch64")))
    system = _norm(f"{sm.get('system_manufacturer') or ''} {sm.get('system_product') or ''}")
    rep.stat("System", system or "unknown")
    if a.cpu.brand:
        rep.stat("CPU", a.cpu.brand)
    disk = int(host.get("system_disk_bytes") or 0)
    rep.stat("Hardware", f"{host.get('logical_cpus') or '?'} logical CPUs, {int(host.get('ram_mb') or 0) // 1024} GB RAM"
             + (f", {disk // 10**9} GB system disk" if disk else ""))

    families = a.strong + [m for m in a.medium if m not in a.strong]
    vendor_txt = f" ({a.vendor})" if a.vendor and a.vendor != "Windows Sandbox" else ""
    spoof = _spoof_note(raw, a)
    if a.level == "detect":
        title = ("Scanner is running inside Windows Sandbox" if a.vendor == "Windows Sandbox"
                 else f"Scanner is running inside a virtual machine{vendor_txt}")
        detail = (f"{len(families)} independent evidence families agree. {_evidence_text(a, families)}"
                  + (f" {spoof}" if spoof else "")
                  + " The results of this scan do not describe the player's real PC.")
        rep.add("detect", title, detail, "vm")
    elif a.level == "warning":
        if a.strong == ["sandbox"]:
            title = "Possible Windows Sandbox"
        elif a.strong:
            title = _norm(f"Possible virtual machine ({a.vendor} {FAMILY_PHRASES.get(a.strong[0], a.strong[0])})")
        else:
            title = "Signs of a hidden virtual machine"
        detail = (_evidence_text(a, families) + (f" {spoof}" if spoof else "")
                  + " Not conclusive on its own: ask the player to show Task Manager (Performance, CPU: 'Virtual machine: Yes') or msinfo32.")
        rep.add("warning", title, detail, "vm")
    elif a.level == "info":
        rep.add("info", "Possible virtual machine indicator", _evidence_text(a, a.medium), "context")

    weak_hw = [e for e in a.evidence if e.family == "hardware"]
    if a.level and len(weak_hw) >= 2:
        rep.add("info", "Hardware profile typical of a virtual machine",
                "; ".join(e.text for e in weak_hw) + ". Weak context only: also common on cheap or custom PCs.", "context")
    if a.host_software:
        rep.add("info", "Virtualization software is installed on this PC",
                "; ".join(f"{p}: {ev}" for p, ev in a.host_software)
                + ". Context only: the scan itself runs on this PC.", "context")
    if a.running_vms:
        rep.add("info", "A virtual machine was running during the check",
                ", ".join(a.running_vms) + ". The game could be running inside it; check where Minecraft runs.", "context")
    if host.get("remote_session") or (host.get("session_name") or "").upper().startswith("RDP"):
        rep.add("info", "Scanner runs in a Remote Desktop session",
                f"Session '{host.get('session_name') or '?'}'. The scanned PC may not be the one in front of the player.", "context")

    # -- tables -----------------------------------------------------------
    rep.table("Evidence", ["Family", "Strength", "Vendor", "Evidence", "Note"],
              [[FAMILY_LABELS.get(e.family, e.family), e.strength, e.vendor, e.text, e.note]
               for e in sorted(a.evidence, key=lambda e: (-_RANK[e.strength], e.family))], open=bool(a.level))
    rep.table("Virtualization software on this PC", ["Product", "Evidence"], [list(x) for x in a.host_software])
    fw_rows = [[label, sm.get(key) or ""] for label, key in (
        ("BIOS vendor", "bios_vendor"), ("BIOS version", "bios_version"), ("BIOS date", "bios_date"),
        ("System manufacturer", "system_manufacturer"), ("System product", "system_product"), ("System version", "system_version"),
        ("System family", "system_family"), ("System SKU", "system_sku"), ("System serial", "system_serial"), ("System UUID", "system_uuid"),
        ("Board manufacturer", "board_manufacturer"), ("Board product", "board_product"), ("Chassis manufacturer", "chassis_manufacturer"),
        ("Processor", "processor_version"), ("SMBIOS version", "version"))]
    fw_rows += [["Memory device", m] for m in sm.get("memory_devices") or []]
    fw_rows += [["OEM string", m] for m in sm.get("oem_strings") or []]
    keys = _registry_keys(raw)
    for path in VBS_KEYS:
        for v in (_present(keys, path) or {}).get("values") or []:
            if v.get("name") in ("EnableVirtualizationBasedSecurity", "RequirePlatformSecurityFeatures", "Enabled"):
                fw_rows.append([f"{path.rsplit('\\', 1)[1]} {v.get('name')}", _reg_text(v)])
    fw_rows += [["Firmware type", host.get("firmware_type") or ""], ["OS architecture", host.get("native_arch") or ""],
                ["User / computer", f"{host.get('username') or ''} @ {host.get('computer_name') or ''}"]]
    rep.table("Firmware and host", ["Field", "Value"], [r for r in fw_rows if r[1]])
    rep.table("ACPI tables", ["Signature", "OEM id", "OEM table id", "Creator", "Length", "Markers"],
              [[t.get("signature"), t.get("oem_id"), t.get("oem_table_id"), t.get("creator_id"), t.get("length"),
                ", ".join(t.get("markers") or [])] for t in raw.get("acpi") or []])
    rep.table("CPUID", ["Leaf", "EAX", "EBX", "ECX", "EDX"],
              [[f"0x{int(x.get('leaf') or 0):08X}"] + [f"0x{int(x.get(r) or 0):08X}" for r in ("eax", "ebx", "ecx", "edx")]
               for x in (raw.get("cpu") or {}).get("leaves") or []],
              note=f"Vendor {a.cpu.vendor or '?'}, hypervisor bit {'set' if a.cpu.hv_bit else 'clear'}.")
    t = raw.get("timing") or {}
    if t.get("samples"):
        rep.table("CPU timing (TSC ticks)", ["Measure", "Min", "Median", "P90"],
                  [[name, (t.get(k) or {}).get("min"), (t.get(k) or {}).get("median"), (t.get(k) or {}).get("p90")]
                   for name, k in (("RDTSC back to back", "rdtsc"), ("CPUID", "cpuid"), (f"{t.get('baseline_ops')} multiply-adds", "baseline"))],
                  note=f"{t.get('samples')} samples.")
    pci_rows = []
    for d in raw.get("devices") or []:
        m = _PCI_ID.match(d.get("instance_id") or "")
        if m:
            pci_rows.append([f"{m.group(1).upper()}:{m.group(2).upper()}", d.get("friendly_name") or d.get("description") or "", d.get("service") or ""])
    rep.table("PCI devices", ["Vendor:Device", "Name", "Driver"], sorted(pci_rows))
    rep.table("Network adapters", ["Description", "MAC", "Default route", "Device"],
              [[x.get("description"), x.get("mac"), "yes" if x.get("has_gateway") else "", x.get("pnp_instance_id")]
               for x in raw.get("adapters") or []])
    rep.table("Collector errors", ["Error"], [[e] for e in raw.get("errors") or []])
    return rep
