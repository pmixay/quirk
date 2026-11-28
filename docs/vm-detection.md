# Virtual machine and sandbox detection

A player can defeat a screenshare by running the scanner inside a clean virtual machine (or Windows
Sandbox) while cheating on the host: every other stage then inspects the wrong PC. The `vm_check` task
runs **first** in the plan (`server/quirk_server/plan.py`) and has its own report section ("Virtual
machine").

* Agent: `crates/agent/src/tasks/vm/` collects raw evidence only (protocol types in
  `crates/proto/src/vm.rs`, every field `#[serde(default)]`). It takes well under a second: the slowest
  parts are the PnP device enumeration and a 20 ms CPU warm-up before the timing samples.
* Server: `server/quirk_server/analysis/vm.py` holds every rule, strength and threshold and builds the
  task spec (registry keys, ACPI markers, sample counts), so rules can be tuned without rebuilding the
  agent. Tests: `server/tests/test_vm_check.py`.

## What the agent collects

| Data | Source (Windows) |
|---|---|
| CPUID leaf 0 vendor, leaf 1 (hypervisor bit), brand string, raw registers of `0x40000000 + n * 0x100` (n = 0..15) and their sub-leaves | `__cpuid_count` |
| Timing: RDTSC back to back, RDTSC around `CPUID(0)`, RDTSC around 100 dependent multiply-adds (min / median / p90 over 200 interleaved samples, thread pinned to one CPU at raised priority) | `_rdtsc`, `_mm_lfence` |
| SMBIOS: BIOS, system, board, chassis, processor fields, memory devices, OEM strings, every string | `GetSystemFirmwareTable('RSMB')` |
| ACPI tables: signature, OEM id, OEM table id, creator id, server-supplied markers found in the body | `EnumSystemFirmwareTables('ACPI')` + `GetSystemFirmwareTable` (DSDT added explicitly) |
| Present PnP devices: instance id, description, class, bound service, hardware ids | `SetupDiGetClassDevs(DIGCF_PRESENT \| DIGCF_ALLCLASSES)` |
| Every driver and service with its state | `EnumServicesStatusEx` |
| Running process names | Toolhelp snapshot |
| IPv4 adapters: MAC, default gateway, PnP instance of the adapter | `GetAdaptersInfo` + `Control\Network\{4D36E972...}\{GUID}\Connection\PnPInstanceId` |
| Registry: BIOS keys, `Control\SystemInformation`, DeviceGuard (VBS), guest tools keys, host software keys, `HARDWARE\ACPI\*` OEM subkeys, `HARDWARE\DEVICEMAP\Scsi` identifiers | `registry_read` collector |
| Host facts: native architecture, firmware type, logical CPUs, RAM, system disk size, user, profile, computer name, Remote Desktop | `IsWow64Process2`, `GetFirmwareType`, `GetSystemInfo`, `GlobalMemoryStatusEx`, `GetDiskFreeSpaceEx`, `GetSystemMetrics(SM_REMOTESESSION)` |

Collector failures land in `errors` (shown in a table), never fail the task.

## Decision

Evidence items belong to independent **families** and have a **strength**:

* `strong`: produced only by a virtual platform; no known plain-Windows false positive;
* `medium`: typical of virtual machines or anti-detection setups, rare on real PCs;
* `weak`: context that is common on real PCs; never raises the level.

| Result | Level | Score |
|---|---|---|
| Strong evidence from 2 or more families, or strong evidence from 1 family plus medium evidence from 2 other families | one **detect** "Scanner is running inside a virtual machine (vendor)" / "Scanner is running inside Windows Sandbox", evidence list in the detail | 100 |
| Strong evidence from 1 family, or medium evidence from 2 families | one **warning** "Possible virtual machine (vendor family)" / "Signs of a hidden virtual machine" | 12 |
| Medium evidence from 1 family (timing alone is not reported) | info "Possible virtual machine indicator" | 2 |
| Host-side virtualization software, a VM running during the check, Remote Desktop session, weak hardware profile (only next to a medium/strong indicator) | info (category `context`, capped at 8 for the stage) | 2 |

Default installs of VirtualBox, VMware, Hyper-V, QEMU/KVM/Proxmox, Parallels, Xen, Windows Sandbox and cloud
VMs produce 4 to 7 strong families. The detail names the vendor, lists up to 3 items per family, and adds
notes when the SMBIOS strings contradict virtual hardware ("SMBIOS strings look spoofed"), when the CPU
hides the hypervisor bit, or when Hyper-V / VBS runs nested inside the VM. A cloud gaming PC is also a VM:
the moderator decides whether the player legitimately plays there.

## Checks

### Firmware (SMBIOS, BIOS registry, ACPI)

| Check | Strength | Known false positives / handling |
|---|---|---|
| SMBIOS / registry BIOS strings (`HARDWARE\DESCRIPTION\System`, `...\System\BIOS`, `Control\SystemInformation`) matching `VirtualBox`, `innotek`, `VBOX`, `VMware`, `440BX Desktop Reference Platform`, `QEMU`, `Bochs`, `BXPC`, `Standard PC (i440FX/Q35`, `KVM`, `Proxmox`, `oVirt`/`RHEV`, `OpenStack`, `Nutanix`, `Amazon EC2`, `Google Compute Engine`, `DigitalOcean`, `Alibaba Cloud`, `Tencent Cloud`, `Hetzner`, `Vultr`, `Scaleway`, `Parallels`/`PRLS`, `Xen`/`HVM domU`, `bhyve`, `Hyper-V`/`VRTUAL` | strong | None known. "Microsoft Corporation" alone (Surface) is not matched; `Google` alone (Pixelbook / Chromebook) is not matched. |
| SMBIOS system / board product or system family exactly `Virtual Machine` (Hyper-V with a Microsoft manufacturer, VirtualBox family) | strong | Never on physical firmware. |
| ACPI OEM ids (`VBOX`, `VMWARE`, `BOCHS`, `BXPC`, `VRTUAL`, `PRLS`, `Xen`) from the live tables and from the boot-time registry copy `HARDWARE\ACPI\{DSDT,FADT,RSDT,FACS}\<OEM>` | strong | `PTLTD` (Phoenix) is real firmware too and is not matched. |
| ACPI table bodies containing `VirtualBox`, `innotek`, `VMware`, `VMWARE`, `QEMU0001`, `QEMU0002`, `BOCHS`, `Parallels`, `VRTUAL`, `VMBus`, `Hyper_V_Gen_Counter` (AML names survive patched OEM ids) | strong | Only long vendor-specific strings; 4-byte names are not searched to avoid random AML matches. |
| `WAET` table present (Windows ACPI Emulated devices Table: tells Windows that RTC / PM timer are emulated) | medium | Defined for virtual platforms only; kept medium because it carries no vendor. |
| ACPI OEM id of a table differs between the boot-time registry copy and the live firmware table API | medium | Hooked firmware table providers (VMwareHardenedLoader style). The registry copy is rebuilt from the same tables at every boot; ids are compared as letters and digits (`VBOX__` = `VBOX  `, `_ASUS_` = `_ASUS_`). |
| BIOS vendor / version `SeaBIOS`, `OVMF`, `EDK II` | medium | Coreboot / MrChromebox payloads and development boards; only BIOS fields are checked. |
| Placeholder SMBIOS strings (`To be filled by O.E.M.`, `Default string`, `System manufacturer`, ...) | weak | Very common on custom PCs: context only. |

### PCI ids of present devices

| Check | Strength | Known false positives / handling |
|---|---|---|
| Vendor `80EE` (VirtualBox), `15AD` (VMware, also VirtualBox VMSVGA), `1AF4` (virtio), `1B36` (QEMU), `1AB8` (Parallels), `5853` (Xen), `1D0F` (Amazon Nitro), `1AE0` (Google gVNIC), device `1234:1111` (Bochs/QEMU VGA) | strong | None: these vendors only ship virtual hardware. Only *present* devices count (`DIGCF_PRESENT`), so leftovers of an old P2V image do not. |
| Emulated legacy chipsets: Intel 440FX `8086:1237`, PIIX3 `8086:7000/7010/7020`, PIIX4 `8086:7110..7113`, 440BX `8086:7190..7192`, Apple KeyLargo USB `106B:003F` (VirtualBox OHCI) | strong | Pentium II/III era (no SSE2): such boards cannot run Windows 10/11. Hypervisors cannot drop them without changing the machine type, so they survive SMBIOS spoofing. |
| Vendor `1414` (Hyper-V virtual PCI), Intel 82540EM `8086:100E` / 82545EM `8086:100F`, AMD PCnet `1022:2000`, ES1371 `1274:1371`, AC'97 `8086:2415`, Cirrus GD5446 `1013:00B8`, S3 Trio `5333:8811`, DEC 21140 `1011:0009` | medium | 1990s / early 2000s cards that rarely survive in a Windows 10/11 PC. |
| QEMU Q35 `8086:29C0` / ICH9 `8086:2918`, RTL8139 `10EC:8139` | weak | Real 2007 G31/P35 boards and cheap PCI NICs still run Windows 10. |

### Virtual disks and buses (devices)

| Check | Strength | Known false positives / handling |
|---|---|---|
| Disk / CD-ROM instance ids with `VBOX`, `VMWARE`, `NECVMWAR`, `QEMU`, `Red_Hat`, `XENSRC`; Hyper-V generation 1 `IDE\DiskVirtual_HD`, `IDE\CdRomMsft_Virtual_CD` | strong | `Msft Virtual Disk` / `Msft Virtual DVD-ROM` are **not** used: Windows creates them on every PC when a VHD(X) or ISO is mounted (WSL, Docker, Dev Drive). |
| `HARDWARE\DEVICEMAP\Scsi` identifiers (`VBOX HARDDISK`, `VMware Virtual disk`, `QEMU HARDDISK`, ...) | strong | Same rule as above. |
| `ACPI\QEMU0001/0002` (pvpanic, fw_cfg), `ACPI\VBOX*`, `XENBUS\` / `XENVBD\` / `XENVIF\`, USB `VID_80EE` (VirtualBox tablet), `VID_0627&PID_0001` (QEMU tablet) | strong | None known. Host-side USB capture by VirtualBox keeps the real vendor id. |
| Hyper-V guest side: `ACPI\VMBUS`, `ACPI\MSFT1000`, `ACPI\HYPER_V_GEN_COUNTER*`, `VMBUS\{class}` for the guest device classes (netvsc, storvsc, synthetic video / keyboard / mouse, integration services, dynamic memory, vPCI, RDV, guest services); other `VMBUS\` devices medium; USB `VID_0E0F` (VMware virtual USB) medium | strong / medium | A Hyper-V host exposes its VMBus provider, VID and virtual switch as `ROOT\` devices, never as these ids. Gated on root partitions (see below). |

### Guest drivers, guest tools, MAC

| Check | Strength | Known false positives / handling |
|---|---|---|
| Running guest drivers / services: VBoxGuest, VBoxMouse, VBoxSF, VBoxWddm, VBoxVideo, VBoxService; vmhgfs, vmmouse, vmusbmouse, vm3dmp, vmxnet3ndis6, pvscsi, vmmemctl, VMTools, VGAuthService, vmvss; vioscsi, viostor, netkvm, balloon, vioser, viorng, vioinput, viofs, fwcfg, qxl(dod), QEMU-GA, spice-agent; vmic* integration services, storvsc, netvsc, hyperkbd, HyperVideo; prl_*; xen* | strong | Hyper-V integration services and storvsc / netvsc / hyperkbd / HyperVideo exist on **every** Windows install but only start when the matching VMBus device exists, so only `running` counts. `vmci`, `vsock`, `vmrawdsk` are left out: VMware Workstation installs them on hosts too. |
| Devices bound to those drivers, or named like guest-driver devices (`VirtualBox Graphics Adapter`, `VMware SVGA`, `vmxnet`, `Red Hat VirtIO`, `QXL`, `Microsoft Hyper-V Video/Network Adapter/...`) | strong | `ROOT\` / `SWD\` software devices are ignored (host-only adapters, vmnet adapters, VMCI host device). |
| Guest tools processes: vboxservice, vboxtray, vmtoolsd, vm3dservice, vgauthservice, vmacthlp, qemu-ga, vdagent, vdservice, blnsvr, prl_cc, prl_tools, xenservice, ... | strong | Host applications (VirtualBox.exe, vmware.exe, vmware-vmx.exe) are host context, not guest tools. |
| Guest tools registry keys: VirtualBox Guest Additions, VMware Tools, Hyper-V `SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters` (host name, VM name pushed by the host), Parallels Tools, Citrix XenTools / XenSource | strong | Gated on root partitions for the Hyper-V key. |
| MAC OUI of an adapter on a hardware bus (`PCI\`, `USB\`, `VMBUS\`, `XENVIF\`): `08:00:27` VirtualBox, `00:05:69` `00:0C:29` `00:1C:14` `00:50:56` VMware, `52:54:00` QEMU/KVM, `00:15:5D` Hyper-V, `00:1C:42` Parallels, `00:16:3E` Xen, `00:03:FF` Virtual PC | strong | VirtualBox host-only (`0A:00:27`), VMware vmnet (`00:50:56`), Hyper-V / WSL / Docker vEthernet (`00:15:5D`) adapters are root-enumerated software adapters: shown, never counted. Adapters with an unknown bus are ignored too. A user can set any MAC on a real PC, so a lone MAC hit is only a warning and never claims spoofed firmware. |

### CPUID and timing

| Check | Strength | Known false positives / handling |
|---|---|---|
| Hypervisor signature at `0x40000000 + n * 0x100`: `VMwareVMware`, `VBoxVBoxVBox`, `KVMKVMKVM`, `Linux KVM Hv`, `TCGTCGTCGTCG`, `XenVMMXenVMM`, `prl hyperv`, `bhyve bhyve`, `ACRNACRNACRN`, `QNXQVMBSQG`, ... | strong | Never visible on a Hyper-V root partition. Unknown signatures (with the hypervisor bit set) are medium: bare-metal hypervisors of security products may use their own. The base range only counts with the hypervisor bit, because Intel CPUs return basic-leaf data there on bare metal. |
| `Microsoft Hv` **child partition**: CPUID `0x40000003` EBX has neither CreatePartitions (bit 0 = privilege bit 32) nor CpuManagement (bit 12 = privilege bit 44) | strong | See "Hyper-V root partition" below. |
| CPUID `0x40000004` EAX bit 12: the hypervisor runs nested inside a Hyper-V partition | strong | Only true inside a VM. |
| CPU brand of a QEMU named model (`QEMU Virtual CPU`, `Common KVM processor`, `Intel Core Processor (Skylake)`, `AMD EPYC Processor`, `(Penryn Class ...)`) | strong | Real Intel brands carry "(R)", real EPYC brands a model number. |
| CPUID cost >= 2.5 x the 100-operation baseline and >= 750 TSC ticks while the hypervisor bit is **clear** (hidden hypervisor) | medium | CPUID always exits under VT-x / AMD-V (Intel SDM 3C, "instructions that cause VM exits unconditionally"). Never counted when the hypervisor bit is set (that includes every VBS / Hyper-V / WSL2 host, where CPUID exits too). The ratio to the baseline cancels CPU frequency scaling. Bare-metal hypervisors of security products (Kaspersky, Avast hardware-assisted virtualization) can hide the bit and still exit: timing alone is never reported, and it can never reach detect without strong evidence from another family. |
| RDTSC back to back >= 400 ticks (TSC trapped by a hypervisor) | medium | Same gating as above. |

Leaf numbers and privilege bits: Hyper-V Top Level Functional Specification, "Feature and interface
discovery" (leaves 0x40000000 to 0x4000000A, partition privilege flags, implementation recommendations).

### Windows Sandbox

| Check | Strength | Known false positives / handling |
|---|---|---|
| Running as `WDAGUtilityAccount` (user name or profile `C:\Users\WDAGUtilityAccount`) | strong | The account exists, **disabled**, on most Windows 10/11 PCs (Application Guard / Sandbox): only *running as* it counts. |
| Container Execution Agent `CExecSvc` running | strong | Runs inside Sandbox and Windows containers, not on hosts. |

Sandbox is also a Hyper-V child partition with VMBus devices, so it normally collects 4 or more families.

### Hardware profile (weak context)

1 to 2 logical CPUs, 4 GB RAM or less, a system disk under 80 GB, no ACPI thermal zone / fan / battery
device, fewer than 12 PCI device ids, only the Microsoft Basic Display Adapter, placeholder SMBIOS strings.
All of these are common on cheap or custom desktops: they are listed in the evidence table and summarised
in one info finding only when a medium or strong indicator exists. They never change the level.

### Host context (info)

* Virtualization software installed: VirtualBox (VBoxSup, VBoxNetLwf, VBoxUSBMon, VBoxNetAdp, VBoxSDS,
  `SOFTWARE\Oracle\VirtualBox`), VMware Workstation / Player (vmx86, hcmon, VMnetAdapter, VMnetBridge,
  VMAuthdService, `SOFTWARE\VMware, Inc.\VMware Workstation`), Hyper-V role (vmms), Host Compute Service
  (vmcompute, running), Container Manager (CmService, running), WSL (WslService, LxssManager, vmmemWSL),
  Docker Desktop (com.docker.service, Docker Desktop.exe), Hyper-V worker processes (vmmem, vmwp).
  One finding lists them all.
* A virtual machine was running during the check: vmware-vmx, VirtualBoxVM, VBoxHeadless,
  qemu-system-*, vmconnect, WindowsSandboxClient. The game could run inside that VM.
* Remote Desktop session (`SM_REMOTESESSION`, `SESSIONNAME=RDP-Tcp#n`).

## Plain-Windows false-positive traps

* **Hyper-V root partition.** VBS, HVCI / Memory Integrity, Credential Guard, Hyper-V, WSL2, Docker
  Desktop and the Windows Sandbox feature make Windows itself run on the hypervisor: hypervisor bit set,
  `Microsoft Hv` at 0x40000000, CPUID exits. The root partition holds CreatePartitions / CpuManagement
  (CPUID 0x40000003 EBX bits 0 / 12; the Linux kernel uses the same privilege flags to detect that it is
  the root partition, and VMAware uses them to tell a "Hyper-V artifact" host from a real VM), so it never
  produces CPUID evidence and timing is ignored. In addition, every Hyper-V *guest* artifact (VMBus devices,
  integration services, `Guest\Parameters`, `00:15:5D` on VMBus, PCI vendor `1414`) is downgraded to weak
  ("ignored: this PC is a Hyper-V host") while CPUID says root, the firmware is real and the nested flag is
  clear. A VM that runs VBS itself still gets detected: its firmware says `Virtual Machine` (Hyper-V) or its
  other families (VMware / VirtualBox / QEMU artifacts) are not gated.
* **Hosts with VirtualBox / VMware / Hyper-V / WSL / Docker.** Host-only, vmnet and vEthernet adapters are
  `ROOT\` devices and never count for MAC or device rules; host drivers and processes are host context
  (info), not guest evidence; `vmci` / `vsock` are not used as guest drivers.
* **Placeholder SMBIOS, Microsoft Basic Display Adapter, missing thermal / fan / battery data**: weak only.
* **Surface** reports "Microsoft Corporation": only `Virtual Machine` products or `Hyper-V` / `VRTUAL`
  BIOS strings match.
* **Mounted VHD(X) / ISO** create `Msft Virtual Disk` / `Msft Virtual DVD-ROM`: not used.
* **Timing noise** (power saving, VBS, security-product hypervisors): medium at most, only with the
  hypervisor bit clear, never reported alone, never sufficient for detect.
* **Windows on ARM**: x64 emulation reports emulated CPUID; on `arm64` CPUID and timing evidence is ignored.

## Hardened setups

What anti-detection guides change and what is left:

| Setup | Left over | Typical result |
|---|---|---|
| VMware with `SMBIOS.reflectHost`, `hypervisor.cpuid.v0 = FALSE`, VMwareHardenedLoader (patched firmware table strings), no VMware Tools, changed MAC, e1000e NIC | VMware PCI ids (SVGA `15AD:0405`, VMCI `15AD:0740`, root ports `15AD:07A0`), 440BX / PIIX4 chipset, `WAET`, boot-time registry ACPI OEM ids, CPUID exit cost | detect (PCI strong + firmware and timing medium, or registry OEM ids strong), warning when only the PCI ids remain |
| VirtualBox with `setextradata` DMI / ACPI OEM strings, no Guest Additions, `paravirtprovider none` | 440FX / PIIX3 / KeyLargo, `80EE:CAFE`, emulated NIC / audio, disk model unless changed | warning or detect |
| QEMU/KVM with `-cpu host,kvm=off,-hypervisor`, SMBIOS and disk model spoofing, e1000e | fw_cfg `ACPI\QEMU0002` (DSDT marker and device), QEMU PCIe root ports `1B36:000C`, `BOCHS` / `BXPC` OEM ids unless `oem-id` is set, CPUID exit cost | detect in most configurations |
| pafish / al-khaser style evasion of guest-tools, MAC, registry and process checks | platform-level traces above | as above |

## Not implemented (and why)

* VMware backdoor I/O port (`in eax, dx` with `VMXh`), `SIDT` / `SGDT` / `SLDT` "red pill", trap-flag
  tricks: they need structured exception handling around privileged instructions (a crash risk in a Rust
  user-mode agent), break under UMIP, and are disabled by `monitor_control.restrict_backdoor`.
* WMI thermal / fan queries (`MSAcpi_ThermalZoneTemperature`, `Win32_Fan`): slow COM, and absent data is
  normal on desktops; ACPI thermal / fan / battery devices give the same weak hint.
* TSC frequency versus wall clock drift (TSC offsetting to hide exits): planned, needs careful calibration.

## Verification status

Unit tests cover the SMBIOS / ACPI parsers (synthetic VirtualBox table, truncated and corrupt input), CPUID
register decoding and timing statistics, a protocol round trip of a real collection, and the server rules
on realistic evidence sets (Windows 11 with VBS + WSL2 + Docker, VirtualBox / VMware host, cheap custom PC,
Surface, ARM64, Remote Desktop, VirtualBox / VMware / Hyper-V / QEMU-KVM / Sandbox / cloud guests, Hyper-V
guest running VBS, hardened VMware). The collector runs on Linux for development (CPUID, timing, DMI and
ACPI tables from `/sys/firmware`, PCI ids from sysfs); on the Firecracker build machine it reports
`KVMKVMKVM`, virtio PCI ids and a CPUID cost of about 16,000 TSC ticks against a baseline of about 180.
The Windows collectors compile for `x86_64-pc-windows-gnu` but have not run on Windows yet. To confirm on
real machines before relying on single rules:

* the Hyper-V root partition privilege bits on a VBS-only PC (no Hyper-V role) and on Windows 11 24H2+;
* that a Hyper-V host never shows guest-class `VMBUS\` devices or running integration services (the
  root-partition gate covers it either way);
* the L1 nested flag (CPUID 0x40000004 bit 12) inside Hyper-V guests that run VBS;
* exact device descriptions / instance ids of current VirtualBox, VMware, Parallels, Xen and Sandbox guests,
  the Sandbox SMBIOS strings, and the host-only / vmnet adapter instance ids;
* bare-metal CPUID / baseline ratios on a range of CPUs (power saving, hybrid cores) and with security
  products that run their own hypervisor.

## References

* al-khaser anti-VM checks: https://github.com/LordNoteworthy/al-khaser
* pafish: https://github.com/a0rtega/pafish
* VMAware (Hyper-V root partition vs guest, "Hyper-V artifact"): https://github.com/kernelwernel/VMAware
* Hyper-V Top Level Functional Specification, feature discovery (CPUID 0x40000000 to 0x4000000A, partition
  privilege flags, nested flag): https://learn.microsoft.com/virtualization/hyper-v-on-windows/tlfs/feature-discovery
* Linux kernel `arch/x86/kernel/cpu/mshyperv.c` (root partition from the privilege flags) and
  `include/linux/hyperv.h` (VMBus device class GUIDs)
* Hyper-V integration services: https://learn.microsoft.com/virtualization/hyper-v-on-windows/reference/integration-services
* `GetSystemFirmwareTable`: https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable
* Windows Sandbox configuration (`C:\Users\WDAGUtilityAccount`): https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file
* DMTF SMBIOS specification (DSP0134): https://www.dmtf.org/standards/smbios
* ACPI specification, reserved table signatures (WAET: Windows ACPI Emulated Devices Table): https://uefi.org/specifications
* Intel SDM Vol. 3C, "Instructions That Cause VM Exits Unconditionally" (CPUID)
* QEMU x86 CPU models: https://www.qemu.org/docs/master/system/i386/cpu.html
* VMwareHardenedLoader: https://github.com/hzqst/VmwareHardenedLoader
* VBoxHardenedLoader: https://github.com/hfiref0x/VBoxHardenedLoader
* PCI ID repository: https://pci-ids.ucw.cz/
* IEEE OUI registry: https://standards-oui.ieee.org/
