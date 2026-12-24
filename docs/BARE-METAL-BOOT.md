# Booting FlowOS v1.2.0 on Real Hardware (Bare Metal UEFI)

FlowOS `build/flowos.img` is a **genuine GPT-partitioned UEFI bootable disk image** — NOT a VM-only image. You can flash it straight to a USB drive and boot FlowOS on a real 64-bit x86-64 PC or laptop instead of Windows.

## Disk Image Layout
- **Partition Table:** Standard GUID Partition Table (GPT) with Protective MBR
- **Partition 1:** EFI System Partition (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`), FAT32, 62 MiB
- **Boot Files:**
  - `/EFI/BOOT/BOOTX64.EFI` — 100% Pure-Flow UEFI Bootloader (verifies SLH-DSA-SHAKE-128f signature before booting)
  - `/EFI/FLOWOS/KERNEL.ELF` & `/EFI/FLOWOS/KERNEL.SIG` (plus root copies `/KERNEL.ELF` & `/KERNEL.SIG`)

---

## Step 1: Flash `flowos.img` to a USB Flash Drive

Use any USB stick **128 MB or larger** (all existing data on the USB drive will be erased).

### On Windows (Rufus — Recommended)
1. Download **Rufus** from `rufus.ie`.
2. Plug in your USB flash drive.
3. Click **SELECT** and choose `flowos.img`.
4. Leave Partition scheme as **GPT** and Target system as **UEFI (non CSM)** (Rufus writes raw `.img` files directly in DD mode).
5. Click **START** and wait for **READY**.

### On Windows / macOS / Linux (balenaEtcher)
1. Open **balenaEtcher**.
2. Click **Flash from file** -> choose `flowos.img`.
3. Click **Select target** -> choose your USB drive.
4. Click **Flash!**.

### On Linux / macOS Terminal (`dd`)
Replace `/dev/sdX` with your actual USB device (check with `lsblk` on Linux or `diskutil list` on macOS — **never** write to your main OS drive!):

```bash
sudo dd if=build/flowos.img of=/dev/sdX bs=4M status=progress conv=fsync
sudo sync
```

---

## Step 2: BIOS / UEFI Settings (Before Booting)

Enter your PC's UEFI setup screen (usually **F2**, **Del**, or **F10** right after pressing Power):
1. **Boot Mode:** Set to **UEFI** (disable Legacy/CSM-only mode).
2. **Secure Boot:** Set to **Disabled** (FlowOS runs its own NIST FIPS 205 SLH-DSA-SHAKE-128f post-quantum Secure Boot inside `BOOTX64.EFI`; Windows' factory Microsoft keys won't recognize FlowOS unless you enroll FlowOS's key manually).
3. **Fast Boot:** Set to **Disabled** so USB boot devices are initialized cleanly.
4. Save & Exit.

---

## Step 3: Boot FlowOS Instead of Windows

Plug in the FlowOS USB drive, power on the computer, and tap your **Boot Menu key** immediately:

| Brand | Boot Menu Key | UEFI Setup Key |
|---|---|---|
| **Lenovo** (ThinkPad / ThinkSystem / IdeaPad) | **F12** (or Novo button) | **F1** or **F2** |
| **Dell** | **F12** | **F2** |
| **HP** | **F9** | **F10** |
| **ASUS** | **F8** or **Esc** | **F2** or **Del** |
| **MSI** | **F11** | **Del** |
| **Acer / Gigabyte** | **F12** | **F2** or **Del** |

Select your **UEFI USB Drive (`FlowOS ESP`)** from the boot menu.
You will see the **Flow BIOS Portable** screen verify the SLH-DSA-SHAKE-128f kernel signature, then launch directly into FlowOS!

---

## Step 4: Connect Your iPhone USB Hotspot

FlowOS v1.0 includes a built-in pure-Flow **Apple iPhone USB Tethering (`ipheth`, VID `0x05AC`) + USB CDC-ECM + RFC 2131 DHCPv4** driver:

1. Connect your iPhone to a USB port on the computer with a Lightning or USB-C cable.
2. Unlock your iPhone and tap **"Trust This Computer"** if prompted.
3. On your iPhone, go to **Settings -> Personal Hotspot** and turn **Allow Others to Join** ON (keep the Personal Hotspot screen open for a few seconds if it doesn't wake immediately).
4. FlowOS's `usb_ipheth` driver automatically matches Apple `0x05AC` (Class `0xFF`, Subclass `0xFD`, Protocol `0x01`), queries your hardware MAC (`0x00`) and carrier state (`0x45`), strips the 2-byte `ipheth` RX alignment header, and runs **DHCPv4** (`DISCOVER -> OFFER -> REQUEST -> ACK`) to obtain a `172.20.10.x` IPv4 lease and gateway `172.20.10.1`.
5. Open **Settings -> Network & Hotspot** (or type `open network` in Terminal) to view live interface, carrier, and DHCPv4 lease status.

---

## Lenovo ThinkSystem SE350 ("Pixel") Hardware Support Matrix — FlowOS v1.2.0

Target: Intel Xeon D-2143IT (8 cores / 16 threads), 64 GB DDR4 ECC, 960 GB M.2 SATA SSD (AHCI), Intel X722 10GbE + Intel I210 1GbE, XClarity Controller VGA (UEFI GOP), NVIDIA A2.

"Verified in QEMU" means exercised against QEMU's real emulated hardware devices. **Nothing below has been booted on the physical SE350 yet**; rows marked "Ready for Pixel hardware test" are implemented but untested on that machine.

| Pixel Hardware | FlowOS v1.2.0 Status | Evidence / Notes |
|---|---|---|
| **UEFI boot from USB (XClarity VGA GOP)** | **Verified in QEMU/OVMF; ready for Pixel test** | GPT + FAT32 ESP image, SLH-DSA-SHAKE-128f kernel signature check. |
| **64 GB DDR4 ECC RAM** | **Verified in QEMU (512 MiB); ready for Pixel test** | `BOOTX64.EFI` passes the UEFI memory map; the PMM allocates 4 KiB pages from it and builds 4-level paging up to the highest RAM address (max 512 GiB). ECC itself is handled by the memory controller/firmware; FlowOS does not read ECC error registers. QEMU: `[FLOW-PMM] UEFI_RAM_READY TOTAL_MB=505`. |
| **64-bit PCIe MMIO BARs** | **Verified in QEMU** | All PCI memory BARs, including 64-bit BARs above 4 GiB, are identity-mapped before switching CR3. QEMU: `[FLOW-PMM] MMIO_BAR64_MAPPED ... BASE=000000C000044000`. |
| **960 GB M.2 SATA SSD (AHCI)** | **Verified in QEMU (`-device ich9-ahci` + SATA disk); ready for Pixel test** | Real AHCI 1.3.1 DMA: `IDENTIFY DEVICE`, `READ DMA EXT`, `WRITE DMA EXT` (LBA48). GPT-partitioned disks are detected and skipped so the boot USB/OS disk is not overwritten. VaultFS order: NVMe → AHCI SATA → ATA PIO. QEMU: `[FLOW-AHCI] SATA_IDENTIFY_OK`, `[FLOW-AHCI] SATA_RW_VERIFIED LBA=128 BYTES=512`. |
| **8C/16T multicore (SMP)** | **Verified in QEMU `-smp 4` (4 cores online); ready for Pixel test** | ACPI MADT enumeration, Local APIC, 16→32→64-bit trampoline at `0x8000`, INIT-SIPI-SIPI. Application processors currently park in a `HLT` loop; the kernel does not yet schedule work on them, so today this proves cores can be brought online, not parallel speedup. Hyperthread siblings are counted as separate MADT processors. QEMU: `[FLOW-SMP] CORES_ONLINE=4/4 SMP_ACTIVE_OK`. |
| **Intel I210 1GbE** | **Driver implemented; verified in QEMU with the register-compatible Intel 82576 (`-device igb`, `8086:10C9`)** | Real MMIO reset, MAC read from RAL0/RAH0, RX/TX descriptor rings, TX/RX paths wired as fallback into the network stack when e1000 is absent. I210 device IDs `8086:1533/1536/1537/157B` are matched but QEMU has no I210 model, so I210 itself needs a Pixel test. |
| **Intel X722 10GbE** | **Probe only** | PCI detection + BAR0 + `GLGEN_RSTAT` read. No X722 packet TX/RX yet (i40e admin queues, queues and firmware interaction are still to be written). |
| **iPhone USB Hotspot (xHCI)** | **Engine ready; loopback self-test in QEMU** | Real xHCI Control (Setup/Data/Status) and Bulk (Normal) Transfer Ring submission, doorbell and Transfer Event polling are implemented, and ipheth wrappers call them. QEMU has no iPhone, so the DHCP lease shown in logs is a simulated loopback (`SIMULATED_LOOPBACK_TEST_OK`). Live iPhone traffic needs a Pixel test. |
| **Power / thermal (Xeon D)** | **Verified in QEMU (HLT idle); thermal read ready for Pixel test** | Kernel idle loop uses `HLT` woken by the PIT IRQ0. CPUID leaf 6 DTS/HWP probed; thermal MSRs read only when DTS is reported. QEMU reports `DTS=0 HWP=0`, so no temperature is shown there. HWP is probed but not programmed. |
| **Settings → System & About** | **Verified in QEMU** | Shows cores online/detected, RAM MiB, paging ceiling, free pages, AHCI SATA status, NIC list, HLT idle cycles. Open with the `open about` terminal command or click **System & About**. |
| **NVIDIA A2 GPU (Ampere, CUDA)** | **Not supported — future work** | Display uses the UEFI GOP framebuffer (XClarity VGA) with CPU rendering. No NVIDIA driver, no CUDA/compute. |


## Bare-Metal Hardware Compatibility Matrix (Honest Status)

| Subsystem | Status on Bare Metal (v1.0) | Notes |
|---|---|---|
| **UEFI Boot & Display (GOP)** | **Supported** | Queries active UEFI GOP mode/pitch; selects `1024x768` when available and safely clamps logical canvas `<= 1024x768` using real hardware scanline pitch on 1080p/4K displays. |
| **Post-Quantum Secure Boot** | **Supported** | NIST FIPS 205 SLH-DSA-SHAKE-128f + SHA3-256 verification before jumping to `KERNEL.ELF`. |
| **USB xHCI + USB Keyboard/Mouse** | **Supported** | PCI xHCI controller init, Command/Event rings, scratchpad buffers, root-hub port reset & HID boot-protocol polling, plus PS/2 fallback. |
| **iPhone USB Hotspot (`ipheth`) & USB CDC-ECM** | **Supported** | Apple `0x05AC` `ipheth` + CDC-ECM descriptor matcher, control transfers, 2-byte RX framing, and RFC 2131 DHCPv4 client. |
| **Wired Ethernet** | **Intel e1000** | Supported natively for Intel 8254x/e1000 NICs. Realtek/Intel I225/Wi-Fi PCIe NICs are not yet included — use iPhone USB Hotspot or a USB CDC-ECM Ethernet adapter. |
| **Storage (NVMe & ATA/IDE)** | **Supported** | Bare-metal NVMe Admin/IO queues + ATA PIO fallback for encrypted VaultFS v3 (`XChaCha20-Poly1305`). AHCI controller probing is included. |
| **Built-in Wi-Fi / Bluetooth** | **Not yet supported** | Planned post-v1.0; use **iPhone USB Hotspot** over USB cable today. |
| **GPU 3D Hardware Acceleration** | **Software 2D/Glass** | Uses CPU-rendered 32-bit BGRA Liquid Glass compositing over UEFI GOP framebuffer (works on Intel, AMD, and NVIDIA GPUs with zero proprietary drivers). |
| **Audio (HDA / USB Audio)** | **Not yet supported** | Visual FlowMedia photo/video playback works; hardware audio output is planned post-v1.0. |


## Installing FlowOS v1.3.0 Permanently onto an Internal SSD (Unplugged USB)

FlowOS v1.3.0 includes a 100% pure-Flow **Bare-Metal Disk Installer & GPT Partition Manager** (`kernel/gpt_installer.flow` + `kernel/ui_installer.flow`):

1. **Boot the Live USB:** Flash `flowos.img` onto a USB drive and boot via UEFI (on Lenovo ThinkSystem SE350 / Pixel, press **F12** at POST and select the UEFI USB device).
2. **Open the Disk Installer:**
   - On the OOBE Welcome screen, click **Install FlowOS to Disk**, **or**
   - From the desktop, open **Settings → Install FlowOS**, **or**
   - In the Terminal, run `install-os` (or `ui-installer`).
3. **Select Your Target Internal SSD:**
   - The left panel lists all detected physical **NVMe**, **AHCI SATA** (including Pixel's 960 GB M.2 SATA SSD), and **ATA** drives with model and capacity.
   - The right panel displays the existing **GPT / MBR partition table** (`EFI System`, `Windows / Basic Data`, `Microsoft Reserved`, `Linux Filesystem`, `FlowOS VaultFS`).
4. **Manage Partitions or Install FlowOS:**
   - Use **Delete Partition** or **New Partition** to manage individual GPT entries (Primary & Backup GPT headers and IEEE 802.3 CRC32 checksums are updated automatically).
   - Click **Install FlowOS** to open the mandatory destructive-write confirmation modal, then click **Confirm Erase** to:
     - Write a standards-compliant **Protective MBR + Primary/Backup GPT** with valid IEEE 802.3 CRC32 checksums:
       - **Partition 1 (`EF00` `FlowOS ESP`, 64 MiB, LBA 2048):** Formatted in pure Flow as **FAT32** containing `/EFI/BOOT/BOOTX64.EFI`, `/EFI/FLOWOS/KERNEL.ELF`, `/EFI/FLOWOS/KERNEL.SIG`, `/KERNEL.ELF`, and `/KERNEL.SIG`.
       - **Partition 2 (`FlowOS VaultFS`, remaining disk space):** Initialized with an encrypted **XChaCha20-Poly1305 VaultFS v3** superblock.
5. **Unplug USB & Cold-Boot Standalone:** When **Installation Complete - Remove USB drive and restart** appears at 100%, power off, unplug the USB stick, and boot directly from the internal SSD!
