# Zoesch Technologies - FlowOS

## Vision
An independent graphical operating system built primarily in Flow, running on Flow Kernel without Windows or Linux underneath. Boot via standard x86-64 UEFI and Flow Boot; Flow BIOS Portable is optional. Normal operation is graphical from startup onward, with private diagnostic logging.

## Architecture
- Flow Kernel: memory, scheduling, isolation, system calls, drivers and security.
- Flow HAL: hardware abstraction and device interfaces.
- Flow Display and Flow Graphics: native framebuffer, software rendering first, GPU acceleration later.
- Flow UI: shared fonts, controls, layout, accessibility and themes.
- Flow Desktop: user-space compositor, windows, taskbar, launcher, notifications and settings.
- System services: storage, networking, permissions, configuration, application lifecycle and updates.
- Flow Runtime and SDK: documented application ABI, libraries, build tools and package format.

## Graphical experience
Use the included kernel and BIOS concept images as shared visual direction: dark navy surfaces, cyan accents, clear typography, consistent controls. Provide a graphical splash, desktop, movable and resizable windows, keyboard and mouse navigation, file manager, system monitor, settings, application launcher and graphical error/recovery screens. Support light themes and accessibility as the UI matures. Keep desktop components outside privileged kernel space once user-space execution is available.

## Roadmap
1. Audit Flow compiler and define boot ABI, system-call ABI and executable format.
2. Boot Flow Kernel in QEMU/OVMF with graphical splash and safe diagnostics.
3. Establish memory protection, scheduling, native input and user-space execution.
4. Launch a real user-space graphical desktop and interactive windows.
5. Add persistent storage on a disposable virtual disk, file manager and application launcher.
6. Add FlowPad, FlowCalc and FlowMonitor as native applications; establish shared SDK.
7. Add networking, permissions, package management, signed updates and recovery.
8. Expand hardware support, graphics acceleration and installation media.

## Safety and quality
Use virtual machines first. Do not flash firmware or write host disks. Test storage using disposable images; require explicit confirmation for destructive installation actions. Document hardware compatibility, known limitations and bootstrap dependencies. Preserve existing Flow self-hosting progress. Never fabricate hardware values, screenshots of execution or test results. No unsupported feature should be presented as functional.

## Deliverables
Source, reproducible builds, bootable VM image, graphical desktop, native application examples, ABI and SDK documentation, installation/recovery instructions, automated regression tests and actual boot verification. Release a USB-bootable live image only after storage and hardware safety are verified.

## Initial acceptance criteria
A QEMU virtual machine boots from UEFI into Flow Kernel, launches an interactive user-space desktop, accepts keyboard/mouse input, opens and closes windows and launches at least one real Flow application. Demonstrate these functions with verified tests and screenshots. If compiler or kernel prerequisites are missing, implement and test them first.
