# Flow Kernel
Build a modular monolithic x86-64 kernel primarily in Flow, with a graphical first boot. No Windows or Linux host OS underneath the running kernel. Use existing UEFI initially; Flow BIOS Portable is a companion, not a prerequisite.

## Architecture
Flow Boot loads kernel, captures memory map and GOP framebuffer information, exits boot services correctly and transfers control using a documented boot ABI. Kernel owns memory, interrupts, scheduling, system calls, drivers and security. Keep the desktop and most UI outside the kernel once user space exists. UEFI boot services cannot be used after ExitBootServices; implement native input and storage drivers as needed.

## Milestones
1. Freestanding kernel boots in QEMU, displays graphical splash using inherited framebuffer, logs privately over serial.
2. Physical and virtual memory, exceptions, interrupts, timers, allocator and safe panic screen.
3. Native keyboard/mouse input, fonts, shapes, software rendering and graphical controls.
4. Scheduling, process isolation, system calls and user-space execution.
5. Window manager/compositor and graphical system manager.
6. Storage, filesystem, application launching, networking and security.
7. Hardware acceleration, broader hardware support and stable FlowOS foundation.

## Shared modules
Flow HAL (hardware interfaces), Flow Display (framebuffer/display), Flow Graphics (rendering), Flow UI (controls), Flow Desktop (user environment), Flow Boot (loader).

## Requirements
Audit compiler for freestanding native output, ABI, linker/layout, pointers, volatile memory access, CPU instructions, atomics and interrupt support. Document unavoidable assembly/bootstrap code. No fabricated functionality. Test boot, memory, interrupts, rendering and input; report actual results. Do not claim readiness for physical hardware without verification.
