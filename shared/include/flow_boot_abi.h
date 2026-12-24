#ifndef FLOW_BOOT_ABI_H
#define FLOW_BOOT_ABI_H

#include <stdint.h>

#define FLOW_BOOT_MAGIC   0x544F4F42574F4C46ULL /* "FLOWBOOT" little-endian */
#define FLOW_BOOT_VERSION 1u

typedef enum {
    FLOW_PIXEL_RGBX8888 = 0,
    FLOW_PIXEL_BGRX8888 = 1,
    FLOW_PIXEL_BITMASK  = 2,
    FLOW_PIXEL_UNKNOWN  = 3
} FlowPixelFormat;

typedef struct {
    uint64_t base;           /* Physical address of GOP linear framebuffer */
    uint64_t size;           /* Total framebuffer byte size */
    uint32_t width;          /* Horizontal resolution in pixels */
    uint32_t height;         /* Vertical resolution in pixels */
    uint32_t pixels_per_scanline; /* Stride in pixels */
    uint32_t pixel_format;   /* FlowPixelFormat */
} FlowFramebufferInfo;

typedef struct {
    uint64_t map_addr;           /* Physical pointer to UEFI EFI_MEMORY_DESCRIPTOR array */
    uint64_t map_size;           /* Total size of memory map buffer in bytes */
    uint64_t descriptor_size;    /* Stride of each descriptor in bytes */
    uint32_t descriptor_version; /* UEFI descriptor version */
    uint32_t entry_count;        /* Number of descriptors */
    uint64_t usable_ram_bytes;   /* Sum of EfiConventionalMemory + reclaimable boot memory */
    uint64_t total_ram_bytes;    /* Sum of all RAM-backed regions */
} FlowMemoryMapInfo;

typedef struct {
    uint64_t magic;              /* Must equal FLOW_BOOT_MAGIC */
    uint32_t abi_version;        /* Must equal FLOW_BOOT_VERSION */
    uint32_t struct_size;        /* sizeof(FlowBootInfo) */

    FlowFramebufferInfo fb;
    FlowMemoryMapInfo   mem;

    uint32_t uefi_revision;      /* EFI_SYSTEM_TABLE.Hdr.Revision */
    uint32_t firmware_revision;  /* EFI_SYSTEM_TABLE.FirmwareRevision */
    char     firmware_vendor[64];/* ASCII-converted UEFI FirmwareVendor or "Unavailable" */

    uint32_t block_device_count; /* Discovered UEFI BlockIo handles (0 if none/unavailable) */
    uint32_t gop_mode_count;     /* Number of GOP modes exposed by firmware */
    uint32_t secure_boot_state;  /* 0=Unavailable, 1=Disabled, 2=Enabled */
    uint32_t reserved0;

    uint64_t acpi_rsdp_addr;     /* Physical RSDP address if found, else 0 */
    uint64_t smbios_addr;        /* Physical SMBIOS/SMBIOS3 entry point if found, else 0 */
} FlowBootInfo;

/* Kernel entry point signature (System V AMD64 ABI: rdi = FlowBootInfo*) */
typedef void (*FlowKernelEntry)(const FlowBootInfo *boot_info);

#endif /* FLOW_BOOT_ABI_H */
