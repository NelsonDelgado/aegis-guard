#ifndef AEGIS_LKM_UAPI_H
#define AEGIS_LKM_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
typedef __u32 aegis_u32;
typedef __u64 aegis_u64;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint32_t aegis_u32;
typedef uint64_t aegis_u64;
#endif

#define AEGIS_DEV_NAME           "aegis"
#define AEGIS_DEV_PATH           "/dev/aegis"
#define AEGIS_LKM_ABI_VERSION    0x00010000U

#define AEGIS_MAX_FINDINGS       32U
#define AEGIS_PATH_MAX           256U

/* Per-VMA anomaly bitmask */
#define AEGIS_VMA_FLAG_RWX            (1U << 0)
#define AEGIS_VMA_FLAG_ANON_EXEC      (1U << 1)
#define AEGIS_VMA_FLAG_UNTRUSTED_PATH (1U << 2)
#define AEGIS_VMA_FLAG_MEMFD          (1U << 3)
#define AEGIS_VMA_FLAG_DELETED        (1U << 4)

struct aegis_vma_finding {
    aegis_u64 vm_start;
    aegis_u64 vm_end;
    aegis_u32 vm_flags;
    aegis_u32 anomaly_flags;
    char      path[AEGIS_PATH_MAX];
};

struct aegis_vma_scan_req {
    aegis_u32 pid;             /* IN: target process TGID */
    aegis_u32 status;          /* OUT: 0 = clean, 1 = anomalies found */
    aegis_u32 total_vmas;      /* OUT: total VMAs walked */
    aegis_u32 exec_vmas;       /* OUT: VM_EXEC VMAs inspected */
    aegis_u32 rwx_count;       /* OUT: VM_WRITE | VM_EXEC count */
    aegis_u32 anon_exec_count; /* OUT: anonymous VM_EXEC count (RWX + W^X) */
    aegis_u32 untrusted_count; /* OUT: executable files outside allowlist */
    aegis_u32 memfd_count;     /* OUT: executable memfd: mappings */
    aegis_u32 deleted_count;   /* OUT: executable (deleted) mappings */
    aegis_u32 finding_count;   /* OUT: entries populated in findings[] */
    char      comm[16];        /* OUT: target task->comm */
    struct aegis_vma_finding findings[AEGIS_MAX_FINDINGS];
};

#define AEGIS_IOCTL_MAGIC 'A'
#define AEGIS_IOC_SCAN_VMA _IOWR(AEGIS_IOCTL_MAGIC, 1, struct aegis_vma_scan_req)
#define AEGIS_IOC_VERSION  _IOR(AEGIS_IOCTL_MAGIC, 2, aegis_u32)

#endif /* AEGIS_LKM_UAPI_H */
