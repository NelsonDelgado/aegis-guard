// SPDX-License-Identifier: GPL-2.0
/*
 * AegisGuard Phase 4 Linux Kernel Module (LKM)
 *
 * Walks a target process's mm_struct Maple Tree (Linux 6.1+ vma_iterator)
 * under mmap_read_lock to detect:
 *   1. RWX mappings (VM_WRITE | VM_EXEC)
 *   2. Anonymous executable mappings (VM_EXEC with vm_file == NULL, covering W^X)
 *   3. File-backed executable mappings outside trusted system library paths
 *      (including /tmp/, memfd:, and (deleted) mappings)
 *
 * Exposes /dev/aegis for privileged telemetry queries from aegis-daemon.
 */

#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "../include/aegis_lkm_uapi.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Nelson Delgado (AegisGuard Lab)");
MODULE_DESCRIPTION("AegisGuard Phase 4 Maple Tree VMA Integrity Scanner (/dev/aegis)");
MODULE_VERSION("0.1");

static bool is_trusted_exec_path(const char *path)
{
    static const char *const allowlist[] = {
        "/usr/lib/",
        "/lib/",
        "/usr/lib64/",
        "/lib64/",
        "/usr/libexec/",
    };
    size_t i;

    if (!path || path[0] == '\0')
        return false;

    for (i = 0; i < ARRAY_SIZE(allowlist); i++) {
        if (strncmp(path, allowlist[i], strlen(allowlist[i])) == 0)
            return true;
    }
    return false;
}

static bool has_suffix(const char *str, const char *suffix)
{
    size_t slen = strlen(str);
    size_t suflen = strlen(suffix);

    if (slen < suflen)
        return false;
    return strcmp(str + slen - suflen, suffix) == 0;
}

static bool is_kernel_special_vma(struct mm_struct *mm, struct vm_area_struct *vma)
{
    /* Kernel special mappings like [vdso], [vvar], [uprobes] attach vm_ops */
    if (vma->vm_ops != NULL)
        return true;

#ifdef CONFIG_X86
    if (mm->context.vdso && vma->vm_start == (unsigned long)mm->context.vdso)
        return true;
#endif

    return false;
}

static int aegis_scan_process_vmas(struct aegis_vma_scan_req *req, u32 target_pid)
{
    struct pid *pid_struct;
    struct task_struct *task = NULL;
    struct mm_struct *mm = NULL;
    struct file *exe_file = NULL;
    struct inode *exe_inode = NULL;
    struct vm_area_struct *vma;
    char *path_buf = NULL;
    int ret = 0;

    if (target_pid == 0)
        return -EINVAL;

    req->pid = target_pid;

    rcu_read_lock();
    pid_struct = find_vpid((pid_t)target_pid);
    task = pid_task(pid_struct, PIDTYPE_TGID);
    if (!task)
        task = pid_task(pid_struct, PIDTYPE_PID);
    if (task)
        get_task_struct(task);
    rcu_read_unlock();

    if (!task)
        return -ESRCH;

    get_task_comm(req->comm, task);

    mm = get_task_mm(task);
    if (!mm) {
        put_task_struct(task);
        return -ESRCH;
    }

    path_buf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!path_buf) {
        ret = -ENOMEM;
        goto out_mm;
    }

    /* Pin mm->exe_file safely via RCU so its inode stays valid throughout the walk */
    rcu_read_lock();
    exe_file = get_file_rcu(&mm->exe_file);
    rcu_read_unlock();
    if (exe_file)
        exe_inode = file_inode(exe_file);

    if (mmap_read_lock_killable(mm)) {
        ret = -EINTR;
        goto out_exe;
    }
    {
        VMA_ITERATOR(vmi, mm, 0);

        for_each_vma(vmi, vma) {
            u32 anomaly = 0;
            const char *resolved = "<anonymous>";
            bool is_exec = (vma->vm_flags & VM_EXEC) != 0;
            bool is_write = (vma->vm_flags & VM_WRITE) != 0;

            req->total_vmas++;

            if (!is_exec)
                continue;

            req->exec_vmas++;

            if (is_write) {
                anomaly |= AEGIS_VMA_FLAG_RWX;
                req->rwx_count++;
            }

            if (vma->vm_file == NULL) {
                if (!is_kernel_special_vma(mm, vma)) {
                    anomaly |= AEGIS_VMA_FLAG_ANON_EXEC;
                    req->anon_exec_count++;
                }
            } else {
                char *p = d_path(&vma->vm_file->f_path, path_buf, PATH_MAX);
                if (!IS_ERR(p)) {
                    resolved = p;
                } else {
                    resolved = "<path-err>";
                }

                /* Check for memfd: fileless executable mappings (exact kernel prefix) */
                if (strncmp(resolved, "/memfd:", 7) == 0) {
                    anomaly |= AEGIS_VMA_FLAG_MEMFD | AEGIS_VMA_FLAG_UNTRUSTED_PATH;
                    req->memfd_count++;
                    req->untrusted_count++;
                } else if (has_suffix(resolved, " (deleted)")) {
                    anomaly |= AEGIS_VMA_FLAG_DELETED | AEGIS_VMA_FLAG_UNTRUSTED_PATH;
                    req->deleted_count++;
                    req->untrusted_count++;
                } else {
                    /* Allow the process's own main executable image (mm->exe_file) */
                    bool is_main_exe = (exe_inode != NULL &&
                                        file_inode(vma->vm_file) == exe_inode);
                    if (!is_main_exe && !is_trusted_exec_path(resolved)) {
                        anomaly |= AEGIS_VMA_FLAG_UNTRUSTED_PATH;
                        req->untrusted_count++;
                    }
                }
            }

            if (anomaly != 0) {
                req->status = 1;
                if (req->finding_count < AEGIS_MAX_FINDINGS) {
                    struct aegis_vma_finding *f = &req->findings[req->finding_count++];
                    f->vm_start = (aegis_u64)vma->vm_start;
                    f->vm_end = (aegis_u64)vma->vm_end;
                    f->vm_flags = (aegis_u32)(vma->vm_flags & 0xFFFFFFFFUL);
                    f->anomaly_flags = anomaly;
                    strscpy(f->path, resolved, sizeof(f->path));
                }
            }
        }
    }
    mmap_read_unlock(mm);

    if (req->status != 0) {
        pr_warn_ratelimited(
            "aegis_lkm: VMA anomaly detected pid=%u comm=%s rwx=%u anon_exec=%u untrusted=%u memfd=%u deleted=%u\n",
            req->pid, req->comm, req->rwx_count, req->anon_exec_count,
            req->untrusted_count, req->memfd_count, req->deleted_count);
    }

out_exe:
    if (exe_file)
        fput(exe_file);
    kfree(path_buf);
out_mm:
    mmput(mm);
    put_task_struct(task);
    return ret;
}

static long aegis_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    if (!capable(CAP_SYS_ADMIN) && !capable(CAP_SYS_PTRACE))
        return -EPERM;

    switch (cmd) {
    case AEGIS_IOC_VERSION: {
        aegis_u32 ver = AEGIS_LKM_ABI_VERSION;
        if (copy_to_user((void __user *)arg, &ver, sizeof(ver)))
            return -EFAULT;
        return 0;
    }
    case AEGIS_IOC_SCAN_VMA: {
        struct aegis_vma_scan_req __user *user_req = (struct aegis_vma_scan_req __user *)arg;
        struct aegis_vma_scan_req *req;
        aegis_u32 target_pid = 0;
        int ret;

        if (get_user(target_pid, &user_req->pid))
            return -EFAULT;

        req = kvzalloc(sizeof(*req), GFP_KERNEL);
        if (!req)
            return -ENOMEM;

        ret = aegis_scan_process_vmas(req, target_pid);
        if (ret == 0) {
            if (copy_to_user(user_req, req, sizeof(*req)))
                ret = -EFAULT;
        }

        kvfree(req);
        return ret;
    }
    default:
        return -ENOTTY;
    }
}

static const struct file_operations aegis_dev_fops = {
    .owner          = THIS_MODULE,
    .unlocked_ioctl = aegis_dev_ioctl,
};

static struct miscdevice aegis_misc_dev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name  = AEGIS_DEV_NAME,
    .fops  = &aegis_dev_fops,
    .mode  = 0600,
};

static int __init aegis_lkm_init(void)
{
    int ret = misc_register(&aegis_misc_dev);
    if (ret) {
        pr_err("aegis_lkm: failed to register /dev/%s (err=%d)\n", AEGIS_DEV_NAME, ret);
        return ret;
    }
    pr_info("aegis_lkm: loaded — /dev/%s ready (Maple Tree VMA scanner, ABI=0x%08x)\n",
            AEGIS_DEV_NAME, AEGIS_LKM_ABI_VERSION);
    return 0;
}

static void __exit aegis_lkm_exit(void)
{
    misc_deregister(&aegis_misc_dev);
    pr_info("aegis_lkm: unloaded — /dev/%s removed\n", AEGIS_DEV_NAME);
}

module_init(aegis_lkm_init);
module_exit(aegis_lkm_exit);
