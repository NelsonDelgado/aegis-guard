#!/usr/bin/env bash
# Generates exact Linux kernel struct field offsets from /sys/kernel/btf/vmlinux
# into kernel-guard/ebpf-lsm/src/btf_offsets.rs for CO-RE / Aya eBPF LSM programs.
set -euo pipefail

OUT_RS="${1:-kernel-guard/ebpf-lsm/src/btf_offsets.rs}"
TMP_DIR="$(mktemp -d /tmp/aegis-btf.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

if [ ! -r /sys/kernel/btf/vmlinux ]; then
  echo "[gen_btf_offsets] ERROR: /sys/kernel/btf/vmlinux not found (CONFIG_DEBUG_INFO_BTF=y required)." >&2
  exit 1
fi

bpftool btf dump file /sys/kernel/btf/vmlinux format c > "${TMP_DIR}/vmlinux.h"

cat > "${TMP_DIR}/probe.c" <<'EOF'
#include "vmlinux.h"

// Emit offsetof() values using standard stdio in a second tiny translation unit?
// To avoid glibc vs vmlinux.h type conflicts, expose helper functions returning offsets.
unsigned long off_task_tgid(void)        { return __builtin_offsetof(struct task_struct, tgid); }
unsigned long off_file_f_path_dentry(void) { return __builtin_offsetof(struct file, f_path.dentry); }
unsigned long off_dentry_d_parent(void)  { return __builtin_offsetof(struct dentry, d_parent); }
unsigned long off_dentry_d_name_name(void) { return __builtin_offsetof(struct dentry, d_name.name); }
unsigned long off_dentry_d_sb(void)      { return __builtin_offsetof(struct dentry, d_sb); }
unsigned long off_sb_s_magic(void)       { return __builtin_offsetof(struct super_block, s_magic); }
unsigned long off_bprm_file(void)        { return __builtin_offsetof(struct linux_binprm, file); }
unsigned long off_file_f_inode(void)     { return __builtin_offsetof(struct file, f_inode); }
unsigned long off_inode_i_ino(void)      { return __builtin_offsetof(struct inode, i_ino); }
EOF

cat > "${TMP_DIR}/main.c" <<'EOF'
#include <stdio.h>

extern unsigned long off_task_tgid(void);
extern unsigned long off_file_f_path_dentry(void);
extern unsigned long off_dentry_d_parent(void);
extern unsigned long off_dentry_d_name_name(void);
extern unsigned long off_dentry_d_sb(void);
extern unsigned long off_sb_s_magic(void);
extern unsigned long off_bprm_file(void);
extern unsigned long off_file_f_inode(void);
extern unsigned long off_inode_i_ino(void);

int main(void) {
    printf("// AUTO-GENERATED from /sys/kernel/btf/vmlinux — DO NOT EDIT\n");
    printf("pub const TASK_STRUCT_TGID_OFF: usize = %lu;\n", off_task_tgid());
    printf("pub const FILE_F_PATH_DENTRY_OFF: usize = %lu;\n", off_file_f_path_dentry());
    printf("pub const DENTRY_D_PARENT_OFF: usize = %lu;\n", off_dentry_d_parent());
    printf("pub const DENTRY_D_NAME_PTR_OFF: usize = %lu;\n", off_dentry_d_name_name());
    printf("pub const DENTRY_D_SB_OFF: usize = %lu;\n", off_dentry_d_sb());
    printf("pub const SUPER_BLOCK_S_MAGIC_OFF: usize = %lu;\n", off_sb_s_magic());
    printf("pub const BPRM_FILE_OFF: usize = %lu;\n", off_bprm_file());
    printf("pub const FILE_F_INODE_OFF: usize = %lu;\n", off_file_f_inode());
    printf("pub const INODE_I_INO_OFF: usize = %lu;\n", off_inode_i_ino());
    printf("pub const PROC_SUPER_MAGIC: u64 = 0x9fa0;\n");
    return 0;
}
EOF

clang -O2 -Wno-unknown-attributes -c "${TMP_DIR}/probe.c" -o "${TMP_DIR}/probe.o"
clang -O2 "${TMP_DIR}/main.c" "${TMP_DIR}/probe.o" -o "${TMP_DIR}/gen"

mkdir -p "$(dirname "${OUT_RS}")"
"${TMP_DIR}/gen" > "${TMP_DIR}/btf_offsets.rs"
mv "${TMP_DIR}/btf_offsets.rs" "${OUT_RS}"
echo "[gen_btf_offsets] Generated ${OUT_RS} for kernel $(uname -r):"
cat "${OUT_RS}"
