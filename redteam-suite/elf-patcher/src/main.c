// AegisGuard Red Team Suite (Phase 0 Baseline PoC)
// Target: ONLY our own target-app/client ELF binary.
//
// Parses a 64-bit ELF binary, locates a target function symbol (default: verify_license_key)
// in .symtab, computes its file offset inside .text, and patches its prologue so it
// unconditionally returns 1 (bypassing the check).
// In Phase 1, runtime-guard's SHA-256 .text integrity check will immediately detect this patch.

#include <elf.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static void print_hex(const uint8_t *bytes, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        printf("%02x%s", bytes[i], (i + 1 < len) ? " " : "");
    }
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 3 || argc > 4) {
        fprintf(stderr,
                "Usage: %s <input-elf> <output-patched-elf> [symbol-name]\n"
                "  Default symbol-name: verify_license_key\n",
                argv[0]);
        return 1;
    }

    const char *in_path  = argv[1];
    const char *out_path = argv[2];
    const char *sym_name = (argc == 4) ? argv[3] : "verify_license_key";

    FILE *fin = fopen(in_path, "rb");
    if (!fin) {
        fprintf(stderr, "[elf-patcher] Failed to open %s: %s\n", in_path, strerror(errno));
        return 1;
    }

    if (fseek(fin, 0, SEEK_END) != 0) {
        perror("fseek");
        fclose(fin);
        return 1;
    }
    long fsize = ftell(fin);
    if (fsize <= (long)sizeof(Elf64_Ehdr)) {
        fprintf(stderr, "[elf-patcher] File too small to be ELF64.\n");
        fclose(fin);
        return 1;
    }
    rewind(fin);

    uint8_t *data = (uint8_t *)malloc((size_t)fsize);
    if (!data) {
        perror("malloc");
        fclose(fin);
        return 1;
    }
    if (fread(data, 1, (size_t)fsize, fin) != (size_t)fsize) {
        perror("fread");
        free(data);
        fclose(fin);
        return 1;
    }
    fclose(fin);

    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)data;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        fprintf(stderr, "[elf-patcher] Not a valid 64-bit ELF binary.\n");
        free(data);
        return 1;
    }

    /* Select architecture-specific machine code for `return 1;` */
    uint8_t patch_bytes[8];
    size_t patch_len = 0;
    const char *arch_name = "unknown";
    const char *asm_desc  = "";

    if (ehdr->e_machine == EM_X86_64) {
        /* mov eax, 1 ; ret */
        const uint8_t x86_patch[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
        memcpy(patch_bytes, x86_patch, sizeof(x86_patch));
        patch_len = sizeof(x86_patch);
        arch_name = "x86_64";
        asm_desc  = "mov eax, 1; ret";
    } else if (ehdr->e_machine == EM_AARCH64) {
        /* mov w0, #1 ; ret */
        const uint8_t arm_patch[] = { 0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6 };
        memcpy(patch_bytes, arm_patch, sizeof(arm_patch));
        patch_len = sizeof(arm_patch);
        arch_name = "aarch64";
        asm_desc  = "mov w0, #1; ret";
    } else {
        fprintf(stderr, "[elf-patcher] Unsupported ELF architecture (e_machine=%u).\n", ehdr->e_machine);
        free(data);
        return 1;
    }

    if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0) {
        fprintf(stderr, "[elf-patcher] Binary has no section headers.\n");
        free(data);
        return 1;
    }

    Elf64_Shdr *shdrs = (Elf64_Shdr *)(data + ehdr->e_shoff);

    /* Locate .symtab and its linked .strtab */
    Elf64_Shdr *symtab_hdr = NULL;
    for (uint16_t i = 0; i < ehdr->e_shnum; ++i) {
        if (shdrs[i].sh_type == SHT_SYMTAB) {
            symtab_hdr = &shdrs[i];
            break;
        }
    }
    if (!symtab_hdr) {
        fprintf(stderr, "[elf-patcher] No SHT_SYMTAB found (binary may be stripped).\n");
        free(data);
        return 1;
    }

    Elf64_Shdr *strtab_hdr = &shdrs[symtab_hdr->sh_link];
    const char *strtab     = (const char *)(data + strtab_hdr->sh_offset);
    Elf64_Sym *syms        = (Elf64_Sym *)(data + symtab_hdr->sh_offset);
    size_t sym_count       = symtab_hdr->sh_size / sizeof(Elf64_Sym);

    Elf64_Sym *target_sym = NULL;
    for (size_t i = 0; i < sym_count; ++i) {
        const char *name = strtab + syms[i].st_name;
        if (strcmp(name, sym_name) == 0) {
            target_sym = &syms[i];
            break;
        }
    }

    if (!target_sym || target_sym->st_shndx == SHN_UNDEF || target_sym->st_shndx >= ehdr->e_shnum) {
        fprintf(stderr, "[elf-patcher] Symbol '%s' not found in .symtab.\n", sym_name);
        free(data);
        return 1;
    }

    Elf64_Shdr *target_sec = &shdrs[target_sym->st_shndx];
    uint64_t file_offset   = target_sec->sh_offset + (target_sym->st_value - target_sec->sh_addr);

    if (file_offset + patch_len > (uint64_t)fsize) {
        fprintf(stderr, "[elf-patcher] Computed file offset 0x%" PRIx64 " is out of bounds.\n", file_offset);
        free(data);
        return 1;
    }

    printf("[elf-patcher] Target ELF  : %s (%s)\n", in_path, arch_name);
    printf("[elf-patcher] Symbol      : %s\n", sym_name);
    printf("[elf-patcher] Virtual Addr: 0x%016" PRIx64 " (size=%" PRIu64 " bytes)\n",
           (uint64_t)target_sym->st_value, (uint64_t)target_sym->st_size);
    printf("[elf-patcher] File Offset : 0x%" PRIx64 "\n", file_offset);
    printf("[elf-patcher] Original    : ");
    print_hex(data + file_offset, patch_len);

    memcpy(data + file_offset, patch_bytes, patch_len);

    printf("[elf-patcher] Patched (%s): ", asm_desc);
    print_hex(data + file_offset, patch_len);

    FILE *fout = fopen(out_path, "wb");
    if (!fout) {
        fprintf(stderr, "[elf-patcher] Failed to create %s: %s\n", out_path, strerror(errno));
        free(data);
        return 1;
    }
    if (fwrite(data, 1, (size_t)fsize, fout) != (size_t)fsize) {
        perror("fwrite");
        fclose(fout);
        free(data);
        return 1;
    }
    fclose(fout);
    free(data);

    if (chmod(out_path, 0755) != 0) {
        perror("chmod");
    }

    printf("[elf-patcher] Wrote patched binary to %s\n", out_path);
    printf("[elf-patcher] Tip: inspect diff with: objdump -d --disassemble=%s %s\n", sym_name, out_path);
    return 0;
}
