// AegisGuard Post-Link ELF Stamper (Phase 1)
// Computes the SHA-256 digest and baseline trap-opcode count of the target ELF's
// .text section and stamps them into the AegisIntegrityStamp struct inside .rodata.
// Because .rodata is outside .text, sealing the binary never modifies .text bytes.

#include "../src/sha256.h"
#include "../src/stamp_internal.h"

#include <elf.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t SIG_MAGIC[16] = AEGIS_SIG_MAGIC_INIT;

static uint64_t count_traps_for_arch(uint16_t e_machine, const uint8_t *buf, size_t len) {
    uint64_t count = 0;
    if (e_machine == EM_X86_64 || e_machine == EM_386) {
        for (size_t i = 0; i < len; ++i) {
            if (buf[i] == 0xCCu) ++count;
        }
    } else if (e_machine == EM_AARCH64) {
        for (size_t i = 0; i + 4 <= len; i += 4) {
            uint32_t insn = 0;
            memcpy(&insn, buf + i, 4);
            if ((insn & 0xFFE0001Fu) == 0xD4200000u) ++count;
        }
    }
    return count;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <elf-binary-to-seal>\n", argv[0]);
        return 1;
    }

    const char *path = argv[1];
    FILE *f = fopen(path, "r+b");
    if (!f) {
        fprintf(stderr, "[aegis-stamp] Failed to open %s: %s\n", path, strerror(errno));
        return 1;
    }

    if (fseek(f, 0, SEEK_END) != 0) {
        perror("fseek");
        fclose(f);
        return 1;
    }
    long fsize = ftell(f);
    if (fsize <= (long)sizeof(Elf64_Ehdr)) {
        fprintf(stderr, "[aegis-stamp] File too small.\n");
        fclose(f);
        return 1;
    }
    rewind(f);

    uint8_t *data = (uint8_t *)malloc((size_t)fsize);
    if (!data) {
        perror("malloc");
        fclose(f);
        return 1;
    }
    if (fread(data, 1, (size_t)fsize, f) != (size_t)fsize) {
        perror("fread");
        free(data);
        fclose(f);
        return 1;
    }

    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)data;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr->e_ident[EI_DATA] != ELFDATA2LSB) {
        fprintf(stderr, "[aegis-stamp] Not a 64-bit little-endian ELF binary.\n");
        free(data);
        fclose(f);
        return 1;
    }

    uint64_t ufsize = (uint64_t)fsize;
    if (ehdr->e_shoff == 0 ||
        ehdr->e_shnum == 0 ||
        ehdr->e_shentsize != sizeof(Elf64_Shdr) ||
        ehdr->e_shstrndx >= ehdr->e_shnum ||
        ehdr->e_shoff > ufsize ||
        (uint64_t)ehdr->e_shnum * sizeof(Elf64_Shdr) > ufsize - ehdr->e_shoff) {
        fprintf(stderr, "[aegis-stamp] Invalid or out-of-bounds section headers.\n");
        free(data);
        fclose(f);
        return 1;
    }

    Elf64_Shdr *shdrs = (Elf64_Shdr *)(data + ehdr->e_shoff);
    Elf64_Shdr *shstr_hdr = &shdrs[ehdr->e_shstrndx];
    if (shstr_hdr->sh_offset > ufsize || shstr_hdr->sh_size > ufsize - shstr_hdr->sh_offset) {
        fprintf(stderr, "[aegis-stamp] Section header string table out of bounds.\n");
        free(data);
        fclose(f);
        return 1;
    }
    const char *shstrtab = (const char *)(data + shstr_hdr->sh_offset);

    Elf64_Shdr *text_hdr = NULL;
    Elf64_Shdr *rodata_hdr = NULL;

    for (uint16_t i = 0; i < ehdr->e_shnum; ++i) {
        if (shdrs[i].sh_name >= shstr_hdr->sh_size) {
            continue;
        }
        const char *name = shstrtab + shdrs[i].sh_name;
        size_t max_name = (size_t)(shstr_hdr->sh_size - shdrs[i].sh_name);
        if (memchr(name, '\0', max_name) == NULL) {
            continue;
        }
        if (strcmp(name, ".text") == 0) {
            text_hdr = &shdrs[i];
        } else if (strcmp(name, ".rodata") == 0) {
            rodata_hdr = &shdrs[i];
        }
    }

    if (!text_hdr || !rodata_hdr) {
        fprintf(stderr, "[aegis-stamp] Could not find .text or .rodata section.\n");
        free(data);
        fclose(f);
        return 1;
    }

    if (text_hdr->sh_offset > ufsize || text_hdr->sh_size > ufsize - text_hdr->sh_offset ||
        rodata_hdr->sh_offset > ufsize || rodata_hdr->sh_size > ufsize - rodata_hdr->sh_offset) {
        fprintf(stderr, "[aegis-stamp] Section offsets out of bounds.\n");
        free(data);
        fclose(f);
        return 1;
    }

    /* Locate AegisIntegrityStamp marker inside .rodata */
    uint64_t stamp_file_off = 0;
    int matches = 0;
    for (uint64_t off = rodata_hdr->sh_offset;
         off + sizeof(AegisIntegrityStamp) <= rodata_hdr->sh_offset + rodata_hdr->sh_size;
         off += 8) {
        if (memcmp(data + off, SIG_MAGIC, sizeof(SIG_MAGIC)) == 0) {
            stamp_file_off = off;
            ++matches;
        }
    }

    if (matches != 1) {
        fprintf(stderr, "[aegis-stamp] Expected 1 AEGIS_SIG_V1 stamp in .rodata, found %d.\n", matches);
        free(data);
        fclose(f);
        return 1;
    }

    const uint8_t *text_bytes = data + text_hdr->sh_offset;
    uint8_t digest[32];
    aegis_sha256_oneshot(text_bytes, (size_t)text_hdr->sh_size, digest);
    uint64_t traps = count_traps_for_arch(ehdr->e_machine, text_bytes, (size_t)text_hdr->sh_size);

    AegisIntegrityStamp stamp;
    memcpy(&stamp, data + stamp_file_off, sizeof(stamp));
    stamp.text_vaddr_offset = text_hdr->sh_addr;
    stamp.text_size = text_hdr->sh_size;
    stamp.baseline_trap_count = traps;
    memcpy(stamp.expected_sha256, digest, 32);
    stamp.sealed = 1;
    stamp.reserved = 0;

    if (fseek(f, (long)stamp_file_off, SEEK_SET) != 0 ||
        fwrite(&stamp, 1, sizeof(stamp), f) != sizeof(stamp)) {
        perror("fwrite");
        free(data);
        fclose(f);
        return 1;
    }

    uint64_t text_vaddr = (uint64_t)text_hdr->sh_addr;
    uint64_t text_size  = (uint64_t)text_hdr->sh_size;

    if (fclose(f) != 0) {
        perror("fclose");
        free(data);
        return 1;
    }
    free(data);

    printf("[aegis-stamp] Sealed %s\n", path);
    printf("[aegis-stamp] .text vaddr=0x%" PRIx64 " size=%" PRIu64 " bytes baseline_traps=%" PRIu64 "\n",
           text_vaddr, text_size, traps);
    printf("[aegis-stamp] .text SHA-256: ");
    for (int i = 0; i < 32; ++i) printf("%02x", digest[i]);
    printf("\n");
    return 0;
}
