// SPDX-License-Identifier: GPL-3.0
// Increment R1-R2-05 (ЭТАП 1.Б): VM helper — statfs(2) probe for a squfs_ro
// mount: prints one line "type=0x%lx bsize=%ld blocks=%ld bfree=%ld bavail=%ld
// files=%ld ffree=%ld namelen=%ld" for the test script to grep.
#include <cstdio>
#include <sys/vfs.h>

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <mountpoint>\n", argv[0]);
        return 64;
    }
    struct statfs st {};
    if (statfs(argv[1], &st) != 0) {
        std::perror("vfs_statfs");
        return 1;
    }
    std::printf("type=0x%lx bsize=%ld blocks=%ld bfree=%ld bavail=%ld files=%ld ffree=%ld namelen=%ld\n",
                (unsigned long)st.f_type, (long)st.f_bsize, (long)st.f_blocks,
                (long)st.f_bfree, (long)st.f_bavail, (long)st.f_files,
                (long)st.f_ffree, (long)st.f_namelen);
    return 0;
}
