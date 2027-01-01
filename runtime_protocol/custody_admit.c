#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

/* No caller-supplied PID, control fd or absolute destination. The installer
 * binds this executable to one UID and its trusted mount namespace. */
int main(int argc, char **argv) {
    struct stat ns;
    struct statfs fs;
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (argc < 3 || uid != USER_ID || geteuid() != 0 ||
        stat("/proc/self/ns/mnt", &ns) || ns.st_ino != MOUNT_NS ||
        strlen(argv[1]) != 39 || strncmp(argv[1], "astrid-", 7) ||
        strspn(argv[1] + 7, "0123456789abcdef") != 32)
        return 125;
    int root = open(ROOT, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat identity;
    if (root < 0 || fstat(root, &identity) || identity.st_dev != ROOT_DEV ||
        identity.st_ino != ROOT_INO)
        return 125;
    struct open_how how = {.flags = O_DIRECTORY | O_CLOEXEC,
                          .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV};
    int leaf = syscall(SYS_openat2, root, argv[1], &how, sizeof(how));
    how.flags = O_WRONLY | O_CLOEXEC;
    int control = syscall(SYS_openat2, leaf, "cgroup.procs", &how, sizeof(how));
    if (control < 0 || fstatfs(control, &fs) || fs.f_type != CGROUP2_SUPER_MAGIC ||
        write(control, "0", 1) != 1)
        return 125;
    close(control);
    close(leaf);
    close(root);
    /* Supplementary groups are the caller's unchanged groups. */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) ||
        setresgid(gid, gid, gid) || setresuid(uid, uid, uid))
        return 125;
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct caps[2] = {{0}};
    if (syscall(SYS_capset, &header, caps))
        return 125;
    execv(argv[2], argv + 2);
    return 125;
}
