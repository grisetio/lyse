#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/landlock.h>
#include <linux/reboot.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define ALLOWED_VSOCK_PORT 5000
#define DENIED_VSOCK_PORT 5001

static int check_socket_denied(int domain, const char *name) {
    errno = 0;
    int fd = socket(domain, SOCK_STREAM, 0);
    int err = errno;
    if (fd >= 0) {
        printf("LYSE_GUEST_CHECK %s=UNEXPECTED_SUCCESS fd=%d\n", name, fd);
        close(fd);
        return 1;
    }
    printf("LYSE_GUEST_CHECK %s=DENIED errno=%d (%s)\n", name, err, strerror(err));
    return (err == EAFNOSUPPORT) ? 0 : 1;
}

static int check_vsock_allowed(void) {
    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd < 0) {
        printf("LYSE_GUEST_CHECK VSOCK_SOCKET=FAIL errno=%d (%s)\n", errno, strerror(errno));
        return 1;
    }

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = ALLOWED_VSOCK_PORT;

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        printf("LYSE_GUEST_CHECK VSOCK_ALLOWED_PORT=FAIL errno=%d (%s)\n", errno, strerror(errno));
        close(fd);
        return 1;
    }

    const char *msg = "LYSE_VSOCK_PING\n";
    if (write(fd, msg, strlen(msg)) != (ssize_t)strlen(msg)) {
        printf("LYSE_GUEST_CHECK VSOCK_WRITE=FAIL errno=%d\n", errno);
        close(fd);
        return 1;
    }

    char buf[64];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        printf("LYSE_GUEST_CHECK VSOCK_READ=FAIL n=%zd errno=%d\n", n, errno);
        return 1;
    }
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    printf("LYSE_GUEST_CHECK VSOCK_ALLOWED_PORT=OK reply=%s\n", buf);
    return (strcmp(buf, "LYSE_VSOCK_PONG") == 0) ? 0 : 1;
}

static int check_vsock_denied_port(void) {
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        printf("LYSE_GUEST_CHECK VSOCK_DENIED_PORT=SOCKET_FAIL errno=%d\n", errno);
        return 1;
    }

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = DENIED_VSOCK_PORT;

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc == 0) {
        printf("LYSE_GUEST_CHECK VSOCK_DENIED_PORT=UNEXPECTED_SUCCESS\n");
        close(fd);
        return 1;
    }
    if (errno == EINPROGRESS) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        int prc = poll(&pfd, 1, 200);
        if (prc == 0) {
            printf("LYSE_GUEST_CHECK VSOCK_DENIED_PORT=DENIED_TIMEOUT\n");
            close(fd);
            return 0;
        }
        int so_err = 0;
        socklen_t len = sizeof(so_err);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len);
        close(fd);
        if (so_err != 0) {
            printf("LYSE_GUEST_CHECK VSOCK_DENIED_PORT=DENIED errno=%d (%s)\n", so_err, strerror(so_err));
            return 0;
        }
        printf("LYSE_GUEST_CHECK VSOCK_DENIED_PORT=UNEXPECTED_CONNECT\n");
        return 1;
    }
    printf("LYSE_GUEST_CHECK VSOCK_DENIED_PORT=DENIED errno=%d (%s)\n", errno, strerror(errno));
    close(fd);
    return 0;
}

static int check_ro_blk(void) {
    int rfd = open("/dev/vda", O_RDONLY);
    if (rfd < 0) {
        if (errno == ENOENT) {
            printf("LYSE_GUEST_CHECK RO_BLK=SKIPPED_NO_DEV\n");
            return 0;
        }
        printf("LYSE_GUEST_CHECK RO_BLK_READ=FAIL errno=%d (%s)\n", errno, strerror(errno));
        return 1;
    }
    char buf[64];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(rfd, buf, 32);
    int blk_ro = -1;
    (void)ioctl(rfd, BLKROGET, &blk_ro);
    close(rfd);
    if (n <= 0 || strncmp(buf, "LYSE_RO_DISK_MARKER", 19) != 0) {
        printf("LYSE_GUEST_CHECK RO_BLK_READ=BAD_DATA n=%zd\n", n);
        return 1;
    }

    errno = 0;
    int wfd = open("/dev/vda", O_RDWR);
    int werr = errno;
    if (wfd >= 0) {
        const char *poison = "POISONED_BY_GUEST\n";
        errno = 0;
        ssize_t wn = pwrite(wfd, poison, strlen(poison), 0);
        int pwerr = errno;
        errno = 0;
        int fsrc = fsync(wfd);
        int fserr = errno;
        close(wfd);
        printf("LYSE_GUEST_CHECK RO_BLK=OPENED blk_ro=%d pwrite=%zd(errno=%d) fsync=%d(errno=%d)\n",
               blk_ro, wn, pwerr, fsrc, fserr);
        return (blk_ro == 1 && (wn < 0 || fsrc < 0)) ? 0 : 1;
    }
    printf("LYSE_GUEST_CHECK RO_BLK=OK blk_ro=%d write_denied_errno=%d (%s)\n", blk_ro, werr, strerror(werr));
    return (blk_ro == 1 && werr == EROFS) ? 0 : 1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    (void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    printf("LYSE_SPIKE_BOOT_OK pid=%d\n", getpid());

    int failures = 0;
    failures += check_socket_denied(AF_INET, "AF_INET");
    failures += check_socket_denied(AF_INET6, "AF_INET6");
    failures += check_vsock_allowed();
    failures += check_vsock_denied_port();
    failures += check_ro_blk();

    long ll_abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (ll_abi > 0) {
        printf("LYSE_GUEST_CHECK LANDLOCK_ABI=%ld\n", ll_abi);
    } else {
        printf("LYSE_GUEST_CHECK LANDLOCK_ABI=UNAVAILABLE errno=%d\n", errno);
        failures++;
    }

    int nnp = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    printf("LYSE_GUEST_CHECK NO_NEW_PRIVS=%s\n", nnp == 0 ? "OK" : "FAIL");
    if (nnp != 0) {
        failures++;
    }

    printf("LYSE_SPIKE_DONE failures=%d\n", failures);
    fflush(stdout);
    sync();

    reboot(LINUX_REBOOT_CMD_POWER_OFF);
    for (;;) {
        pause();
    }
    return 0;
}
