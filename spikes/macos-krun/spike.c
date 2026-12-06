#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "libkrun.h"

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int check_host_open_denied(const char *label, const char *path) {
    errno = 0;
    int fd = open(path, O_RDONLY);
    int err = errno;
    if (fd >= 0) {
        fprintf(stderr, "LYSE_HOST_CHECK %s=UNEXPECTED_SUCCESS path=%s fd=%d\n", label, path, fd);
        close(fd);
        return 1;
    }
    fprintf(stderr, "LYSE_HOST_CHECK %s=DENIED path=%s errno=%d (%s)\n", label, path, err, strerror(err));
    return (err == EPERM) ? 0 : 1;
}

static int check_host_net_denied(const char *label, int domain) {
    errno = 0;
    int fd = socket(domain, SOCK_STREAM, 0);
    int sock_err = errno;
    if (fd < 0) {
        fprintf(stderr, "LYSE_HOST_CHECK %s_SOCKET=DENIED errno=%d (%s)\n", label, sock_err, strerror(sock_err));
        return (sock_err == EPERM) ? 0 : 1;
    }

    /* On macOS Seatbelt, socket() may succeed while connect()/bind() enforces EPERM. */
    int rc = -1;
    int conn_err = 0;
    if (domain == AF_INET) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(80);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        errno = 0;
        rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
        conn_err = errno;
    } else if (domain == AF_INET6) {
        struct sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(80);
        inet_pton(AF_INET6, "::1", &addr6.sin6_addr);
        errno = 0;
        rc = connect(fd, (struct sockaddr *)&addr6, sizeof(addr6));
        conn_err = errno;
    }
    close(fd);

    if (rc == 0) {
        fprintf(stderr, "LYSE_HOST_CHECK %s_CONNECT=UNEXPECTED_SUCCESS\n", label);
        return 1;
    }
    fprintf(stderr, "LYSE_HOST_CHECK %s_CONNECT=DENIED errno=%d (%s)\n", label, conn_err, strerror(conn_err));
    return (conn_err == EPERM) ? 0 : 1;
}

static int check_host_unix_denied(const char *label, const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        int err = errno;
        fprintf(stderr, "LYSE_HOST_CHECK %s_SOCKET=DENIED errno=%d (%s)\n", label, err, strerror(err));
        return (err == EPERM) ? 0 : 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
    errno = 0;
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int err = errno;
    close(fd);
    if (rc == 0) {
        fprintf(stderr, "LYSE_HOST_CHECK %s_CONNECT=UNEXPECTED_SUCCESS path=%s\n", label, sock_path);
        return 1;
    }
    fprintf(stderr, "LYSE_HOST_CHECK %s_CONNECT=DENIED path=%s errno=%d (%s)\n", label, sock_path, err, strerror(err));
    return (err == EPERM) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <kernel_image> <initramfs> <vsock_unix_sock> <canary_path> [ro_disk_path] [--no-self-test]\n", argv[0]);
        return 2;
    }

    const char *kernel_path = argv[1];
    const char *initramfs_path = argv[2];
    const char *vsock_sock_path = argv[3];
    const char *canary_path = argv[4];
    const char *ro_disk_path = NULL;
    bool run_self_test = true;
    for (int i = 5; i < argc; i++) {
        if (strcmp(argv[i], "--no-self-test") == 0) {
            run_self_test = false;
        } else if (ro_disk_path == NULL) {
            ro_disk_path = argv[i];
        }
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    if (run_self_test) {
        int host_failures = 0;
        host_failures += check_host_open_denied("OPEN_ETC_PASSWD", "/etc/passwd");
        host_failures += check_host_open_denied("OPEN_CANARY", canary_path);
        host_failures += check_host_net_denied("AF_INET", AF_INET);
        host_failures += check_host_net_denied("AF_INET6", AF_INET6);
        host_failures += check_host_unix_denied("AF_UNIX_SYSLOG", "/private/var/run/syslog");
        fprintf(stderr, "LYSE_HOST_CONFINEMENT_DONE failures=%d\n", host_failures);
        if (host_failures != 0) {
            return 10;
        }
    }

    int32_t rc = krun_set_log_level(KRUN_LOG_LEVEL_WARN);
    if (rc < 0) {
        fprintf(stderr, "krun_set_log_level failed: %d\n", rc);
        return 3;
    }

    int32_t ctx = krun_create_ctx();
    if (ctx < 0) {
        fprintf(stderr, "krun_create_ctx failed: %d\n", ctx);
        return 4;
    }

    rc = krun_set_vm_config((uint32_t)ctx, 1, 256);
    if (rc < 0) {
        fprintf(stderr, "krun_set_vm_config failed: %d\n", rc);
        return 5;
    }

    /* Disable implicit console and attach explicit serial console to stdout. */
    rc = krun_disable_implicit_console((uint32_t)ctx);
    if (rc < 0) {
        fprintf(stderr, "krun_disable_implicit_console failed: %d\n", rc);
        return 6;
    }

    int out_fd = dup(STDOUT_FILENO);
    if (out_fd < 0) {
        perror("dup(STDOUT_FILENO)");
        return 6;
    }
    rc = krun_add_serial_console_default((uint32_t)ctx, -1, out_fd);
    if (rc < 0) {
        fprintf(stderr, "krun_add_serial_console_default failed: %d\n", rc);
        return 6;
    }

    /* INV-2A-2 / INV-2A-3: Disable implicit vsock (which enables TSI), add
     * explicit vsock with tsi_features=0, and map only port 5000. */
    rc = krun_disable_implicit_vsock((uint32_t)ctx);
    if (rc < 0) {
        fprintf(stderr, "krun_disable_implicit_vsock failed: %d\n", rc);
        return 7;
    }

    rc = krun_add_vsock((uint32_t)ctx, 0);
    if (rc < 0) {
        fprintf(stderr, "krun_add_vsock(0) failed: %d\n", rc);
        return 7;
    }

    rc = krun_add_vsock_port2((uint32_t)ctx, 5000, vsock_sock_path, false);
    if (rc < 0) {
        fprintf(stderr, "krun_add_vsock_port2 failed: %d\n", rc);
        return 7;
    }

    /* INV-VMM-3 / INV-OPEN-2: Optional read-only raw block device. */
    if (ro_disk_path != NULL) {
        rc = krun_add_disk((uint32_t)ctx, "vda", ro_disk_path, true);
        if (rc < 0) {
            fprintf(stderr, "krun_add_disk failed: %d\n", rc);
            return 8;
        }
    }

    /* INV-LIC-4: External kernel via krun_set_kernel (zero libkrunfw). */
    const char *cmdline = "console=ttyAMA0 quiet panic=-1 rdinit=/init";
    rc = krun_set_kernel((uint32_t)ctx, kernel_path, KRUN_KERNEL_FORMAT_RAW, initramfs_path, cmdline);
    if (rc < 0) {
        fprintf(stderr, "krun_set_kernel failed: %d\n", rc);
        return 8;
    }

    uint64_t t_start = monotonic_ns();
    fprintf(stderr, "LYSE_HOST_VM_ENTER monotonic_ns=%llu\n", (unsigned long long)t_start);

    rc = krun_start_enter((uint32_t)ctx);
    fprintf(stderr, "krun_start_enter returned unexpectedly: %d\n", rc);
    return 9;
}
