{
  lib,
  stdenv,
  linux,
  bc,
  bison,
  flex,
  perl,
  python3,
  elfutils,
  openssl,
}:

let
  isAarch64 = stdenv.hostPlatform.isAarch64;
  isX86_64 = stdenv.hostPlatform.isx86_64;

  archName =
    if isAarch64 then
      "arm64"
    else if isX86_64 then
      "x86_64"
    else
      throw "Unsupported guest kernel architecture: ${stdenv.hostPlatform.system}";

  buildTarget = if isAarch64 then "Image" else "vmlinux";
  imageSourcePath = if isAarch64 then "arch/arm64/boot/Image" else "vmlinux";
  imageInstallName = if isAarch64 then "Image" else "vmlinux";

  commonConfig = ''
    # Core
    CONFIG_64BIT=y
    CONFIG_SMP=y
    CONFIG_NR_CPUS=16
    CONFIG_EXPERT=y
    CONFIG_MULTIUSER=y
    CONFIG_PRINTK=y
    CONFIG_EARLY_PRINTK=y
    CONFIG_BUG=y
    CONFIG_ELF_CORE=n
    CONFIG_COREDUMP=n
    CONFIG_MODULES=n
    CONFIG_NO_HZ_IDLE=y
    CONFIG_HIGH_RES_TIMERS=y
    CONFIG_PREEMPT_VOLUNTARY=y
    CONFIG_BINFMT_ELF=y
    CONFIG_BINFMT_SCRIPT=y
    CONFIG_TTY=y
    CONFIG_UNIX98_PTYS=y
    CONFIG_FUTEX=y
    CONFIG_EPOLL=y
    CONFIG_SIGNALFD=y
    CONFIG_TIMERFD=y
    CONFIG_EVENTFD=y
    CONFIG_AIO=y
    CONFIG_ADVISE_SYSCALLS=y
    CONFIG_MEMBARRIER=y
    CONFIG_RSEQ=y
    CONFIG_SYSVIPC=y
    CONFIG_POSIX_MQUEUE=y
    CONFIG_INOTIFY_USER=y
    CONFIG_PROC_FS=y
    CONFIG_PROC_SYSCTL=y
    CONFIG_SYSFS=y
    CONFIG_TMPFS=y
    CONFIG_TMPFS_POSIX_ACL=y
    CONFIG_TMPFS_XATTR=y
    CONFIG_SHMEM=y
    CONFIG_DEVTMPFS=y
    CONFIG_DEVTMPFS_MOUNT=y
    CONFIG_BLK_DEV_INITRD=y
    CONFIG_RD_GZIP=y
    CONFIG_RD_ZSTD=y

    # Namespaces and confinement for lyse-jail (INV-2A-5)
    CONFIG_NAMESPACES=y
    CONFIG_UTS_NS=y
    CONFIG_IPC_NS=y
    CONFIG_USER_NS=y
    CONFIG_PID_NS=y
    CONFIG_NET_NS=y
    CONFIG_CGROUPS=y
    CONFIG_SECCOMP=y
    CONFIG_SECCOMP_FILTER=y
    CONFIG_SECURITY=y
    CONFIG_SECURITY_LANDLOCK=y
    CONFIG_LSM="landlock"

    # Networking: vsock and local AF_UNIX only; NO IPv4/IPv6/TSI/virtio-net (INV-2A-2)
    CONFIG_NET=y
    CONFIG_UNIX=y
    CONFIG_VSOCKETS=y
    CONFIG_VIRTIO_VSOCKETS=y
    CONFIG_VIRTIO_VSOCKETS_COMMON=y
    # CONFIG_INET is not set
    # CONFIG_IPV6 is not set
    # CONFIG_PACKET is not set
    # CONFIG_NETFILTER is not set
    # CONFIG_VIRTIO_NET is not set
    # CONFIG_NETDEVICES is not set

    # VirtIO bus and devices (MMIO + PCI)
    CONFIG_PCI=y
    CONFIG_VIRTIO=y
    CONFIG_VIRTIO_MENU=y
    CONFIG_VIRTIO_MMIO=y
    CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y
    CONFIG_VIRTIO_PCI=y
    CONFIG_VIRTIO_PCI_LEGACY=y
    CONFIG_BLOCK=y
    CONFIG_BLK_DEV=y
    CONFIG_VIRTIO_BLK=y
    CONFIG_MSDOS_PARTITION=y
    CONFIG_EFI_PARTITION=y
    CONFIG_HVC_DRIVER=y
    CONFIG_VIRTIO_CONSOLE=y
    CONFIG_HW_RANDOM=y
    CONFIG_HW_RANDOM_VIRTIO=y
    CONFIG_MEMORY_BALLOON=y
    CONFIG_BALLOON_COMPACTION=y
    CONFIG_PAGE_REPORTING=y
    CONFIG_VIRTIO_BALLOON=y

    # Guest root and scratch filesystems (INV-VMM-3, INV-2A-4)
    CONFIG_MISC_FILESYSTEMS=y
    CONFIG_EXT4_FS=y
    CONFIG_SQUASHFS=y
    CONFIG_SQUASHFS_ZLIB=y
    CONFIG_SQUASHFS_LZ4=y
    CONFIG_SQUASHFS_XZ=y
    CONFIG_SQUASHFS_ZSTD=y
    CONFIG_EROFS_FS=y
    CONFIG_EROFS_FS_ZIP=y
    CONFIG_EROFS_FS_ZIP_LZMA=y
    CONFIG_EROFS_FS_ZIP_ZSTD=y
    CONFIG_OVERLAY_FS=y
    CONFIG_NLS=y
    CONFIG_NLS_UTF8=y
  '';

  archConfig =
    if isAarch64 then
      ''
        # ARM64 / libkrun FDT hardware
        CONFIG_ARM64_4K_PAGES=y
        CONFIG_ARM64_VA_BITS_48=y
        CONFIG_UNMAP_KERNEL_AT_EL0=y
        CONFIG_OF=y
        CONFIG_PCI_HOST_GENERIC=y
        CONFIG_ARM_AMBA=y
        CONFIG_SERIAL_AMBA_PL011=y
        CONFIG_SERIAL_AMBA_PL011_CONSOLE=y
        CONFIG_ARM_GIC=y
        CONFIG_ARM_GIC_V3=y
        CONFIG_ARM_ARCH_TIMER=y
        CONFIG_ARM_PSCI_FW=y
        CONFIG_POWER_RESET=y
        CONFIG_POWER_RESET_SYSCON=y
        CONFIG_RTC_CLASS=y
        CONFIG_RTC_DRV_PL031=y
        CONFIG_GPIOLIB=y
        CONFIG_GPIO_PL061=y
        CONFIG_INPUT=y
        CONFIG_INPUT_KEYBOARD=y
        CONFIG_KEYBOARD_GPIO=y
      ''
    else
      ''
        # x86_64 / libkrun KVM hardware
        CONFIG_HYPERVISOR_GUEST=y
        CONFIG_PARAVIRT=y
        CONFIG_KVM_GUEST=y
        CONFIG_PCI_MMCONFIG=y
        CONFIG_SERIAL_8250=y
        CONFIG_SERIAL_8250_CONSOLE=y
        CONFIG_RTC_CLASS=y
        CONFIG_RTC_DRV_CMOS=y
        CONFIG_ACPI=y
      '';

  kconfigFragment = builtins.toFile "lyse-guest-kernel.config" (commonConfig + "\n" + archConfig);
in
stdenv.mkDerivation {
  pname = "lyse-guest-kernel";
  version = linux.version;
  src = linux.src;

  nativeBuildInputs = [
    bc
    bison
    flex
    perl
    python3
    elfutils
    openssl
  ];

  # Deterministic build metadata for INV-NIX-2 reproducibility.
  KBUILD_BUILD_TIMESTAMP = "1970-01-01 00:00:00 UTC";
  KBUILD_BUILD_USER = "lyse";
  KBUILD_BUILD_HOST = "lyse";
  SOURCE_DATE_EPOCH = "1";

  configurePhase = ''
    runHook preConfigure

    make ARCH=${archName} KCONFIG_ALLCONFIG=${kconfigFragment} allnoconfig

    # Hard build-time enforcement of INV-2A-2 (no IPv4/IPv6/virtio-net)
    if grep -qE '^CONFIG_INET=' .config; then
      echo "FATAL: CONFIG_INET must be disabled (INV-2A-2)" >&2
      exit 1
    fi
    if grep -qE '^CONFIG_IPV6=' .config; then
      echo "FATAL: CONFIG_IPV6 must be disabled (INV-2A-2)" >&2
      exit 1
    fi
    if grep -qE '^CONFIG_VIRTIO_NET=' .config; then
      echo "FATAL: CONFIG_VIRTIO_NET must be disabled (INV-2A-2)" >&2
      exit 1
    fi

    # Verify required drivers and security features are active
    for opt in \
      CONFIG_VSOCKETS \
      CONFIG_VIRTIO_VSOCKETS \
      CONFIG_VIRTIO_MMIO \
      CONFIG_VIRTIO_PCI \
      CONFIG_VIRTIO_BLK \
      CONFIG_VIRTIO_CONSOLE \
      CONFIG_TMPFS \
      CONFIG_SQUASHFS \
      CONFIG_EROFS_FS \
      CONFIG_EXT4_FS \
      CONFIG_SECCOMP \
      CONFIG_SECCOMP_FILTER \
      CONFIG_SECURITY_LANDLOCK
    do
      if ! grep -q "^''${opt}=y$" .config; then
        echo "FATAL: required option ''${opt}=y missing from resolved .config" >&2
        exit 1
      fi
    done

    runHook postConfigure
  '';

  buildPhase = ''
    runHook preBuild
    make -j"$NIX_BUILD_CORES" ARCH=${archName} ${buildTarget}
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out"
    install -m 644 ${imageSourcePath} "$out/${imageInstallName}"
    install -m 644 .config "$out/config"
    printf '%s\n' "${linux.version}" > "$out/version"
    runHook postInstall
  '';

  meta = {
    description = "Minimal lyse guest Linux kernel without CONFIG_INET or CONFIG_IPV6";
    license = lib.licenses.gpl2Only;
    platforms = [
      "aarch64-linux"
      "x86_64-linux"
    ];
  };
}
