#!/bin/bash
# run-vm-qemu.sh - Run Fedora CoreOS VM with gvisor-tap-vsock using QEMU
set -euo pipefail

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="${SCRIPT_DIR}/.."
TMP_DIR="${TMP_DIR:-${PROJECT_DIR}/tmp}"
# Socket URLs need an absolute path: in unix://./tmp/vm1/x.sock, "./tmp" would
# be read as the URL host and the socket created at /tmp/vm1/x.sock.
mkdir -p "${TMP_DIR}"
TMP_DIR="$(cd "${TMP_DIR}" && pwd)"
BIN_DIR="${BIN_DIR:-${PROJECT_DIR}/bin}"
DISKS_DIR="${TMP_DIR}/disks"

# Sockets and ports
GVPROXY_SOCK="${TMP_DIR}/gvproxy-qemu.sock"
QEMU_PORT="${QEMU_PORT:-5555}"
SSH_PORT="${SSH_PORT:-2222}"

# The launcher waits for SSH on SSH_PORT to know the VM has booted, so it
# needs a real port (gvproxy's -1, no SSH forward, cannot work here). gvproxy's
# --ssh-port only accepts 1024 to 65535, and a lower port in the generated
# config fails to bind without root, so both modes use that range. The value
# is normalized to decimal: Go's flag parser would read 02222 as octal (1170)
# while ssh connects to 2222.
case "${SSH_PORT}" in
    ''|*[!0-9]*) SSH_PORT_OK=0 ;;
    *)
        # Drop leading zeros and refuse more than 5 digits before doing
        # arithmetic, which would wrap around on a very long number.
        SSH_PORT_DIGITS="${SSH_PORT#"${SSH_PORT%%[!0]*}"}"
        if [ "${#SSH_PORT_DIGITS}" -gt 5 ]; then
            SSH_PORT_OK=0
        else
            SSH_PORT=$(( 10#${SSH_PORT} ))
            [ "${SSH_PORT}" -ge 1024 ] && [ "${SSH_PORT}" -le 65535 ] && SSH_PORT_OK=1 || SSH_PORT_OK=0
        fi
        ;;
esac
if [ "${SSH_PORT_OK}" -ne 1 ]; then
    echo "Error: SSH_PORT must be a port number from 1024 to 65535 (got '${SSH_PORT}')" >&2
    exit 1
fi

# SSH credentials
IGNITION_USER="${IGNITION_USER:-test}"
IGNITION_PASSWORD_HASH='$y$j9T$TqJWt3/mKJbH0sYi6B/LD1$QjVRuUgntjTHjAdAkqhkr4F73m.Be4jBXdAaKw98sPC' # password: test
PRIVATE_KEY="${TMP_DIR}/id_qemu_test"
PUBLIC_KEY="${PRIVATE_KEY}.pub"

# VM configuration
# Set CUSTOM_IGNITION to the path of an Ignition file to boot with it as is;
# otherwise one is generated with the SSH key and auto-login.
CUSTOM_IGNITION="${CUSTOM_IGNITION:-}"
IGNITION_FILE="${CUSTOM_IGNITION:-${TMP_DIR}/qemu.ign}"
QCON_LOG="${TMP_DIR}/qemu-console.log"
MEMORY="${MEMORY:-2048}"
CPUS="${CPUS:-2}"

# Filter API
SERVICES_SOCK="${TMP_DIR}/gvproxy-qemu-services.sock"
OUTBOUND_ALLOW="${OUTBOUND_ALLOW:-}"

# Records the running gvproxy, so a second launch with the same TMP_DIR can
# tell a running instance from files left by an aborted one.
GVPROXY_PIDFILE="${TMP_DIR}/gvproxy-qemu.pid"
OWNS_RUNTIME_FILES=0
# Held from the checks below until the launcher exits; see take_launch_lock.
LAUNCH_LOCK="${TMP_DIR}/qemu-launch.flock"

# Cleanup function
cleanup() {
    echo "Cleaning up..."
    [ -n "${GVPROXY_PID:-}" ] && kill "${GVPROXY_PID}" 2>/dev/null || true
    [ -n "${QEMU_PID:-}" ] && kill "${QEMU_PID}" 2>/dev/null || true
    # Wait for both to exit before removing files and releasing the lock:
    # gvproxy removes its sockets as it shuts down, and would otherwise
    # remove those of a launch that started meanwhile.
    [ -n "${GVPROXY_PID:-}" ] && wait "${GVPROXY_PID}" 2>/dev/null || true
    [ -n "${QEMU_PID:-}" ] && wait "${QEMU_PID}" 2>/dev/null || true
    # Remove only files this launch owns: when it refused to start because
    # another launch is running, they belong to that launch.
    if [ "${OWNS_RUNTIME_FILES}" = 1 ]; then
        rm -f "${GVPROXY_SOCK}" "${SERVICES_SOCK}" "${GVPROXY_PIDFILE}"
    fi
    # The launch lock is released when the launcher exits, after this.
}

# Clean up on every exit. A signal must also end the script (with the usual
# 128+signal status): otherwise the script would carry on after cleanup and
# could still start gvproxy and the VM.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Create directories
mkdir -p "${TMP_DIR}" "${DISKS_DIR}"

# Take the launch lock before touching runtime files, so two launches that
# start together cannot both pass the checks below. It is a kernel lock
# (flock) on a file kept open as descriptor 9 for the launcher's lifetime:
# the kernel releases it when the launcher exits, however it exits, so there
# is never a stale lock to recover and no window in which two launches can
# both take it. The lock file is never removed, as a launch could otherwise
# lock a file that another launch has already replaced. gvproxy and the VM
# are started with descriptor 9 closed, so they do not hold the lock if they
# outlive the launcher (the checks below catch those).
take_launch_lock() {
    if command -v flock >/dev/null 2>&1; then
        flock -n 9 || return 1
    elif command -v perl >/dev/null 2>&1; then
        # macOS has no flock(1); perl's flock() takes the same lock on the
        # open file it inherits as descriptor 9.
        perl -e 'use Fcntl qw(:flock); open(my $fh, ">&=", 9) or exit 2;
            flock($fh, LOCK_EX | LOCK_NB) or exit 1' || return $?
    else
        return 2
    fi
}
exec 9>>"${LAUNCH_LOCK}"
LOCK_STATUS=0
take_launch_lock || LOCK_STATUS=$?
if [ "${LOCK_STATUS}" = 1 ]; then
    echo "Error: another launch is running in ${TMP_DIR}" >&2
    echo "Stop it first, or set TMP_DIR to a different directory" >&2
    exit 1
elif [ "${LOCK_STATUS}" != 0 ]; then
    echo "Error: cannot take the launch lock: install flock (util-linux) or perl" >&2
    exit 1
fi

# Refuse to start while another launch using this TMP_DIR is running: its
# gvproxy is recorded in the pidfile (or still answers on the services
# socket), and starting here would remove its sockets.
OTHER_PID=$(cat "${GVPROXY_PIDFILE}" 2>/dev/null || true)
if { [ -n "${OTHER_PID}" ] && kill -0 "${OTHER_PID}" 2>/dev/null &&
    ps -p "${OTHER_PID}" -o comm= 2>/dev/null | grep -q gvproxy; } ||
    curl -s -o /dev/null --max-time 2 --unix-socket "${SERVICES_SOCK}" http://localhost/services/filter/stats 2>/dev/null; then
    echo "Error: another launch is running in ${TMP_DIR}${OTHER_PID:+ (gvproxy PID ${OTHER_PID})}" >&2
    echo "Stop it first, or set TMP_DIR to a different directory" >&2
    exit 1
fi
# Anything left now is from a launch that never cleaned up (killed, or the
# machine restarted). gvproxy refuses to listen on a path that exists, so
# remove the stale files; from here on they belong to this launch.
OWNS_RUNTIME_FILES=1
rm -f "${GVPROXY_SOCK}" "${SERVICES_SOCK}" "${GVPROXY_PIDFILE}"

# Detect QEMU executable
detect_qemu() {
    local arch
    case "$(uname -m)" in
        x86_64) arch="x86_64" ;;
        aarch64|arm64) arch="aarch64" ;;
        *) echo "Unsupported architecture: $(uname -m)"; exit 1 ;;
    esac

    for qemu in qemu-kvm "qemu-system-${arch}"; do
        if command -v "$qemu" &> /dev/null; then
            echo "$qemu"
            return
        fi
    done

    echo "Error: QEMU not found" >&2
    exit 1
}

QEMU_BIN=$(detect_qemu)
echo "Using QEMU: ${QEMU_BIN}"

# Detect architecture and acceleration
detect_qemu_args() {
    local machine accel cpu

    # -cpu host needs hardware acceleration; under TCG emulation QEMU
    # refuses it, so fall back to the emulated "max" CPU model there.
    accel="tcg"
    cpu="max"
    case "$(uname)" in
        Darwin)
            if [ "$(sysctl -n kern.hv_support 2>/dev/null)" = "1" ]; then
                accel="hvf"
                cpu="host"
            fi
            ;;
        Linux)
            if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
                accel="kvm"
                cpu="host"
            fi
            ;;
    esac
    if [ "${accel}" = "tcg" ]; then
        echo "Warning: no hardware acceleration available, using slow TCG emulation" >&2
    fi

    case "$(uname -m)" in
        x86_64) machine="q35" ;;
        aarch64|arm64) machine="virt" ;;
        *) machine="q35" ;;
    esac

    echo "-machine ${machine},accel=${accel} -smp ${CPUS} -cpu ${cpu}"
}

QEMU_ARGS=$(detect_qemu_args)

# Generate SSH keys if they don't exist
if [ ! -f "${PRIVATE_KEY}" ]; then
    echo "Generating SSH key pair..."
    ssh-keygen -t ed25519 -f "${PRIVATE_KEY}" -N "" -C "gvisor-qemu-test"
fi

SSH_PUBLIC_KEY=$(cat "${PUBLIC_KEY}")

if [ -n "${CUSTOM_IGNITION}" ]; then
    echo "Using custom ignition file ${CUSTOM_IGNITION}"
else
# Create ignition file
echo "Creating ignition file..."
cat > "${IGNITION_FILE}" <<EOF
{
  "ignition": {
    "version": "3.3.0"
  },
  "passwd": {
    "users": [
      {
        "name": "${IGNITION_USER}",
        "passwordHash": "${IGNITION_PASSWORD_HASH}",
        "sshAuthorizedKeys": [
          "${SSH_PUBLIC_KEY}"
        ],
        "groups": [
          "wheel",
          "sudo"
        ]
      }
    ]
  },
  "systemd": {
    "units": [
      {
        "name": "serial-getty@ttyS0.service",
        "dropins": [
          {
            "name": "autologin.conf",
            "contents": "[Service]\nExecStart=\nExecStart=-/usr/sbin/agetty --autologin ${IGNITION_USER} --noclear %I \$TERM\nTTYVTDisallocate=no"
          }
        ]
      }
    ]
  }
}
EOF
fi

# Download Fedora CoreOS image
FCOS_IMAGE="${DISKS_DIR}/fedora-coreos.qcow2"
if [ ! -f "${FCOS_IMAGE}" ]; then
    echo "Downloading Fedora CoreOS image..."
    echo "This may take a while on first run..."

    # Use Go to download (reusing test infrastructure)
    cat > "${TMP_DIR}/download-qemu.go" <<'GOEOF'
package main

import (
    "fmt"
    "os"
    e2e_utils "github.com/containers/gvisor-tap-vsock/test-utils"
)

func main() {
    if len(os.Args) < 2 {
        fmt.Fprintf(os.Stderr, "Usage: %s <disks-dir>\n", os.Args[0])
        os.Exit(1)
    }

    disksDir := os.Args[1]
    downloader, err := e2e_utils.NewFcosDownloader(disksDir)
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error creating downloader: %v\n", err)
        os.Exit(1)
    }

    image, err := downloader.DownloadImage("qemu", "qcow2.xz")
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error downloading image: %v\n", err)
        os.Exit(1)
    }

    fmt.Println(image)
}
GOEOF

    DOWNLOADED_IMAGE=$(cd "${PROJECT_DIR}" && go run "${TMP_DIR}/download-qemu.go" "${DISKS_DIR}" | tail -1)
    rm -f "${TMP_DIR}/download-qemu.go"
    # The downloader names the image after the release; link it to the name
    # checked above so later launches reuse it.
    ln -sf "$(basename "${DOWNLOADED_IMAGE}")" "${FCOS_IMAGE}"
fi

echo "Using FCOS image: ${FCOS_IMAGE}"

# gvproxy parses its endpoints as URLs: "#" or "?" would end the path there
# and "%" would start an escape. Encode them, "%" first so the other escapes
# are not encoded twice; the plain path is still used for files.
socket_url() {
    local path="${2//%/%25}"
    path="${path//\#/%23}"
    path="${path//\?/%3F}"
    printf '%s://%s' "$1" "${path}"
}

# Single-quoted YAML scalar: backslashes stay as they are, a quote is doubled.
yaml_quote() {
    local quote="'"
    printf "'%s'" "${1//${quote}/${quote}${quote}}"
}

# The host's DNS search list as gvproxy reads it without --config: the first
# "search" line of the given resolv.conf, limited on macOS to 256 characters
# and 6 domains. Prints one domain per line.
host_search_domains() {
    local line
    local -a domains=()
    line=$(grep -m1 '^search ' "$1" 2>/dev/null) || return 0
    if [ "$(uname)" = "Darwin" ] && [ "${#line}" -gt 256 ]; then
        line="${line:0:256}"
        line="${line% *}"
    fi
    read -r -a domains <<< "${line#search }"
    if [ "$(uname)" = "Darwin" ] && [ "${#domains[@]}" -gt 6 ]; then
        domains=("${domains[@]:0:6}")
    fi
    if [ "${#domains[@]}" -gt 0 ]; then
        printf '%s\n' "${domains[@]}"
    fi
}

# Start gvproxy
echo "Starting gvproxy..."
GVPROXY_ARGS=(
    "--listen=$(socket_url unix "${GVPROXY_SOCK}")"
    "--listen-qemu=tcp://127.0.0.1:${QEMU_PORT}"
    "--ssh-port=${SSH_PORT}"
    "--services=$(socket_url unix "${SERVICES_SOCK}")"
)

if [ -n "${OUTBOUND_ALLOW}" ]; then
    # --config disables built-in defaults (DNS, forwards, DHCP), so the
    # generated config must include them alongside the filtering options.
    GVPROXY_CONFIG="${TMP_DIR}/gvproxy-qemu-config.yaml"
    ALLOW_YAML=""
    # read -a splits on spaces without pathname expansion, so patterns such
    # as "[a-z]*.github.com" are not replaced by matching file names.
    read -r -a ALLOW_PATTERNS <<< "${OUTBOUND_ALLOW}"
    # A setting with no patterns (only spaces) would write an empty
    # outboundAllow, which enforces nothing; refuse it rather than run
    # unfiltered.
    if [ "${#ALLOW_PATTERNS[@]}" -eq 0 ]; then
        echo "Error: OUTBOUND_ALLOW is set but contains no patterns" >&2
        echo "Unset it to run without an allowlist" >&2
        exit 1
    fi
    for pattern in "${ALLOW_PATTERNS[@]}"; do
        ALLOW_YAML="${ALLOW_YAML}
    - $(yaml_quote "${pattern}")"
    done
    # Without --config gvproxy hands the host's DNS search list to the guest
    # over DHCP; keep that when filtering, so short names still resolve.
    SEARCH_YAML=""
    while IFS= read -r domain; do
        SEARCH_YAML="${SEARCH_YAML}
    - $(yaml_quote "${domain}")"
    done < <(host_search_domains /etc/resolv.conf)
    if [ -n "${SEARCH_YAML}" ]; then
        SEARCH_YAML="
  dnsSearchDomains:${SEARCH_YAML}"
    fi
    cat > "${GVPROXY_CONFIG}" <<CFGEOF
listen:
  - $(yaml_quote "$(socket_url unix "${GVPROXY_SOCK}")")
interfaces:
  qemu: tcp://127.0.0.1:${QEMU_PORT}
services: $(yaml_quote "$(socket_url unix "${SERVICES_SOCK}")")
stack:
  outboundAllow:${ALLOW_YAML}${SEARCH_YAML}
  dns:
    - name: containers.internal.
      protected: true
      records:
        - name: gateway
          ip: 192.168.127.1
        - name: host
          ip: 192.168.127.254
    - name: docker.internal.
      protected: true
      records:
        - name: gateway
          ip: 192.168.127.1
        - name: host
          ip: 192.168.127.254
  forwards:
    "127.0.0.1:${SSH_PORT}": "192.168.127.2:22"
  dhcpStaticLeases:
    "192.168.127.2": "5a:94:ef:e4:0c:ee"
CFGEOF
    # Replace individual flags with --config (they're already in the YAML)
    GVPROXY_ARGS=("--config=${GVPROXY_CONFIG}")
fi

"${BIN_DIR}/gvproxy" "${GVPROXY_ARGS[@]}" 9>&- &
GVPROXY_PID=$!
echo "${GVPROXY_PID}" > "${GVPROXY_PIDFILE}"

# Wait for sockets to be created. Check that gvproxy is still running: it
# exits at once if it cannot listen (a port in use, for example).
echo "Waiting for gvproxy sockets..."
for i in {1..30}; do
    if ! kill -0 "${GVPROXY_PID}" 2>/dev/null; then
        echo "Error: gvproxy exited during startup" >&2
        exit 1
    fi
    if [ -S "${GVPROXY_SOCK}" ] && [ -S "${SERVICES_SOCK}" ]; then
        break
    fi
    sleep 0.5
done

if ! { [ -S "${GVPROXY_SOCK}" ] && [ -S "${SERVICES_SOCK}" ]; }; then
    echo "Error: gvproxy sockets not created" >&2
    exit 1
fi

# A gvproxy without filtering support (an older build) accepts the generated
# config but ignores outboundAllow, and the VM would run unfiltered. Check
# that the running gvproxy enforces the allowlist before starting the VM.
if [ -n "${OUTBOUND_ALLOW}" ]; then
    ALLOWLIST_STATE=$(curl -s --max-time 5 --unix-socket "${SERVICES_SOCK}" \
        http://localhost/services/filter/allowlist 2>/dev/null || true)
    if ! printf '%s' "${ALLOWLIST_STATE}" | grep -q '"enforced": *true'; then
        echo "Error: gvproxy is not enforcing OUTBOUND_ALLOW; ${BIN_DIR}/gvproxy may be a build without filtering support" >&2
        echo "Rebuild it with: make gvproxy" >&2
        exit 1
    fi
fi

echo "gvproxy started (PID: ${GVPROXY_PID})"
echo "API socket: ${GVPROXY_SOCK}"
echo "Services socket: ${SERVICES_SOCK}"

# Detect EFI firmware
# The aarch64 "virt" machine has no built-in firmware, so the VM cannot boot
# without UEFI firmware. Set EFI_FIRMWARE to use a specific (raw pflash) file.
EFI_FIRMWARE="${EFI_FIRMWARE:-}"
detect_efi() {
    if [ "$(uname -m)" != "aarch64" ] && [ "$(uname -m)" != "arm64" ]; then
        echo ""
        return
    fi
    if [ -n "${EFI_FIRMWARE}" ]; then
        [ -f "${EFI_FIRMWARE}" ] || return 1
        echo "${EFI_FIRMWARE}"
        return
    fi
    # Debian/Ubuntu, Fedora/RHEL, QEMU's own builds, Homebrew (Apple
    # silicon and Intel).
    for fw in /usr/share/AAVMF/AAVMF_CODE.fd \
              /usr/share/edk2/aarch64/QEMU_EFI-pflash.raw \
              /usr/share/qemu/edk2-aarch64-code.fd \
              /opt/homebrew/share/qemu/edk2-aarch64-code.fd \
              /usr/local/share/qemu/edk2-aarch64-code.fd; do
        if [ -f "$fw" ]; then
            echo "$fw"
            return
        fi
    done
    return 1
}

if ! EFI_FW=$(detect_efi); then
    if [ -n "${EFI_FIRMWARE}" ]; then
        echo "Error: EFI_FIRMWARE file not found: ${EFI_FIRMWARE}" >&2
    else
        echo "Error: no aarch64 UEFI firmware found" >&2
        echo "Install it (edk2-aarch64 on Fedora, qemu-efi-aarch64 on Debian/Ubuntu) or set EFI_FIRMWARE" >&2
    fi
    exit 1
fi
# One argument, so a path with spaces stays whole. QEMU reads a comma in an
# option value as a separator unless it is doubled, so every file path below
# has its commas doubled.
EFI_ARGS=()
if [ -n "${EFI_FW}" ]; then
    EFI_ARGS=(-drive "if=pflash,format=raw,readonly=on,file=${EFI_FW//,/,,}")
fi

# Start QEMU
echo "Starting QEMU VM..."
${QEMU_BIN} \
    ${QEMU_ARGS} \
    ${EFI_ARGS[@]+"${EFI_ARGS[@]}"} \
    -m ${MEMORY} \
    -nographic \
    -serial "file:${QCON_LOG}" \
    -drive "if=virtio,file=${FCOS_IMAGE//,/,,},snapshot=on" \
    -fw_cfg "name=opt/com.coreos/config,file=${IGNITION_FILE//,/,,}" \
    -netdev "socket,id=vlan,connect=127.0.0.1:${QEMU_PORT}" \
    -device "virtio-net-pci,netdev=vlan,mac=5a:94:ef:e4:0c:ee" 9>&- &

QEMU_PID=$!
echo "QEMU started (PID: ${QEMU_PID})"

# Wait for SSH to be ready
echo "Waiting for VM to boot and SSH to be ready..."
echo "This may take 1-2 minutes on first boot..."
for i in {1..120}; do
    if ssh -o StrictHostKeyChecking=no \
           -o UserKnownHostsFile=/dev/null \
           -o ConnectTimeout=2 \
           -o IdentitiesOnly=yes \
           -i "${PRIVATE_KEY}" \
           -p "${SSH_PORT}" \
           "${IGNITION_USER}@127.0.0.1" "echo ready" &>/dev/null; then
        echo "VM is ready!"
        break
    fi

    if [ $i -eq 120 ]; then
        echo "Error: VM failed to become ready" >&2
        echo "Check console log: ${QCON_LOG}"
        exit 1
    fi

    sleep 1
done

# Display connection info. Paths and the user name are shell-quoted, so the
# printed commands can be pasted as they are even when TMP_DIR contains
# spaces or quotes.
shell_quote() { printf '%q' "$1"; }
# single_quote wraps a string in single quotes, for the alias body.
single_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
KEY_Q=$(shell_quote "${PRIVATE_KEY}")
USER_Q=$(shell_quote "${IGNITION_USER}")
SOCK_Q=$(shell_quote "${SERVICES_SOCK}")
VM_SSH="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i ${KEY_Q} -p ${SSH_PORT} ${USER_Q}@127.0.0.1"
echo ""
echo "======================================"
echo "VM is running!"
echo "======================================"
echo ""
echo "SSH access:"
echo "  ssh -i ${KEY_Q} -p ${SSH_PORT} ${USER_Q}@127.0.0.1"
echo ""
echo "Or use the helper:"
echo "  alias vm-ssh=$(single_quote "${VM_SSH}")"
echo ""
echo "Filter API (curl examples):"
echo "  curl --unix-socket ${SOCK_Q} http://localhost/services/filter/stats | jq"
echo "  curl --unix-socket ${SOCK_Q} http://localhost/services/filter/connections | jq"
echo "  curl --unix-socket ${SOCK_Q} http://localhost/services/filter/dns/queries | jq"
echo ""
echo "Console log: ${QCON_LOG}"
echo ""
echo "Press Ctrl+C to stop the VM"
echo ""

# Wait for the VM. When it exits (powered off or crashed), exit too, so the
# EXIT trap stops gvproxy and releases the launch lock; gvproxy alone would
# keep running.
VM_STATUS=0
wait "${QEMU_PID}" || VM_STATUS=$?
echo "QEMU exited (status ${VM_STATUS})"
exit "${VM_STATUS}"
