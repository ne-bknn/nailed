#!/usr/bin/env bash
# nailed Windows test VM: a Windows 11 guest (UEFI + Secure Boot + TPM 2.0 via
# swtpm) on a remote libvirt host, plus the plumbing to push nailed.exe into
# it and run the README's hardware checklist. See README.md next to this file.
#
#   vm.sh create          define + start the VM, unattended install begins
#   vm.sh wait-ready      block until the guest finished provisioning (ssh up)
#   vm.sh finalize        detach the install media once Windows is installed
#   vm.sh deploy          cross-compile nailed.exe and copy it to C:\nailed\bin
#   vm.sh smoke           run the hardware checklist (phases 1-4) end to end
#   vm.sh probe           standalone NCrypt/PCP property + claim probe (pcpprobe/)
#   vm.sh run '<ps>'      run a PowerShell command line in the guest
#   vm.sh ssh             interactive PowerShell over ssh (jump via the host)
#   vm.sh push SRC DST    scp a file in (DST like C:/nailed/out/x)
#   vm.sh pull SRC DST    scp a file out
#   vm.sh screenshot      grab the console as PNG into out/
#   vm.sh ip|status|start|stop|reset|destroy|snapshot|revert|snapshots|nvram-qcow2|nuke
set -euo pipefail

VM_HOST=${VM_HOST:-RedTower}                     # ssh alias of the libvirt host
VM_NAME=${VM_NAME:-win11-nailed}
VM_USER=${VM_USER:-tester}                       # autounattend.xml local admin
VM_SSH_KEY=${VM_SSH_KEY:-$HOME/.ssh/carbonraider}
VM_POOL_DIR=${VM_POOL_DIR:-/var/lib/libvirt/images/lab}
VM_BRIDGE=${VM_BRIDGE:-br0}
VM_MEMORY_MB=${VM_MEMORY_MB:-8192}
VM_VCPUS=${VM_VCPUS:-4}
VM_DISK_GB=${VM_DISK_GB:-80}
VM_MAC=${VM_MAC:-52:54:00:4e:a1:1d}
WIN_ISO=${WIN_ISO:-Win11_25H2_English_x64_v2.iso} # basename inside the pool
VIRTIO_ISO=${VIRTIO_ISO:-virtio-win.iso}
OVMF_CODE=${OVMF_CODE:-$VM_POOL_DIR/OVMF_CODE.secboot.fd}
OVMF_VARS=${OVMF_VARS:-$VM_POOL_DIR/OVMF_VARS.ms.fd}   # MS keys enrolled: Secure Boot on
OVMF_VARS_QCOW2=${OVMF_VARS%.fd}.qcow2                 # same, qcow2: internal snapshots need qcow2 NVRAM
UNATTEND_ISO=$VM_NAME-unattend.iso

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MODULE_DIR=$(dirname "$HERE")
BUILD=$HERE/build
OUT=$HERE/out
mkdir -p "$BUILD" "$OUT"

log()  { printf '\033[1;34m>>\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m!!\033[0m %s\n' "$*" >&2; exit 1; }
host() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$VM_HOST" "$@"; }
vsh()  { host virsh -c qemu:///system "$@"; }

# ---------------------------------------------------------------- guest ssh
GUEST_SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
                -o LogLevel=ERROR -o ConnectTimeout=10 -i "$VM_SSH_KEY" -o "ProxyJump=$VM_HOST")

guest_ip() {
    # The bridge hands out LAN addresses; ask the guest agent first (present
    # after provisioning), then the host's ARP table (the guest's MAC is fixed).
    local ip
    ip=$(vsh domifaddr "$VM_NAME" --source agent 2>/dev/null \
        | awk '{for(i=1;i<NF;i++) if($i=="ipv4"){a=$(i+1); sub(/\/.*/,"",a); if(a !~ /^127\./ && a !~ /^169\.254/){print a; exit}}}') || true
    if [ -z "$ip" ]; then
        ip=$(vsh domifaddr "$VM_NAME" --source arp 2>/dev/null \
            | awk -v mac="$VM_MAC" '{for(i=1;i<NF;i++) if($i=="ipv4" && tolower($(i-1))==tolower(mac)){a=$(i+1); sub(/\/.*/,"",a); print a; exit}}') || true
    fi
    if [ -z "$ip" ]; then
        ip=$(host ip neigh 2>/dev/null | awk -v mac="$VM_MAC" 'tolower($5)==tolower(mac) && $1 ~ /^[0-9]+\./ {print $1; exit}') || true
    fi
    [ -n "$ip" ] || return 1
    echo "$ip"
}

guest_ssh() {   # guest_ssh '<powershell command line>'
    local ip; ip=$(guest_ip) || die "guest IP unknown (is $VM_NAME running and provisioned?)"
    ssh "${GUEST_SSH_OPTS[@]}" "$VM_USER@$ip" "$@"
}

guest_scp() {   # guest_scp SRC DST  (either side may be guest:C:/path)
    local ip; ip=$(guest_ip) || die "guest IP unknown"
    local src=${1/#guest:/$VM_USER@$ip:} dst=${2/#guest:/$VM_USER@$ip:}
    scp -q "${GUEST_SSH_OPTS[@]}" "$src" "$dst"
}

# ------------------------------------------------------------ host helpers
pool_has() { host sudo test -e "$VM_POOL_DIR/$1"; }

upload_to_pool() {   # upload_to_pool LOCAL NAME
    rsync -a --partial --inplace --rsync-path="sudo rsync" "$1" "$VM_HOST:$VM_POOL_DIR/$2"
    host sudo chmod 644 "$VM_POOL_DIR/$2"
    vsh pool-refresh lab >/dev/null 2>&1 || true
}

ensure_vars_qcow2() {
    # libvirt will not convert a raw template into a qcow2 NVRAM, so keep a
    # qcow2 copy of the vars template next to the raw one.
    pool_has "$(basename "$OVMF_VARS_QCOW2")" && return 0
    host sudo qemu-img convert -f raw -O qcow2 "$OVMF_VARS" "$OVMF_VARS_QCOW2"
    host sudo chmod 644 "$OVMF_VARS_QCOW2"
    log "created $OVMF_VARS_QCOW2"
}

# ------------------------------------------------------------- subcommands
cmd_unattend_iso() {
    # A tiny ISO with autounattend.xml at the root and nailed\{setup.ps1,
    # authorized_keys}; Windows Setup picks it up from any drive root.
    command -v genisoimage >/dev/null || die "genisoimage is required locally"
    local stage=$BUILD/unattend
    rm -rf "$stage"; mkdir -p "$stage/nailed"
    # Setup rejects the whole answer file when a RunSynchronous Path or a
    # FirstLogon CommandLine exceeds 259 characters ("Value is invalid").
    if grep -oP '(?<=<Path>|<CommandLine>).*?(?=</Path>|</CommandLine>)' "$HERE/autounattend.xml" | awk 'length > 259 {found=1} END {exit !found}'; then
        die "autounattend.xml: a <Path>/<CommandLine> value exceeds 259 characters"
    fi
    cp "$HERE/autounattend.xml" "$stage/"
    cp "$HERE/setup.ps1" "$stage/nailed/"
    if [ -n "${VM_PUBKEYS:-}" ]; then
        cat $VM_PUBKEYS > "$stage/nailed/authorized_keys"
    else
        cat "$VM_SSH_KEY.pub" "$HOME"/.ssh/*.pub 2>/dev/null | sort -u > "$stage/nailed/authorized_keys"
    fi
    [ -s "$stage/nailed/authorized_keys" ] || die "no ssh public keys found (set VM_PUBKEYS)"
    genisoimage -quiet -J -R -V UNATTEND -o "$BUILD/$UNATTEND_ISO" "$stage"
    log "built $BUILD/$UNATTEND_ISO ($(wc -l < "$stage/nailed/authorized_keys") ssh keys)"
    upload_to_pool "$BUILD/$UNATTEND_ISO" "$UNATTEND_ISO"
    log "uploaded to $VM_HOST:$VM_POOL_DIR/$UNATTEND_ISO"
}

cmd_create() {
    if vsh dominfo "$VM_NAME" >/dev/null 2>&1; then die "$VM_NAME already exists (vm.sh nuke --yes to start over)"; fi
    for f in "$WIN_ISO" "$VIRTIO_ISO" "$(basename "$OVMF_CODE")" "$(basename "$OVMF_VARS")"; do
        pool_has "$f" || die "missing in $VM_HOST:$VM_POOL_DIR: $f"
    done
    cmd_unattend_iso
    ensure_vars_qcow2
    log "defining $VM_NAME: q35, ${VM_MEMORY_MB}MB, $VM_VCPUS vcpus, ${VM_DISK_GB}G SATA disk, UEFI Secure Boot, TPM 2.0 (swtpm)"
    host virt-install --connect qemu:///system \
        --name "$VM_NAME" --osinfo win11 --import --noautoconsole \
        --memory "$VM_MEMORY_MB" --vcpus "$VM_VCPUS" --cpu host-passthrough --machine q35 \
        --boot "loader=$OVMF_CODE,loader.readonly=yes,loader.type=pflash,loader.secure=yes,nvram.template=$OVMF_VARS_QCOW2,nvram.templateFormat=qcow2,nvram.format=qcow2" \
        --features smm.state=on \
        --tpm model=tpm-crb,backend.type=emulator,backend.version=2.0 \
        --disk "path=$VM_POOL_DIR/$VM_NAME.qcow2,size=$VM_DISK_GB,format=qcow2,bus=sata,discard=unmap,boot.order=2" \
        --disk "path=$VM_POOL_DIR/$WIN_ISO,device=cdrom,bus=sata,boot.order=1" \
        --disk "path=$VM_POOL_DIR/$UNATTEND_ISO,device=cdrom,bus=sata" \
        --disk "path=$VM_POOL_DIR/$VIRTIO_ISO,device=cdrom,bus=sata" \
        --network "bridge=$VM_BRIDGE,model=e1000e,mac=$VM_MAC" \
        --graphics spice,listen=127.0.0.1 --video qxl \
        --channel spicevmc \
        --channel unix,target.type=virtio,target.name=org.qemu.guest_agent.0 \
        --controller usb,model=qemu-xhci --input tablet --sound none --rng /dev/urandom
    press_any_key
    log "install started; follow with: vm.sh screenshot | vm.sh wait-ready"
}

press_any_key() {
    # The Windows media asks "Press any key to boot from CD or DVD..." for ~5s
    # after the firmware hands over; hammer Enter for a while so the first boot
    # goes to Setup. Later reboots must NOT be answered: the prompt times out
    # and the firmware falls through to the freshly installed disk.
    log "answering the 'press any key' prompt"
    host "for i in \$(seq 1 60); do virsh -c qemu:///system send-key $VM_NAME KEY_ENTER >/dev/null 2>&1; sleep 0.5; done"
}

cmd_boot_cd() {   # re-run the first boot (e.g. after a missed prompt)
    vsh reset "$VM_NAME" >/dev/null || vsh start "$VM_NAME" >/dev/null
    press_any_key
}

cmd_screenshot() {
    local png=${1:-$OUT/$VM_NAME-$(date +%Y%m%d-%H%M%S).png}
    vsh screenshot "$VM_NAME" "/tmp/$VM_NAME.ppm" >/dev/null
    scp -q "$VM_HOST:/tmp/$VM_NAME.ppm" "$BUILD/screen.ppm"
    magick "$BUILD/screen.ppm" "$png" 2>/dev/null || convert "$BUILD/screen.ppm" "$png"
    echo "$png"
}

cmd_ip() { guest_ip || die "no address yet"; }

cmd_wait_ready() {
    # Provisioning ends with C:\nailed\ready and a reboot; wait for that file
    # over ssh. Windows Setup + OOBE + setup.ps1 take 15-30 minutes.
    local timeout=${1:-3600} start=$(date +%s) ip="" ready=""
    log "waiting up to ${timeout}s for $VM_NAME to finish provisioning"
    while :; do
        ip=$(guest_ip 2>/dev/null) || ip=""
        if [ -n "$ip" ]; then
            ready=$(ssh "${GUEST_SSH_OPTS[@]}" "$VM_USER@$ip" 'Get-Content C:\nailed\ready' 2>/dev/null) || ready=""
            if [ -n "$ready" ]; then
                log "ready: $ready (ip $ip)"
                case "$ready" in *failed*) log "setup.ps1 reported failures; see: vm.sh run 'Get-Content C:\\nailed\\setup.log'";; esac
                return 0
            fi
        fi
        if [ $(( $(date +%s) - start )) -ge "$timeout" ]; then
            cmd_screenshot >/dev/null
            die "timed out; last screenshot in $OUT"
        fi
        printf '.' >&2; sleep 20
    done
}

cmd_finalize() {
    # Detach the install and unattend media so later boots skip the CD prompt.
    for iso in "$WIN_ISO" "$UNATTEND_ISO"; do
        host virt-xml --connect qemu:///system "$VM_NAME" --remove-device --disk "path=$VM_POOL_DIR/$iso" >/dev/null 2>&1 \
            && log "detached $iso (persistent config)" || log "$iso not attached"
    done
    log "takes effect at the next cold boot (vm.sh stop && vm.sh start)"
}

cmd_build() {
    log "building nailed.exe (GOOS=windows GOARCH=amd64 CGO_ENABLED=0)"
    ( cd "$MODULE_DIR" && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o "$BUILD/nailed.exe" ./cmd/nailed )
    ls -la "$BUILD/nailed.exe" >&2
}

cmd_deploy() {
    cmd_build
    guest_ssh 'New-Item -ItemType Directory -Force -Path C:\nailed\bin, C:\nailed\out | Out-Null'
    guest_scp "$BUILD/nailed.exe" "guest:C:/nailed/bin/nailed.exe"
    log "deployed: $(guest_ssh 'C:\nailed\bin\nailed.exe version')"
}

cmd_probe() {
    # Standalone PCP probe (pcpprobe/): what the provider really returns.
    log "building pcpprobe.exe"
    ( cd "$HERE/pcpprobe" && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o "$BUILD/pcpprobe.exe" . )
    guest_ssh 'New-Item -ItemType Directory -Force -Path C:\nailed\out | Out-Null'
    guest_scp "$BUILD/pcpprobe.exe" "guest:C:/nailed/out/pcpprobe.exe"
    guest_ssh 'C:\nailed\out\pcpprobe.exe' | tr -d '\r'
}

cmd_run()  { guest_ssh "$*"; }
cmd_ssh()  { local ip; ip=$(guest_ip) || die "guest IP unknown"; exec ssh "${GUEST_SSH_OPTS[@]}" -t "$VM_USER@$ip" "$@"; }
cmd_push() { guest_scp "$1" "guest:$2"; }
cmd_pull() { guest_scp "guest:$1" "$2"; }

cmd_status()  { vsh dominfo "$VM_NAME" | grep -E '^(Name|State|CPU\(s\)|Max memory)'; echo "ip: $(guest_ip 2>/dev/null || echo unknown)"; }
cmd_start()   { vsh start "$VM_NAME"; }
cmd_stop()    { vsh shutdown "$VM_NAME"; }
cmd_reset()   { vsh reset "$VM_NAME"; }
cmd_destroy() { vsh destroy "$VM_NAME"; }
cmd_console() {
    local disp; disp=$(vsh domdisplay "$VM_NAME")
    echo "ssh -N -L 5900:127.0.0.1:${disp##*:} $VM_HOST   # then: remote-viewer spice://127.0.0.1:5900"
    echo "RDP: xfreerdp /v:$(guest_ip 2>/dev/null || echo '<ip>') /u:$VM_USER /p:nailed   (through the host's LAN)"
}
cmd_nvram_qcow2() {
    # libvirt only takes internal snapshots of a pflash VM when the NVRAM is
    # qcow2; new VMs get that from create, older ones are converted here.
    [ "$(vsh domstate "$VM_NAME")" = "shut off" ] || die "$VM_NAME must be shut off (vm.sh stop)"
    local raw qcow
    raw=$(vsh dumpxml "$VM_NAME" --inactive | sed -n 's|.*<nvram[^>]*>\(.*\)</nvram>.*|\1|p')
    [ -n "$raw" ] || die "no <nvram> in the domain XML"
    case "$raw" in *.qcow2) log "nvram already qcow2: $raw"; return 0;; esac
    qcow=${raw%.fd}.qcow2
    ensure_vars_qcow2
    host sudo qemu-img convert -f raw -O qcow2 "$raw" "$qcow"
    vsh dumpxml "$VM_NAME" --inactive > "$BUILD/domain.xml"
    sed -i "s|<nvram template='[^']*' templateFormat='raw' format='raw'>$raw</nvram>|<nvram template='$OVMF_VARS_QCOW2' templateFormat='qcow2' format='qcow2'>$qcow</nvram>|" "$BUILD/domain.xml"
    grep -q "format='qcow2'>$qcow" "$BUILD/domain.xml" || die "could not rewrite <nvram> in $BUILD/domain.xml"
    scp -q "$BUILD/domain.xml" "$VM_HOST:/tmp/$VM_NAME.xml" && vsh define "/tmp/$VM_NAME.xml" >/dev/null
    log "nvram converted: $qcow"
}
cmd_snapshots() { vsh snapshot-list "$VM_NAME"; }
cmd_snapshot()  { vsh snapshot-create-as "$VM_NAME" "${1:?snapshot name}" --atomic; }
cmd_revert()    { vsh snapshot-revert "$VM_NAME" "${1:?snapshot name}" --running --force; }
cmd_nuke() {
    [ "${1:-}" = "--yes" ] || die "this deletes the VM, its disk, NVRAM and TPM state: vm.sh nuke --yes"
    vsh destroy "$VM_NAME" >/dev/null 2>&1 || true
    vsh undefine "$VM_NAME" --nvram --tpm
    host sudo rm -f "$VM_POOL_DIR/$VM_NAME.qcow2"   # ISOs and firmware stay
    log "$VM_NAME removed"
}

# ------------------------------------------------------------------ smoke
# The README's hardware checklist, phases 1-4, driven from here: nailed.exe
# does the TPM work in the guest, openssl on this side acts as the CA and
# verifies what comes back, certutil in the guest confirms the store link.
SMOKE_FAILED=0
check() {   # check "<what>" <shell test ...>
    local what=$1; shift
    if "$@"; then printf '  \033[32mPASS\033[0m %s\n' "$what" | tee -a "$SMOKE_LOG"
    else printf '  \033[31mFAIL\033[0m %s\n' "$what" | tee -a "$SMOKE_LOG"; SMOKE_FAILED=$((SMOKE_FAILED+1)); fi
}
info() { printf '  \033[33minfo\033[0m %s\n' "$*" | tee -a "$SMOKE_LOG"; }
# nailed_run NAME ARGS...: run nailed.exe in the guest, capture stdout+stderr
# into $SMOKE_DIR/NAME.out, return its exit status.
nailed_run() {
    local name=$1; shift
    local rc=0
    guest_ssh "C:\\nailed\\bin\\nailed.exe $*; exit \$LASTEXITCODE" > "$SMOKE_DIR/$name.out" 2>&1 || rc=$?
    printf '\n$ nailed %s  -> exit %d\n' "$*" "$rc" >> "$SMOKE_LOG"; cat "$SMOKE_DIR/$name.out" >> "$SMOKE_LOG"
    return $rc
}
ps_run() {   # ps_run NAME '<powershell>'
    local name=$1; shift; local rc=0
    guest_ssh "$*" > "$SMOKE_DIR/$name.out" 2>&1 || rc=$?
    printf '\n$ %s  -> exit %d\n' "$*" "$rc" >> "$SMOKE_LOG"; cat "$SMOKE_DIR/$name.out" >> "$SMOKE_LOG"
    return $rc
}
out_has() { grep -q -- "$2" "$SMOKE_DIR/$1.out"; }

sign_csr() {   # sign_csr CSR OUT DAYS
    openssl x509 -req -in "$1" -CA "$SMOKE_DIR/ca.pem" -CAkey "$SMOKE_DIR/ca.key" -CAcreateserial \
        -days "$3" -sha256 -out "$2" \
        -extfile <(printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n') \
        >/dev/null 2>&1
}

cmd_smoke() {
    SMOKE_DIR=$OUT/smoke-$(date +%Y%m%d-%H%M%S); mkdir -p "$SMOKE_DIR"; SMOKE_LOG=$SMOKE_DIR/smoke.log
    log "smoke run: $SMOKE_DIR"
    cmd_deploy
    ps_run env 'Write-Host ("os=" + (Get-CimInstance Win32_OperatingSystem).Version + " secureboot=" + (Confirm-SecureBootUEFI) + " tpm=" + (Get-Tpm).TpmReady + " spec=" + (Get-CimInstance -Namespace root\cimv2\security\microsofttpm -ClassName Win32_Tpm).SpecVersion)' || true
    info "guest: $(cat "$SMOKE_DIR/env.out" | tr -d '\r')"
    nailed_run clean delete-identity -force || true

    echo "-- 1. key generation" | tee -a "$SMOKE_LOG"
    check "generate-identity exits 0"                 nailed_run gen generate-identity
    check "status: identity present"                  eval 'nailed_run status1 status; out_has status1 "Identity:    present"'
    check "status: TPM-backed: yes (hardware)"        out_has status1 "TPM-backed:  yes (hardware)"
    check "status: P-256 public key printed"          out_has status1 "(P-256)"

    echo "-- 2. CSR" | tee -a "$SMOKE_LOG"
    check "generate-csr exits 0"                      nailed_run csr generate-csr nailed-smoke -o 'C:\nailed\out\req.csr'
    cmd_pull 'C:/nailed/out/req.csr' "$SMOKE_DIR/req.csr" 2>/dev/null || true
    check "CSR self-signature verifies (openssl)"     eval "openssl req -in '$SMOKE_DIR/req.csr' -noout -verify >/dev/null 2>&1"
    check "CSR requests TLS Web Client Authentication" eval "openssl req -in '$SMOKE_DIR/req.csr' -noout -text | grep -q 'TLS Web Client Authentication'"
    check "CSR key is P-256"                          eval "openssl req -in '$SMOKE_DIR/req.csr' -noout -text | grep -q 'prime256v1'"

    echo "-- 3. certificate import + store link" | tee -a "$SMOKE_LOG"
    openssl ecparam -genkey -name prime256v1 -noout -out "$SMOKE_DIR/ca.key" 2>/dev/null
    openssl req -x509 -new -key "$SMOKE_DIR/ca.key" -subj "/CN=nailed smoke CA" -days 30 -sha256 -out "$SMOKE_DIR/ca.pem" 2>/dev/null
    sign_csr "$SMOKE_DIR/req.csr" "$SMOKE_DIR/cert1.pem" 30
    cmd_push "$SMOKE_DIR/cert1.pem" 'C:/nailed/out/cert1.pem'
    check "import-certificate exits 0"                nailed_run imp1 import-certificate 'C:\nailed\out\cert1.pem'
    local thumb1; thumb1=$(openssl x509 -in "$SMOKE_DIR/cert1.pem" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
    check "import prints the SHA-1 thumbprint"        out_has imp1 "$thumb1"
    check "status: certificate present"               eval 'nailed_run status2 status; out_has status2 "Certificate: present"'
    check "status: thumbprint matches openssl"        out_has status2 "Thumbprint:  $thumb1"
    check "status: OpenVPN cryptoapicert line"        out_has status2 "cryptoapicert \"THUMB:$thumb1\""
    check "status: no key-mismatch warning"           eval '! out_has status2 "Key match:   NO"'
    check "certutil -store My <thumb> exits 0"        ps_run store1 "certutil -user -store My $thumb1; exit \$LASTEXITCODE"
    check "certutil: Provider = Microsoft Platform Crypto Provider" out_has store1 "Microsoft Platform Crypto Provider"
    check "certutil: Key Container = nailed-identity" out_has store1 "nailed-identity"
    check "certutil: private key signature test passed" out_has store1 "Signature test passed"
    check "certutil -repairstore My <thumb> exits 0 (CERT_KEY_PROV_INFO link)" ps_run repair1 "certutil -user -repairstore My $thumb1; exit \$LASTEXITCODE"
    check "thumbprint equals certutil Cert Hash(sha1)" eval "tr -d ' \r' < '$SMOKE_DIR/store1.out' | grep -qi 'CertHash(sha1):$thumb1'"

    echo "-- 4. wrong key rejected, same key retires the old certificate" | tee -a "$SMOKE_LOG"
    openssl ecparam -genkey -name prime256v1 -noout -out "$SMOKE_DIR/other.key" 2>/dev/null
    openssl req -new -key "$SMOKE_DIR/other.key" -subj "/CN=nailed-smoke-other" -out "$SMOKE_DIR/other.csr" 2>/dev/null
    sign_csr "$SMOKE_DIR/other.csr" "$SMOKE_DIR/other.pem" 30
    cmd_push "$SMOKE_DIR/other.pem" 'C:/nailed/out/other.pem'
    check "import of a certificate for another key fails" eval '! nailed_run impother import-certificate "C:\nailed\out\other.pem"'
    sign_csr "$SMOKE_DIR/req.csr" "$SMOKE_DIR/cert2.pem" 60
    cmd_push "$SMOKE_DIR/cert2.pem" 'C:/nailed/out/cert2.pem'
    local thumb2; thumb2=$(openssl x509 -in "$SMOKE_DIR/cert2.pem" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
    check "second certificate for the same key imports" nailed_run imp2 import-certificate 'C:\nailed\out\cert2.pem'
    check "status now shows the newer thumbprint"     eval 'nailed_run status3 status; out_has status3 "Thumbprint:  '"$thumb2"'"'
    ps_run store2 'certutil -user -store My' || true
    check "exactly one nailed-smoke certificate left in CurrentUser\\My" eval "[ \"\$(tr -d '\r' < '$SMOKE_DIR/store2.out' | grep -c 'CN=nailed-smoke\$')\" = 1 ]"
    check "export-certificate exits 0"                nailed_run exp export-certificate -o 'C:\nailed\out\export.pem'
    cmd_pull 'C:/nailed/out/export.pem' "$SMOKE_DIR/export.pem" 2>/dev/null || true
    check "exported certificate equals the imported one" eval "diff -q <(openssl x509 -in '$SMOKE_DIR/cert2.pem' -outform der | sha256sum) <(openssl x509 -in '$SMOKE_DIR/export.pem' -outform der | sha256sum) >/dev/null"

    echo "-- 5. autorenew task" | tee -a "$SMOKE_LOG"
    check "enable-autorenew exits 0"                  nailed_run aren enable-autorenew
    check "schtasks shows nailed\\renew"              ps_run task 'schtasks /Query /TN nailed\renew; exit $LASTEXITCODE'
    check "disable-autorenew exits 0"                 nailed_run dren disable-autorenew
    check "task gone"                                 eval '! ps_run task2 "schtasks /Query /TN nailed\\renew; exit \$LASTEXITCODE"'

    echo "-- 6. attestation (phase 4): claims parse, nonce comes back, AIK signatures verify" | tee -a "$SMOKE_LOG"
    local nonce; nonce=$(openssl rand -hex 32)
    check "authority claim (creates the AIK, dumps EK cert + identity binding)" nailed_run auth attest-claim -create-aik -type authority -o 'C:\nailed\out\auth.bin' -idbinding-out 'C:\nailed\out\bind.bin' -ek-cert-out 'C:\nailed\out\ek.der'
    for f in auth.bin bind.bin ek.der; do cmd_pull "C:/nailed/out/$f" "$SMOKE_DIR/$f" 2>/dev/null || true; done
    check "authority claim is a container around the identity binding" out_has auth "kind claim-container"
    check "identity binding: creation attest signed by the AIK"          eval 'out_has auth "creation: TPMS_ATTEST type 0x801a" && out_has auth "verifies under the AIK: true"'
    check "EK certificate (NV over TBS) parses as DER X.509"             eval "openssl x509 -inform der -in '$SMOKE_DIR/ek.der' -noout -subject >/dev/null 2>&1"
    info "EK cert: $(openssl x509 -inform der -in "$SMOKE_DIR/ek.der" -noout -subject -issuer 2>/dev/null | tr '\n' ' ')"
    check "subject claim (TPM2_Certify of the identity key by the AIK)"  nailed_run subj attest-claim -type subject -nonce "$nonce" -o 'C:\nailed\out\subj.bin'
    cmd_pull 'C:/nailed/out/subj.bin' "$SMOKE_DIR/subj.bin" 2>/dev/null || true
    check "subject claim: certInfo is a certify TPMS_ATTEST"              out_has subj "certInfo: TPMS_ATTEST type 0x8017"
    check "subject claim: extraData equals the nonce"                     eval 'grep -q "certInfo:.*matches nonce: true" "$SMOKE_DIR/subj.out"'
    check "subject claim: certified name is Name(pubArea)"                out_has subj "certified name matches: true"
    check "subject claim: pubArea is the identity container's key"        out_has subj "matches the nailed-identity container: true"
    check "subject claim: signature verifies under the AIK"               eval 'grep -q "sig:.*verifies under the AIK: true" "$SMOKE_DIR/subj.out"'
    sed -n '/^Claim:/,$p' "$SMOKE_DIR/subj.out" | tr -d '\r' | sed 's/^/       /' | tee -a "$SMOKE_LOG"
    check "platform claim (TPM2_Quote by the AIK)"                        nailed_run plat attest-claim -type platform -nonce "$nonce" -o 'C:\nailed\out\plat.bin'
    cmd_pull 'C:/nailed/out/plat.bin' "$SMOKE_DIR/plat.bin" 2>/dev/null || true
    check "platform claim: kind platform-claim"                           out_has plat "kind platform-claim"
    check "platform claim: quote TPMS_ATTEST with the nonce"              eval 'grep -q "quote: TPMS_ATTEST type 0x8018.*matches nonce: true" "$SMOKE_DIR/plat.out"'
    check "platform claim: pcrDigest matches the PCR values"              eval 'grep -q "pcrDigest.*matches: true" "$SMOKE_DIR/plat.out"'
    check "platform claim: signature verifies under the AIK"              eval 'grep -q "sig:.*verifies under the AIK: true" "$SMOKE_DIR/plat.out"'
    sed -n '/^Claim:/,$p' "$SMOKE_DIR/plat.out" | tr -d '\r' | sed 's/^/       /' | tee -a "$SMOKE_LOG"
    check "identity key refused as -aik (only identity keys can be authorities)" eval '! nailed_run badaik attest-claim -type subject -aik nailed-identity -o "C:\nailed\out\bad.bin"'
    info "badaik: $(tail -1 "$SMOKE_DIR/badaik.out" | tr -d '\r')"

    echo "-- 7. delete" | tee -a "$SMOKE_LOG"
    check "delete-identity exits 0"                   nailed_run del delete-identity
    check "status: identity none"                     eval 'nailed_run status4 status; out_has status4 "Identity:    none"'
    check "status: certificate none"                  out_has status4 "Certificate: none"
    ps_run store3 'certutil -user -store My' || true
    check "no nailed-smoke certificate left in the store" eval "! grep -q 'CN=nailed-smoke' '$SMOKE_DIR/store3.out'"
    ps_run recs 'if (Test-Path (Join-Path $env:LOCALAPPDATA nailed)) { (Get-ChildItem -Force (Join-Path $env:LOCALAPPDATA nailed) | Measure-Object).Count } else { 0 }' || true
    check "records directory removed or empty"        eval "[ \"\$(tr -d '\r\n ' < '$SMOKE_DIR/recs.out')\" = 0 ]"
    guest_ssh 'certutil -user -csp "Microsoft Platform Crypto Provider" -delkey nailed-aik' >/dev/null 2>&1 || true   # the AIK, best effort

    echo | tee -a "$SMOKE_LOG"
    if [ "$SMOKE_FAILED" -eq 0 ]; then log "smoke: all checks passed — $SMOKE_LOG"; else log "smoke: $SMOKE_FAILED check(s) failed — $SMOKE_LOG"; exit 1; fi
}

# ----------------------------------------------------------------- dispatch
sub=${1:-help}; shift || true
case "$sub" in
    unattend-iso|create|boot-cd|screenshot|ip|wait-ready|finalize|build|deploy|run|ssh|push|pull|status|start|stop|reset|destroy|console|nvram-qcow2|snapshots|snapshot|revert|nuke|smoke|probe)
        "cmd_${sub//-/_}" "$@" ;;
    help|-h|--help) sed -n '2,/^set -euo/p' "$0" | sed 's/^# \{0,1\}//' | sed '$d' ;;
    *) die "unknown subcommand: $sub (vm.sh help)" ;;
esac
