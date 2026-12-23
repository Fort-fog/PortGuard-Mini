# Optional host ingress guard (Linux desktop)

Independent nftables layer, based on the operator-tested desktop policy. Not installed by the normal PortGuard installer or audit. No Go changes.

**Do not enable on a remote-only server:** new SSH, HTTP and other inbound TCP/UDP connections will be blocked. Use a local console. Existing connections, loopback, ICMP and DHCP client traffic are allowed. Forwarded/container traffic is outside scope. Other firewall managers can still affect the effective policy.

## Install explicitly from a local console

Review the complete script below. It refuses existing configuration or a live table of the same name. It does not flush other tables. Requires nftables and systemd.

```sh
sudo sh <<'INSTALL'
set -eu
NFT=$(command -v nft)
CONF=/etc/portguard-host-ingress.nft
UNIT=/etc/systemd/system/portguard-host-ingress.service
for F in "$CONF" "$UNIT"; do
    if [ -e "$F" ] || [ -L "$F" ]; then
        echo "Refusing overwrite: $F" >&2
        exit 1
    fi
done
if "$NFT" list table inet portguard_host_ingress >/dev/null 2>&1; then
    echo 'Existing table; refusing overwrite' >&2
    exit 1
fi
umask 077
cat > "$CONF" <<'RULES'
add table inet portguard_host_ingress
delete table inet portguard_host_ingress
table inet portguard_host_ingress {
    chain input {
        type filter hook input priority -10; policy accept;
        iifname "lo" accept
        ct state established,related accept
        ip protocol icmp accept
        meta l4proto ipv6-icmp accept
        udp sport 67 udp dport 68 accept
        udp sport 547 udp dport 546 accept
        meta l4proto { tcp, udp } counter drop
    }
}
RULES
"$NFT" -c -f "$CONF"
cat > "$UNIT" <<EOF
[Unit]
Description=PortGuard optional host ingress protection
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=oneshot
ExecStart=$NFT -f $CONF
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$UNIT"
systemd-analyze verify "$UNIT"
systemctl daemon-reload
systemctl enable --now portguard-host-ingress.service
systemctl is-enabled portguard-host-ingress.service
systemctl is-active portguard-host-ingress.service
"$NFT" list table inet portguard_host_ingress
INSTALL
```

If installation fails, inspect the error and use the removal procedure below before retrying. Do not install alongside an equivalent existing ingress guard merely to duplicate rules.

## Remove explicitly from local console

```sh
sudo systemctl disable --now portguard-host-ingress.service
sudo nft delete table inet portguard_host_ingress
sudo rm -f /etc/portguard-host-ingress.nft /etc/systemd/system/portguard-host-ingress.service
sudo systemctl daemon-reload
```

Stopping the service alone does not remove kernel rules. Verify the table after firewall reloads and reboot. No automatic repair or watchdog is installed.

## Evidence and limitations

The original policy under a different table/service name was accepted on Ubuntu: nft syntax check, enabled/active systemd service, 24 dropped packets (2592 bytes), outbound HTTPS and local model API working. The generalized installer above has not been executed on a target host; reboot and independent TCP/UDP acceptance tests for this variant remain pending. No claim of full network isolation, prevention of socket binding, or protection against privileged modification.
