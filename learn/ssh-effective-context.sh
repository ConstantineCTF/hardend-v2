#!/bin/sh
# Run only in an authorized disposable Linux lab.
# Exercises OpenSSH's parser; it does not start/reload sshd or audit the host.
set -eu
umask 077
SSHD=${SSHD:-/usr/sbin/sshd}
command -v ssh-keygen >/dev/null
test -x "$SSHD"
fixture=$(mktemp -d)
cleanup() {
    rm -f -- "$fixture/sshd_config" "$fixture/early.conf" "$fixture/hostkey" "$fixture/hostkey.pub"
    rmdir -- "$fixture"
}
trap cleanup EXIT HUP INT TERM
ssh-keygen -q -t ed25519 -N '' -f "$fixture/hostkey"
printf '%s\n' 'PasswordAuthentication yes' > "$fixture/early.conf"
cat > "$fixture/sshd_config" <<EOF
Include $fixture/early.conf
PasswordAuthentication no
UsePAM no
UseDNS no
HostKey $fixture/hostkey
Match User fixture
    PasswordAuthentication no
EOF
global=$("$SSHD" -T -f "$fixture/sshd_config" | awk '$1 == "passwordauthentication" { print $2 }')
matched=$("$SSHD" -T -f "$fixture/sshd_config" -C user=fixture,host=fixture.invalid,addr=192.0.2.10 | awk '$1 == "passwordauthentication" { print $2 }')
other=$("$SSHD" -T -f "$fixture/sshd_config" -C user=other,host=fixture.invalid,addr=192.0.2.10 | awk '$1 == "passwordauthentication" { print $2 }')
test "$global" = yes
test "$matched" = no
test "$other" = yes
printf '%s\n' 'SYNTHETIC CONFIGURATION / REAL OPENSSH PARSER OUTPUT'
printf 'main_file_passwordauthentication=no\neffective_global=%s\neffective_fixture_user=%s\neffective_other_user=%s\n' "$global" "$matched" "$other"
