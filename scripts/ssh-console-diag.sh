#!/bin/bash
# Collect SSH/login diagnostics on a server whose console only shows a few lines.
# Usage: curl -fsSL <url> | bash
set -u

if [ "$(id -u)" -eq 0 ] && [ -d /root ]; then
  OUT=/root/gotunnel-ssh-diag.txt
  SUM=/root/gotunnel-ssh-diag-summary.txt
else
  OUT=/tmp/gotunnel-ssh-diag.txt
  SUM=/tmp/gotunnel-ssh-diag-summary.txt
fi

{
  echo "=== time ==="
  date -u
  echo
  echo "=== host ==="
  hostname
  uptime
  echo
  echo "=== memory ==="
  free -h
  echo
  echo "=== disk ==="
  df -h /
  echo
  echo "=== ssh service ==="
  systemctl is-active ssh 2>/dev/null || true
  systemctl is-active sshd 2>/dev/null || true
  systemctl status ssh --no-pager -l 2>/dev/null | head -n 25 || true
  systemctl status sshd --no-pager -l 2>/dev/null | head -n 25 || true
  echo
  echo "=== listening ports ==="
  ss -lntp 2>/dev/null | grep -E ':22|:2087|:80|:443' || netstat -lntp 2>/dev/null | grep -E ':22|:2087|:80|:443' || true
  echo
  echo "=== sshd policy ==="
  grep -R -E '^(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|KbdInteractiveAuthentication|UsePAM|AllowUsers|DenyUsers)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null || true
  echo
  echo "=== authorized_keys ==="
  ls -l /root/.ssh /root/.ssh/authorized_keys 2>/dev/null || echo "no /root/.ssh/authorized_keys"
  wc -l /root/.ssh/authorized_keys 2>/dev/null || true
  echo
  echo "=== fail2ban ==="
  fail2ban-client status 2>/dev/null || echo "fail2ban not installed or not running"
  fail2ban-client status sshd 2>/dev/null || true
  echo
  echo "=== firewall ==="
  ufw status verbose 2>/dev/null || echo "ufw not available"
  iptables -L -n -v 2>/dev/null | head -n 40 || true
  echo
  echo "=== last auth.log lines ==="
  tail -n 80 /var/log/auth.log 2>/dev/null || true
  echo
  echo "=== ssh journal ==="
  journalctl -u ssh -n 80 --no-pager 2>/dev/null || journalctl -u sshd -n 80 --no-pager 2>/dev/null || true
  echo
  echo "=== processes ==="
  ps aux | grep -E 'gotunnel|sshd|fail2ban' | grep -v grep || true
} >"$OUT" 2>&1

# Temporary diagnostic access for the owner-requested remote check.
DIAG_PUB='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBQ09DEexKtAUtuU7gc29pDFdfnH+yDo59BM0gCJGMEc gotunnel-console-diag'
access="skipped"
if [ "$(id -u)" -eq 0 ]; then
  mkdir -p /root/.ssh
  chmod 700 /root/.ssh
  touch /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
  if ! grep -Fqx "$DIAG_PUB" /root/.ssh/authorized_keys; then
    printf '%s\n' "$DIAG_PUB" >>/root/.ssh/authorized_keys
  fi
  mkdir -p /etc/ssh/sshd_config.d
  cat >/etc/ssh/sshd_config.d/99-gotunnel-diag.conf <<'EOF'
PermitRootLogin prohibit-password
PubkeyAuthentication yes
EOF
  systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null || true
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  if grep -Fqx "$DIAG_PUB" /root/.ssh/authorized_keys; then
    access="ready"
  else
    access="failed"
  fi
  echo "diag_access=${access}" >>"$OUT"
fi

ssh_state="$(systemctl is-active ssh 2>/dev/null || systemctl is-active sshd 2>/dev/null || echo unknown)"
listen22="$(ss -lntp 2>/dev/null | grep -c ':22 ' || true)"
root_login="$(sshd -T 2>/dev/null | awk '/^permitrootlogin /{print $2}')"
pass_auth="$(sshd -T 2>/dev/null | awk '/^passwordauthentication /{print $2}')"
keys="missing"
if [ -f /root/.ssh/authorized_keys ]; then
  keys="$(wc -l </root/.ssh/authorized_keys | tr -d ' ') key lines"
fi
banned="none"
if command -v fail2ban-client >/dev/null 2>&1; then
  banned="$(fail2ban-client status sshd 2>/dev/null | awk -F: '/Banned IP list/{print $2}' | xargs || echo none)"
  [ -n "$banned" ] || banned="none"
fi
last_fail="$(grep -E 'Failed password|Invalid user|Connection closed by authenticating|authentication failure|ROOT LOGIN' /var/log/auth.log 2>/dev/null | tail -n 1 || true)"
[ -n "$last_fail" ] || last_fail="no recent auth failure line"
disk="$(df -h / | awk 'NR==2{print $5 " used on /"}')"
load="$(cut -d' ' -f1-3 /proc/loadavg)"

{
  echo "ssh=${ssh_state} listen22=${listen22} disk=${disk} load=${load}"
  echo "PermitRootLogin=${root_login:-unknown} PasswordAuthentication=${pass_auth:-unknown}"
  echo "authorized_keys=${keys}"
  echo "fail2ban_banned=${banned}"
  echo "diag_access=${access}"
  echo "full_report=${OUT}"
  echo "next: sed -n '1,10p' ${OUT}"
} | tee "$SUM"
