# Using and verifying proxytun on CentOS 7

[简体中文](CENTOS7.md) · **English**

CentOS 7's kernel supports user namespaces; they are just off by default (`user.max_user_namespaces=0`). Once the administrator has turned them on, proxytun
runs as an ordinary user as on recent distributions, **without sudo**. The commands below all have `--no-sudo`: without usable user namespaces they fail, and never call sudo.

The end-to-end tests all pass on recent kernels. What they cannot cover and only a real machine can confirm:

| Item | Why the development machine cannot test it |
|---|---|
| On the 3.10 kernel: an ordinary user creating user / network / mount namespaces and TUN, configuring addresses and routes via ioctl, `/proc` fields | The development machine has a 6.18 kernel, which containers share |
| Under SELinux enforcing: bind-mounting `resolv.conf`, TUN device access | The development machine has no SELinux |

Run the steps below in order and send back the output of each step. Replace `HOST:PORT` with your proxy.

## 0. Turn user namespaces on (once, by the administrator)

This needs a kernel from 7.4 or later (`uname -r` says `3.10.0-693` or higher). On 7.3 and earlier ordinary users cannot create mount namespaces even with boot parameters: `yum update kernel` and reboot first.

```bash
# As root
echo 'user.max_user_namespaces = 15000' > /etc/sysctl.d/99-userns.conf
sysctl --system
```

- No kernel boot parameter is needed. It stays in effect after a reboot; check with `sysctl user.max_user_namespaces`.
- Security: every local user can then create user namespaces and reach more kernel code, which past vulnerabilities used to gain root; that is why Red Hat has it off.
  Keep the kernel updated, and think twice on a machine shared with users you do not trust.
- To undo: delete the file and run `sysctl -w user.max_user_namespaces=0`.

## 1. Preparation and environment

```bash
# On the development machine: build the static binary and copy it to el7
./scripts/build-static.sh
scp dist/proxytun-x86_64-linux-musl el7:proxytun
# On el7: no root needed, any directory will do
mkdir -p ~/bin && mv ~/proxytun ~/bin/ && chmod 755 ~/bin/proxytun && export PATH=~/bin:$PATH
uname -r; cat /etc/centos-release
sysctl user.max_user_namespaces user.max_net_namespaces user.max_mnt_namespaces   # expect all above 0
ls -l /dev/net/tun; getenforce
```

## 2. Self-check

```bash
proxytun --doctor --no-sudo --proxy socks5://HOST:PORT
```

Expected: the `namespace` line says `rootless: user namespace + network namespace + TUN work`; proxy connectivity OK.

## 3. Basic proxying

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- curl -sI https://example.com
```

Expected:
- No password prompt, and no `user namespaces are not usable here`;
- curl returns `HTTP/... 200`;
- the log has `conn{id=1 target=Domain("example.com", 443)}`: the proxy receives the domain name.

## 4. The program's identity and the network it sees

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- sh -c 'id; grep -E "^Cap(Prm|Eff)" /proc/self/status; cat /etc/resolv.conf; getent hosts example.com; ip -br addr; ip route'
proxytun --no-sudo --proxy socks5://HOST:PORT -- sudo -n true; echo "exit=$?"
```

Expected:
- `id` shows your own uid and gid (not root); supplementary groups show as `nfsnobody` / 65534, as they are not mapped, but still grant access;
- `CapPrm` / `CapEff` are all 0;
- `nameserver 198.19.255.53`; `example.com` resolves to `198.18.x.x`;
- only `lo` and `tun0` (`198.19.255.1/24`), with the default route via `tun0`;
- the last command, sudo, fails with a non-zero status: setuid programs inside cannot gain privileges.

## 5. No root processes while running

In one terminal:

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- sleep 60
```

In another terminal:

```bash
pstree -pu $(pgrep -f 'proxytun --no-sudo' | head -1)
ps -o user,pid,ppid,pgid,sid,cmd --ppid $(pgrep -f 'proxytun --no-sudo' | head -1)
```

Expected: the process tree has only your user; the parent of `sleep` is proxytun, and its process group (PGID) is the same as proxytun's; a `port-agent` (the port agent) in a session of its own is expected too.

## 6. Debugging tools

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- strace -f -e trace=connect curl -s -o /dev/null https://example.com
proxytun --no-sudo --proxy socks5://HOST:PORT -- gdb -batch -nx -ex 'break connect' -ex run -ex 'bt 1' -ex delete -ex continue \
    --args curl -s -o /dev/null -w '%{http_code}\n' https://example.com
```

Expected: strace prints `connect(... 198.18.x.x ...)` and curl succeeds; gdb stops at `connect` and prints `200` after continuing.

## 7. Signals

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- sleep 100      # press Ctrl+C
echo "exit=$?"                                           # expect 130, exits immediately
proxytun --no-sudo --proxy socks5://HOST:PORT -- sleep 100 &
sleep 3; kill %1; wait %1; echo "exit=$?"                # expect 143 (sleep killed by SIGTERM)
```

## 8. Nothing left behind after exit

```bash
ip -br link | grep -c tun0         # expect 0: no TUN on the host
grep nameserver /etc/resolv.conf   # expect the same as before the run
ls -ld /tmp/proxytun-* 2>/dev/null # expect no output
```

## Known limitation

The 3.10 kernel gives a new network namespace a `somaxconn` of 128, which cannot be raised from a user namespace (sudo mode can): when the program opens more than some 128 connections
at one instant, the rest may wait about a second for a SYN retransmit; they do not fail. Ordinary use does not get there.

## If something goes wrong

- `cannot create a user namespace`: with `ENOSPC` or `EINVAL`, step 0 most likely has not taken effect or the kernel is older than 7.4; with `EPERM`, it may be a confined SELinux user,
  a container's seccomp profile, or too old a kernel;
- rerun that step with `-vv --log-file ~/proxytun.log` and send back the log;
- if SELinux is Enforcing, run `ausearch -m avc -ts recent` as root and send back the output;
- without `--no-sudo`, proxytun falls back to sudo mode when user namespaces are unusable; see [ARCHITECTURE section 5](architecture/privilege_en.md).
