# Changelog

Changes in each proxytun release, newest first. Each version has a `## vX.Y.Z`
section, with `### 🐞 Fixes`, `### ✨ New features` and `### 🚀 Improvements` as
needed; changes for the next release go under its version heading as they are
made. The release workflow publishes the section of the version being released
as its GitHub release notes, followed by the downloads, so every release needs
one here.

## v0.2.0

Loopback ports are now forwarded while the program runs, not only at startup, and in
both directions if you ask for it.

### 🐞 Fixes

- What the program sent just before it ended is delivered before proxytun exits, for 2
  seconds at most; a connection cut off then ends in a reset, not in a clean end.
- Bursts of several hundred connections opened or closed at once no longer lose packets,
  which delayed new connections by a second and could leave closed ones hanging.
- `kill <proxytun>` reaches the program even when no more processes or threads can be
  created for the user (`ulimit -u`).
- In a pid namespace with the outer one's `/proc` (`unshare --pid` without
  `--mount-proc`), Ctrl+C no longer reaches the program twice; sudo mode refuses to run
  there, as it cannot check its caller.

### ✨ New features

- **Host to program**: host ports opened after startup are reachable from the program
  too, by default within about 2 seconds, and closed ones go away; no restart needed.
- **Program to host**, off by default: `program_ports_forward = true` opens the TCP ports
  the program listens on on the host's loopback (login callbacks, dev servers), never on
  an outward address. Every user of the host can then connect to them. Leave out single
  ports with `program_ports_exclude`; `--no-program-ports` turns it off for one run.
- `ports_scan_interval_ms` (default 2000) sets how often to check for ports opened and
  closed, in both directions; 1000 suits login callbacks and the like.

### 🚀 Improvements

- CentOS 7 without sudo: the docs now show how the administrator turns user namespaces
  on, once, with one sysctl (kernel from 7.4). sudo mode stays as the fallback, and
  `--no-sudo` rules it out. See `docs/CENTOS7_en.md`.
- `--doctor` no longer suggests a boot parameter on CentOS 7 kernels before 7.4, where it
  does not help: they need an update.

### ⚠️ Known limitations

- Checking for ports costs some CPU even when idle: about 0.4% of one core with the
  defaults, 0.8% at 1000 ms. None with both directions off: set
  `host_ports_forward = false` and leave `program_ports_forward` off.
- In sudo mode, host ports below 1024 are forwarded only if they were listening at
  startup.
- Not yet verified on a real CentOS 7 machine.

## v0.1.0

First release.

### ✨ New features

- Runs a program and its whole process tree (children, `env -i` execs, statically
  linked programs) through a SOCKS5 or HTTP CONNECT proxy, inside a private network
  namespace whose only exit is a TUN device held by proxytun.
- Domain names reach the proxy: a fake-ip DNS takes over every query, and for literal
  IPs the domain is recovered from the TLS SNI or HTTP Host of the first packet.
- No ptrace: strace, gdb and ltrace work alongside, inside or from outside.
- No root needed: unprivileged user namespaces when available, otherwise (CentOS 7)
  a short-lived privileged helper started through `sudo`; the program always runs
  as you, and no root process remains.
- Rules (`domain-suffix`, `domain-keyword`, `domain`, `ip-cidr`, `final`; actions
  `proxy`, `direct`, `block`), proxy groups with 6 balancing strategies, active
  health checks and failover; never a silent direct connection.
- Loopback services listening on the host at startup are reachable from the program.
- Exit status, Ctrl+C, `kill` and ignored signals behave as if the program ran directly.
- `--doctor` self-check, `SIGHUP` hot reload, `SIGUSR1` stats, log levels and a log
  file, `--proxy` / `PROXYTUN_PROXY` override.
- A static musl build for x86-64 Linux that runs on any glibc, CentOS 7 included.
- Documentation in Chinese (default) and English.

### ⚠️ Known limitations

- Only TCP is proxied; no IPv6; x86-64 Linux only.
- Not yet verified on a real CentOS 7 machine (sudo mode is tested in a simulation);
  see `docs/CENTOS7_en.md`.
