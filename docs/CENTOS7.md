# 在 CentOS 7 上使用并验证 proxytun

**简体中文** · [English](CENTOS7_en.md)

CentOS 7 的内核支持 user namespace,只是默认关着(`user.max_user_namespaces=0`)。管理员打开一次之后,proxytun 与在新发行版上一样，
以普通用户直接运行，**不需要 sudo**。下面的命令都带 `--no-sudo`:user namespace 不可用时直接报错，绝不会去调 sudo。

端到端测试在新内核上全部通过;测试覆盖不到、只能在真机上确认的是:

| 项目 | 为什么在开发机上测不了 |
|---|---|
| 3.10 内核上普通用户建 user / 网络 / 挂载命名空间、TUN、ioctl 配地址与路由、`/proc` 字段 | 开发机是 6.18 内核，容器也共用它 |
| SELinux enforcing 下 bind-mount `resolv.conf`、TUN 设备访问 | 开发机没有 SELinux |

请按下面的顺序执行，把每一步的输出发回来。`HOST:PORT` 换成你的代理。

## 0. 打开 user namespace(管理员做一次)

需要 7.4 或更新的内核(`uname -r` 为 `3.10.0-693` 或更大);7.3 及更早的即使加启动参数,普通用户也建不了挂载命名空间，请先 `yum update kernel` 并重启。

```bash
# 以 root 执行
echo 'user.max_user_namespaces = 15000' > /etc/sysctl.d/99-userns.conf
sysctl --system
```

- 不需要改内核启动参数;重启后仍有效，可用 `sysctl user.max_user_namespaces` 确认。
- 安全影响：所有本机用户都能建 user namespace,可以触到更多内核代码，历史上有过借此提权的漏洞，这是红帽默认关闭的原因。
  请让内核保持更新;多人共用、不信任本机用户的机器请先评估。
- 撤销：删掉这个文件，再执行 `sysctl -w user.max_user_namespaces=0`。

## 1. 准备与环境信息

```bash
# 开发机上构建静态版本，拷到 el7
./scripts/build-static.sh
scp dist/proxytun-x86_64-linux-musl el7:proxytun
# el7 上：不需要 root,放在哪个目录都行
mkdir -p ~/bin && mv ~/proxytun ~/bin/ && chmod 755 ~/bin/proxytun && export PATH=~/bin:$PATH
uname -r; cat /etc/centos-release
sysctl user.max_user_namespaces user.max_net_namespaces user.max_mnt_namespaces   # 预期都大于 0
ls -l /dev/net/tun; getenforce
```

## 2. 自检

```bash
proxytun --doctor --no-sudo --proxy socks5://HOST:PORT
```

预期:`namespace` 一行是 `rootless: user namespace + network namespace + TUN work`;代理连通性 OK。

## 3. 基本代理

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- curl -sI https://example.com
```

预期:
- 不要密码，也没有 `user namespaces are not usable here`;
- curl 返回 `HTTP/... 200`;
- 日志里有 `conn{id=1 target=Domain("example.com", 443)}`:代理收到的是域名。

## 4. 程序的身份与看到的网络

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- sh -c 'id; grep -E "^Cap(Prm|Eff)" /proc/self/status; cat /etc/resolv.conf; getent hosts example.com; ip -br addr; ip route'
proxytun --no-sudo --proxy socks5://HOST:PORT -- sudo -n true; echo "exit=$?"
```

预期:
- `id` 是你自己的 uid 和 gid(不是 root);附加组显示为 `nfsnobody` / 65534,只是没有映射，访问权限仍然有效;
- `CapPrm` / `CapEff` 全为 0;
- `nameserver 198.19.255.53`;`example.com` 解析为 `198.18.x.x`;
- 只有 `lo` 和 `tun0`(`198.19.255.1/24`),默认路由走 `tun0`;
- 最后的 sudo 报错，退出码非 0:程序里的 setuid 程序不能提权。

## 5. 运行期间没有 root 进程

一个终端:

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- sleep 60
```

另一个终端:

```bash
pstree -pu $(pgrep -f 'proxytun --no-sudo' | head -1)
ps -o user,pid,ppid,pgid,sid,cmd --ppid $(pgrep -f 'proxytun --no-sudo' | head -1)
```

预期：进程树里只有你的用户;`sleep` 的父进程是 proxytun,进程组(PGID)与 proxytun 相同;另有一个自成会话的 `port-agent`(端口代理),属正常。

## 6. 调试工具

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- strace -f -e trace=connect curl -s -o /dev/null https://example.com
proxytun --no-sudo --proxy socks5://HOST:PORT -- gdb -batch -nx -ex 'break connect' -ex run -ex 'bt 1' -ex delete -ex continue \
    --args curl -s -o /dev/null -w '%{http_code}\n' https://example.com
```

预期:strace 打出 `connect(... 198.18.x.x ...)` 且 curl 成功;gdb 停在 `connect`,继续后打印 `200`。

## 7. 信号

```bash
proxytun --no-sudo --proxy socks5://HOST:PORT -- sleep 100      # 按 Ctrl+C
echo "exit=$?"                                           # 预期 130,立即退出
proxytun --no-sudo --proxy socks5://HOST:PORT -- sleep 100 &
sleep 3; kill %1; wait %1; echo "exit=$?"                # 预期 143(sleep 被 SIGTERM 终止)
```

## 8. 退出后没有残留

```bash
ip -br link | grep -c tun0         # 预期 0:主机上没有 TUN
grep nameserver /etc/resolv.conf   # 预期与运行前相同
ls -ld /tmp/proxytun-* 2>/dev/null # 预期没有输出
```

## 已知限制

3.10 内核给新网络命名空间的 `somaxconn` 是 128,而 user namespace 里无权调大(sudo 模式可以):程序在一瞬间新建的连接超过约 128 条时，
多出的可能要等 1 秒左右的 SYN 重传，不会失败。一般使用碰不到。

## 出问题时

- `cannot create a user namespace`:`ENOSPC` 或 `EINVAL` 多半是第 0 步没有生效，或内核早于 7.4;`EPERM` 可能是 SELinux 受限用户、
  容器的 seccomp 限制，或内核太旧;
- 加 `-vv --log-file ~/proxytun.log` 重跑那一步，发回日志;
- SELinux 为 Enforcing 时，以 root 执行 `ausearch -m avc -ts recent`,发回输出;
- 不带 `--no-sudo` 时,user namespace 不可用会回退到 sudo 模式，见 [ARCHITECTURE 第 5 节](architecture/privilege.md)。
