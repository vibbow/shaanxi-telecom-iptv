# 部署指南

整体结构：RouterOS 拨号 IPTV 专网并代理组播 → Ubuntu 主机上的 `rtp2httpd` 把组播/回看转成 HTTP → 局域网播放器订阅 M3U。

下文约定（请换成你自己的）：

| 占位 | 含义 | 示例 |
|---|---|---|
| `<HOST_IP>` | Ubuntu 主机 IP | `192.168.1.10` |
| `<HOST_NIC>` | Ubuntu 主机网卡名 | `eth0` |
| `<USER_ID>` / `<STBID>` | 电信 IPTV 业务账号 / 机顶盒 ID | 运营商提供 |
| `<MAC>` | 机顶盒 MAC（STBID 末 12 位，每 2 位加冒号） | `AA:BB:CC:DD:EE:FF` |

---

## 1. RouterOS

Ubuntu 主机必须与 RouterOS 的 `bridge` 在同一二层网段，才能直接收到 `igmp-proxy` 下发的组播。

### 1.1 IPTV 拨号

IPTV 走 VLAN 43，用机顶盒 MAC 通过 PPPoE 拨号（PPPoE 账号为 `<USER_ID>@iptv.ct.sn`，密码由运营商提供，在 RouterOS 里补上 `password=`）：

```routeros
/interface vlan add interface=ether1 name=vlan43-iptv vlan-id=43
/interface macvlan add interface=vlan43-iptv mac-address=<MAC> mode=private name=iptv-macvlan
/interface pppoe-client add disabled=no interface=iptv-macvlan name=pppoe-iptv user=<USER_ID>@iptv.ct.sn password=<PPPOE_PASSWORD>
```

### 1.2 路由与 IGMP 代理

```routeros
/ip route add dst-address=10.221.0.0/16 gateway=pppoe-iptv comment="iptv: internal"
/ip route add dst-address=113.136.0.0/16 gateway=pppoe-iptv comment="iptv: epg/rtsp/cdn"
/ip route add dst-address=218.30.19.50/32 gateway=pppoe-iptv comment="iptv: dns"

/routing igmp-proxy interface add alternative-subnets=0.0.0.0/0 interface=pppoe-iptv upstream=yes
/routing igmp-proxy interface add interface=bridge
```

### 1.3 DNS 转发

`sx-iptv.com` 的解析必须走电信 IPTV 专网 DNS：

```routeros
/ip dns static add name=sx-iptv.com type=FWD forward-to=218.30.19.50 match-subdomain=yes comment="iptv: forward to IPTV DNS"
```

Ubuntu 主机需以 RouterOS 作为 DNS 服务器。验证：`getent hosts zteepg.sx-iptv.com` 应返回 `113.136.x.x`。

### 1.4 防火墙

BRAS 对单个会话限制 4 个组播组，所以要在 raw 表里只放行 IPTV 组播段的 IGMP，其余丢弃，避免局域网里其他设备把名额占满。

```routeros
/ip firewall raw
add chain=prerouting in-interface-list=lan protocol=igmp dst-address=239.109.0.0/16 action=accept comment="iptv: allow lan igmp 239.109/16"
add chain=prerouting in-interface-list=lan protocol=igmp dst-address=239.110.0.0/16 action=accept comment="iptv: allow lan igmp 239.110/16"
add chain=prerouting in-interface-list=lan protocol=igmp dst-address=224.0.0.2 action=accept comment="iptv: allow lan igmpv2 leave"
add chain=prerouting in-interface-list=lan protocol=igmp action=drop comment="iptv: drop other lan igmp"

/ip firewall filter
add chain=input protocol=igmp in-interface=pppoe-iptv action=accept comment="iptv: igmp from upstream"
add chain=forward dst-address=239.0.0.0/8 in-interface=pppoe-iptv action=accept comment="iptv: multicast from upstream"
add chain=forward protocol=igmp action=accept comment="iptv: igmp forward"

/ip firewall mangle
add chain=prerouting in-interface=pppoe-iptv dst-address=239.0.0.0/8 action=change-ttl new-ttl=set:64 passthrough=yes comment="iptv: multicast ttl"

# FCC 快速切台：单播回包转发给 rtp2httpd 主机
/ip firewall nat
add chain=dstnat in-interface=pppoe-iptv protocol=udp dst-port=40000-40100 action=dst-nat to-addresses=<HOST_IP> comment="iptv: FCC to rtp2httpd"
```

> `lan` 为你的 LAN 接口列表；如有其他需要看 IPTV 的接口（如访客 VLAN），再为它们各加一条 `igmp-proxy interface`。

---

## 2. Ubuntu

### 2.1 准备

```bash
apt update && apt install -y python3 python3-pip curl
pip3 install --break-system-packages requests cryptography    # 需要 Python ≥ 3.11

useradd -r -s /usr/sbin/nologin rtp2httpd 2>/dev/null || true
install -d -m 750 -o root -g rtp2httpd /etc/rtp2httpd
install -d -m 750 -o rtp2httpd -g rtp2httpd /var/lib/rtp2httpd
install -m 640 -o rtp2httpd -g rtp2httpd /dev/null /var/log/rtp2httpd-access.log
```

下载二进制放到 `/usr/local/bin/`（`chmod 755`）：

- [rtp2httpd](https://github.com/stackia/rtp2httpd)（静态版）
- [miniserve](https://github.com/svenstaro/miniserve)（用于提供台标，musl 静态版）

### 2.2 安装文件

在仓库根目录执行：

```bash
install -m 755 scripts/iptv-epg-refresh.py /usr/local/bin/
install -m 644 config/rtp2httpd.conf /etc/rtp2httpd/
install -m 644 config/systemd/* /etc/systemd/system/
install -o root -g root -m 600 config/iptv-epg.example.toml /etc/rtp2httpd/iptv-epg.toml
```

### 2.3 修改配置

**`/etc/rtp2httpd/iptv-epg.toml`**：填入 EPG 账号（含明文密码，保持 `root:root` `600`）。

```toml
[account]
user_id = "<USER_ID>"
password = "<EPG_PASSWORD>"
stbid = "<STBID>"

[output]
dir = "/etc/rtp2httpd"

[logo]
http_base = "http://<HOST_IP>:5141"    # 播放器能访问到的台标地址
```

**`/etc/rtp2httpd/rtp2httpd.conf`**：把 `upstream-interface` 改成 `<HOST_NIC>`。
`maxclients = 4` 对应 BRAS 的 4 个组播组上限，同时播放的连接数超出会返回 503（回看也占名额）。

### 2.4 启动

```bash
systemctl daemon-reload
systemctl enable --now rtp2httpd
python3 /usr/local/bin/iptv-epg-refresh.py refresh      # 首次运行：登录 EPG、生成 M3U/EPG、下载台标
systemctl enable --now tv-logo-server iptv-epg-refresh.timer   # 台标服务(5141) + 每 6 小时自动刷新
```

### 2.5 验证

```bash
curl -s  http://127.0.0.1:5140/playlist.m3u | head -4    # 有频道列表
curl -sI http://127.0.0.1:5140/epg.xml                   # 200
curl -sI http://127.0.0.1:5141/CCTV1.png                 # 200
```

---

## 3. 使用

- 播放列表：`http://<HOST_IP>:5140/playlist.m3u`，节目单：`http://<HOST_IP>:5140/epg.xml`，网页播放器：`http://<HOST_IP>:5140/player`
- **TiviMate**：在播放列表设置里把 User-Agent 设为 `TiviMate TZ/UTC+8`，否则回看偏移 8 小时（每台设备都要设）。

## 4. 运维

```bash
systemctl status rtp2httpd iptv-epg-refresh.timer
journalctl -u iptv-epg-refresh.service -n 50             # 刷新日志
python3 /usr/local/bin/iptv-epg-refresh.py refresh       # 手动刷新
```

- 刷新失败时脚本保留上一次生成的 M3U / EPG；配置文件路径可用 `--config` 或环境变量 `IPTV_EPG_CONFIG` 指定。
- 输出文件固定在 `[output].dir` 下（`iptv.m3u`、`epg.xml`、`channels.tsv`、`logos/`）；改目录时同步修改 `rtp2httpd.conf` 里的 `external-m3u`。
- 台标缓存在 `/etc/rtp2httpd/logos/`，第一次遇到才从上游下载，之后不依赖公网；上游没有的台标可自行放入该目录（PNG）。可备份此目录，重装时拷回。
- 登录报"未获取到频道数组"通常是平台升级，需抓包核对脚本里的 `MAIN_WIN_SRC` 和 `EPG_PAGE_BASE`。
