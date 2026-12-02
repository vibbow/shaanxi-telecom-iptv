# 陕西电信 IPTV 局域网网关

把陕西电信（中兴 CTC 平台）IPTV 的组播/回看流，整理成局域网内任意播放器（Kodi、TiviMate、VLC、手机/电视 App 等）可用的 M3U + XMLTV 节目单。

- 登录 EPG 中间件（复刻机顶盒 3DES 认证链路），拉取全量频道与节目单
- 生成带台标、分组、回看参数的 `iptv.m3u` 与 `epg.xml`
- 由 [rtp2httpd](https://github.com/stackia/rtp2httpd) 把组播 / FCC / RTSP 回看转成 HTTP
- 台标自动匹配 [myTVlogo](https://github.com/mytv-android/myTVlogo) 并本地缓存，由 miniserve 提供

## 目录

| 路径 | 说明 |
|---|---|
| `scripts/iptv-epg-refresh.py` | EPG 登录 + 生成 M3U / XMLTV / 台标缓存（依赖 `requests`、`cryptography`，Python ≥ 3.11） |
| `config/iptv-epg.example.toml` | 刷新脚本配置示例（账号、输出目录、台标地址） |
| `config/rtp2httpd.conf` | rtp2httpd 配置示例 |
| `config/systemd/` | rtp2httpd、刷新任务（每 6 小时）、台标服务的 systemd 单元 |
| `docs/deployment.md` | 部署指南：RouterOS 路由器 + Ubuntu 主机 |

## 快速开始

1. 按 [docs/deployment.md](docs/deployment.md) 配好路由器（PPPoE IPTV 拨号、IGMP 代理）和主机网络。
2. 从上游下载 [rtp2httpd](https://github.com/stackia/rtp2httpd)、[miniserve](https://github.com/svenstaro/miniserve) 二进制放到 `/usr/local/bin/`（本仓库不附带）。
3. `cp config/iptv-epg.example.toml /etc/rtp2httpd/iptv-epg.toml`，填入自己的 EPG 账号，`chmod 600`。
4. 拷贝 `scripts/iptv-epg-refresh.py` 到 `/usr/local/bin/`，`config/` 下其余文件到对应位置，`systemctl enable --now rtp2httpd iptv-epg-refresh.timer tv-logo-server`。
5. 播放器订阅 `http://<主机IP>:5140/playlist.m3u`。

## 说明与免责

- 仅供个人学习研究，需持有合法的电信 IPTV 账号；请勿用于传播或商业用途。
