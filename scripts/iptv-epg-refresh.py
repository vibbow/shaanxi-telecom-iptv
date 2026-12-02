#!/usr/bin/env python3
"""陕西电信 IPTV (中兴 CTC 中间件) EPG 登录与数据刷新客户端

完整复刻硬件机顶盒的登录链路：
  index.jsp -> getencrypttoken.jsp -> auth.jsp(POST, 服务器动态指定后端节点+StbIP)
  -> function/index.jsp -> funcportalauth.jsp(POST) -> frame.jsp
  -> frameset_judger.jsp(POST) -> frameset_builder.jsp(POST, 返回全量频道数组)

用法：
  python3 iptv-epg-refresh.py refresh [--config /path/iptv-epg.toml]
      # 登录 + 拉取频道列表 + 生成 M3U/XMLTV，写到 /etc/rtp2httpd/
      # 账号和台标对外地址读自配置文件，默认 /etc/rtp2httpd/iptv-epg.toml
      # （也可用环境变量 IPTV_EPG_CONFIG 指定），文件含明文密码，建议 chmod 600
"""
import json
import os
import random
import re
import socket
import sys
import time
import tomllib
from types import SimpleNamespace
from urllib.parse import quote, urljoin

import requests
from cryptography.hazmat.primitives.ciphers import Cipher, modes

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

# ===== 陕西电信 EPG 平台（固定值或服务器下发，不需要配置）=====
EPG_HOST = "zteepg.sx-iptv.com"
EPG_PORT = 8080
# 登录后访问频道分类、节目单页面的基地址
EPG_PAGE_BASE = "http://113.136.33.151:8080/iptvepg/frame201/GDIndex"
# 登录最后一步 frameset_builder.jsp 要提交的主页面路径。如果平台升级后登录报“未获取到频道数组”，
# 先抓包核对它和 EPG_PAGE_BASE
MAIN_WIN_SRC = "/iptvepg/frame237/portal.jsp"
UA = "Mozilla/5.0 (Linux; STB) AppleWebKit/537.36 (KHTML, like Gecko) EPGClient/1.0"

# ===== 配置文件 =====
# 需要按环境填写的配置——账号（[account]）、输出目录（[output]）和台标对外地址（[logo]）——
# 放在独立的 TOML 文件里，密码不写进脚本。不需要改的（台标别名、台标仓库地址等）仍然在下面的代码里。
# 默认路径 /etc/rtp2httpd/iptv-epg.toml，可用环境变量 IPTV_EPG_CONFIG 或命令行 --config 指定。
# 配置文件里有明文密码，建议 chmod 600。各字段的含义见配置文件里的注释。
DEFAULT_CONFIG = "/etc/rtp2httpd/iptv-epg.toml"
_ACCOUNT_KEYS = ("user_id", "password", "stbid")
_OUTPUT_KEYS = ("dir",)
_LOGO_KEYS = ("http_base",)
ACCOUNT = SimpleNamespace()   # [account]，load_config() 之后才有内容
OUTPUT = SimpleNamespace()    # [output] 加上由 dir 派生的各输出路径，load_config() 之后才有内容
LOGO = SimpleNamespace()      # [logo]，load_config() 之后才有内容


def load_config(path: str) -> None:
    """读取配置文件并填充 ACCOUNT / LOGO；文件不存在、格式错误或缺字段都直接退出并说明原因"""
    try:
        with open(path, "rb") as f:
            cfg = tomllib.load(f)
    except FileNotFoundError:
        raise SystemExit(f"[iptv_epg] 找不到配置文件 {path}（可用 --config 或环境变量 IPTV_EPG_CONFIG 指定）")
    except tomllib.TOMLDecodeError as e:
        raise SystemExit(f"[iptv_epg] 配置文件 {path} 格式错误: {e}")
    for section, keys, target in (("account", _ACCOUNT_KEYS, ACCOUNT), ("output", _OUTPUT_KEYS, OUTPUT),
                                  ("logo", _LOGO_KEYS, LOGO)):
        table = cfg.get(section, {})
        missing = [k for k in keys if k not in table]
        if missing:
            raise SystemExit(f"[iptv_epg] 配置文件 {path} 的 [{section}] 缺少: {', '.join(missing)}")
        target.__dict__.clear()
        target.__dict__.update(table)
    if not str(LOGO.http_base).strip():
        raise SystemExit(f"[iptv_epg] 配置文件 {path} 的 [logo].http_base 不能为空")
    # 所有输出文件都放在 [output].dir 下，文件名固定
    OUTPUT.m3u = os.path.join(OUTPUT.dir, "iptv.m3u")
    OUTPUT.tsv = os.path.join(OUTPUT.dir, "channels.tsv")
    OUTPUT.xmltv = os.path.join(OUTPUT.dir, "epg.xml")
    OUTPUT.logo_cache_dir = os.path.join(OUTPUT.dir, "logos")
    OUTPUT.logo_index_cache = os.path.join(OUTPUT.dir, "logo_names.json")
    # rtp2httpd 支持 x-tvg-url 用 file:// 直接读本地文件，不走 HTTP 自环
    OUTPUT.xmltv_url = "file://" + OUTPUT.xmltv


def mac_for_epg(stbid: str) -> str:
    """取 STBID 末 12 位，每 2 位插一个冒号，整体大写（源码 CtcCommons.getMacForEPG 实现）"""
    tail = stbid[-12:]
    return ":".join(tail[i:i + 2] for i in range(0, 12, 2))


def pkcs5_pad(data: bytes, block: int = 8) -> bytes:
    n = block - (len(data) % block)
    return data + bytes([n]) * n


def ctc_encrypt(password: str, plaintext: str) -> str:
    """3DES/ECB/PKCS5Padding，key=密码补'0'(0x30)到24字节（源码 SecretSecurity.pwdAsSecretKey）"""
    key = password.encode().ljust(24, b"0")[:24]
    padded = pkcs5_pad(plaintext.encode("ascii"))
    enc = Cipher(TripleDES(key), modes.ECB()).encryptor()
    return (enc.update(padded) + enc.finalize()).hex().upper()


def extract_hidden_fields(html: str) -> dict:
    fields = {}
    for m in re.finditer(r'<input type="hidden" name="(\w+)" value=([^>]*)>', html):
        fields[m.group(1)] = m.group(2).strip().strip('"').strip()
    return fields


def follow_js_redirects(session: requests.Session, resp: requests.Response, max_hops: int = 6) -> requests.Response:
    url = resp.url
    for _ in range(max_hops):
        m = re.search(r"(?:document|window)\.location\s*=\s*['\"]([^'\"]+)['\"]", resp.text)
        if not m:
            break
        nexturl = urljoin(url, m.group(1))
        resp = session.get(nexturl, timeout=15)
        resp.encoding = "gb18030"
        url = resp.url
    return resp


def login() -> tuple[requests.Session, str]:
    """返回 (已登录会话, frameset_builder.jsp 响应文本 —— 含全量频道数组)"""
    s = requests.Session()
    s.headers.update({"User-Agent": UA})

    # 1. 预热 index.jsp（设置 Action=Login&Mode=MENU，和真实设备行为一致）
    s.get(f"http://{EPG_HOST}:{EPG_PORT}/iptvepg/platform/index.jsp",
          params={"UserID": ACCOUNT.user_id, "Action": "Login", "Mode": "MENU"}, timeout=10)

    # 2. 取一次性 challenge，同时拿到服务器指定的真实后端节点(action)和StbIP
    r1 = s.get(f"http://{EPG_HOST}:{EPG_PORT}/iptvepg/platform/getencrypttoken.jsp",
               params={"UserID": ACCOUNT.user_id, "Action": "Login", "TerminalFlag": "1",
                       "TerminalOsType": "0", "STBID": "", "stbtype": ""}, timeout=10)
    r1.encoding = "gb18030"
    challenge = re.search(r"@@\d+", r1.text).group()
    action_url = re.search(r'<form action="([^"]+)"', r1.text).group(1)
    m_ip = re.search(r'name="StbIP" value="([^"]*)"', r1.text)
    stb_ip = m_ip.group(1) if m_ip else None
    if not stb_ip:
        raise RuntimeError("未能从 getencrypttoken.jsp 响应解析出服务器分配的 StbIP")

    # 3. 构造 Authenticator = hex(3DES-ECB-PKCS5(key=密码, plaintext))
    rnd = random.randint(0, 100_000_000 - 1)
    mac = mac_for_epg(ACCOUNT.stbid)
    plaintext = f"{rnd}${challenge}${ACCOUNT.user_id}${ACCOUNT.stbid}${stb_ip}${mac}$$CTC"
    authenticator = ctc_encrypt(ACCOUNT.password, plaintext)

    # 4. 提交 auth.jsp（必须 POST 到第2步解析出的 action_url，不是固定地址——它是负载均衡动态指派的节点）
    r2 = s.post(action_url, data={"UserID": ACCOUNT.user_id, "Authenticator": authenticator, "StbIP": stb_ip},
                timeout=15)
    r2.encoding = "gb18030"
    if r2.status_code != 200:
        raise RuntimeError(f"auth.jsp 失败: HTTP {r2.status_code}")

    # 5. window.location 跳 function/index.jsp
    r2 = follow_js_redirects(s, r2)

    # 6. function/index.jsp 页面要求提交 authform -> funcportalauth.jsp（stbinfo/prmid/drmsupplier 留空，和硬盒一致）
    if 'name="authform"' in r2.text and "funcportalauth.jsp" in r2.text:
        fields = extract_hidden_fields(r2.text)
        r2 = s.post(urljoin(r2.url, "funcportalauth.jsp"), data=fields, timeout=15)
        r2.encoding = "gb18030"
        r2 = follow_js_redirects(s, r2)  # -> frame.jsp

    # 7. frame.jsp 要求提交 sForm -> frameset_judger.jsp
    if 'name="sForm"' in r2.text and "frameset_judger.jsp" in r2.text:
        r2 = s.post(urljoin(r2.url, "frameset_judger.jsp"), data={"picturetype": "1,3,5"}, timeout=15)
        r2.encoding = "gb18030"

    # 8. frameset_judger.jsp 要求提交 mainWinSrcForm -> frameset_builder.jsp（这里才有全量频道数组）
    if 'name="mainWinSrcForm"' in r2.text:
        data = {"MAIN_WIN_SRC": MAIN_WIN_SRC, "NEED_UPDATE_STB": "1",
                 "BUILD_ACTION": "FRAMESET_BUILDER", "hdmistatus": ""}
        r2 = s.post(urljoin(r2.url, "frameset_builder.jsp"), data=data, timeout=20)
        r2.encoding = "gb18030"

    if r2.text.count("ChannelID=") < 10:
        raise RuntimeError("登录流程走完但未获取到频道数组，页面可能已变化，需要重新抓包核对")

    return s, r2.text


def parse_channels(html: str) -> list[dict]:
    chans = []
    for block in re.findall(r"jsSetConfig\('Channel','(.*?)'\);", html, re.S):
        def pick(key):
            m = re.search(key + r'="([^"]*)"', block)
            return m.group(1) if m else ""
        chans.append({
            "ucid": pick("UserChannelID"),
            "id": pick("ChannelID"),
            "name": pick("ChannelName"),
            "igmp": pick("ChannelURL"),
            "timeshift": pick("TimeShift"),
            "rtsp": pick("TimeShiftURL"),
            "fcc_enable": pick("FCCEnable"),
            "fcc_ip": pick("ChannelFCCIP"),
            "fcc_port": pick("ChannelFCCPort"),
        })
    chans.sort(key=lambda c: int(c["ucid"]) if c["ucid"].isdigit() else 9999)
    return chans


def atomic_write(path: str, data: bytes):
    """先写同目录下的临时文件再 os.replace 换上去：读文件的一方（rtp2httpd、播放器）任何时候
    看到的都是完整的旧文件或完整的新文件，不会读到写了一半的内容；写到一半被打断也不会留下
    残缺文件。已有文件的权限和属主会沿用（比如 rtp2httpd 靠属组读取 m3u）。"""
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    if os.path.exists(path):
        st = os.stat(path)
        os.chmod(tmp, st.st_mode & 0o7777)
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except (AttributeError, PermissionError):
            pass
    os.replace(tmp, path)


def write_tsv(chans: list[dict], path: str):
    lines = ["\t".join([c["ucid"], c["id"], c["name"], c["igmp"], c["timeshift"], c["rtsp"]]) + "\n"
             for c in chans]
    atomic_write(path, "".join(lines).encode("utf-8"))


# ===== 频道分类 / 清晰度合并 =====
# 分组和组内顺序直接取自电信机顶盒的频道列表页；同台多个清晰度合并成一条；
# 属于多个分类的频道在每个分类下各输出一条。

# 不采用的电信分类："全部"播放器自带，"高清"在清晰度合并后没有意义
SKIP_CATEGORIES = {"全部", "高清"}
FALLBACK_CATEGORY = "其他"   # 电信没有归类的频道

# 同一个真实频道在不同清晰度批次里用了不同的名字习惯（标清批次没有"CCTV13/14/15"这种
# 数字名，而是叫"CCTV新闻/少儿/音乐"），不是单纯的清晰度后缀问题，要先归一化成同一个名字
# 才能合并到一起。对应关系取自原 LOGO_ALIAS 里的注释("CCTV13就是新闻频道"等)。
#
# 同时也用来给频道改显示名（m3u 的 tvg-name / 频道名 / EPG display-name 都取自这里）：
# 电信里的"西安N套"实际是各自的频道名。key 是去掉清晰度后缀后的基础名，
# 所以"西安1套高清"和"西安1套"会一起改成"西安新闻综合"并合并成一条。
_NAME_ALIAS = {
    "CCTV新闻": "CCTV13",
    "CCTV少儿": "CCTV14",
    "CCTV音乐": "CCTV15",
    "西安1套": "西安新闻综合",
    "西安2套": "西安都市频道",
    "西安4套": "西安戏剧影视",
    "丝路频道": "西安丝路频道",
    "西部电影": "陕西西部电影",
    "特色精选1": "凤凰中文",     # 实际是凤凰卫视中文台
    "特色精选2": "凤凰资讯",     # 实际是凤凰卫视资讯台
}

# 清晰度/4K/测试后缀，按"复合词在前、单字词在后"排列，避免"4K超高清"被先拆成"4K"+"超高清"
_QUALITY_TOKENS = ["4K超高清", "4K超清", "4K高清", "4K", "超高清", "超清", "高清", "标清", "测试", "HD"]


def strip_suffixes(name: str, suffixes: list[str]) -> str:
    """反复剥掉末尾列表里的后缀（按列表顺序优先匹配），名字本身就是后缀时不剥。
    例如 "CCTV16 4K超高清" 剥掉"4K超高清"后会残留一个空格，必须 rstrip 掉，否则会和
    "CCTV16"(来自"CCTV16高清测试")被当成两个不同的基础名，合并不到一起。"""
    changed = True
    while changed:
        changed = False
        for suf in suffixes:
            if name.endswith(suf) and len(name) > len(suf):
                name = name[: -len(suf)].rstrip()
                changed = True
                break
    return name


def strip_quality_suffix(name: str) -> str:
    """剥掉末尾的清晰度/4K/测试标记，得到频道"基础名"，用来判断是不是同一个台。"""
    return strip_suffixes(name, _QUALITY_TOKENS)


def _quality_rank(name: str) -> int:
    """组内（标清/高清一组，4K单独一组）挑清晰度最高的播放地址：高清/超清 > 标清/无后缀；
    带"测试"字样的版本优先级最低。4K已经在分组时单独拆出去了，这里不用再比4K。"""
    is_test = ("测试" in name) or ("test" in name.lower())
    level = 2 if ("高清" in name or "超清" in name) else 1
    return (1 if not is_test else 0) * 10 + level


def normalize_channel_name(name: str) -> str:
    """央视系频道名归一化：
    - CCTV / CETV 后面紧跟数字的，中间加横杠："CCTV1" -> "CCTV-1"，"CETV1" -> "CETV-1"，
      "CCTV16 4K" -> "CCTV-16 4K"；
    - 数字后面直接接汉字的，补一个空格："CCTV4中文国际美洲" -> "CCTV-4 中文国际美洲"；
    - CGTN 后面直接接汉字（语种/类型）的，补一个空格："CGTN阿拉伯语" -> "CGTN 阿拉伯语"。
    - 爱奇艺 IPTV 系列"汉字+IPTV+数字"改成"IPTV-数字 汉字"："爱大剧IPTV8" -> "IPTV-8 爱大剧"。
    已经有横杠的、以及"CCTV 4K 超高清"不受影响。"""
    name = re.sub(r"^(CCTV|CETV)(?=\d)", r"\1-", name)
    # \u4e00-\u9fff 是常用汉字的 Unicode 范围
    name = re.sub(r"^((?:CCTV|CETV)-\d+|CGTN)(?=[\u4e00-\u9fff])", r"\1 ", name)
    name = re.sub(r"^([\u4e00-\u9fff]+)IPTV(\d+)$", r"IPTV-\2 \1", name)
    return name


# 不按通用规则处理的 4K 频道：保留"超高清"，名字直接指定
_4K_NAME_EXCEPTIONS = {
    "CCTV4K超高清": "CCTV 4K 超高清",
}


def normalize_4k_name(name: str) -> str:
    """统一 4K 频道的显示名：以"4K超高清"结尾的去掉"超高清"；以 4K 结尾的，保证"4K"前面有
    一个空格（"东方卫视4K超高清" -> "东方卫视 4K"，"CCTV16 4K超高清" -> "CCTV16 4K"，
    "北京卫视4K" -> "北京卫视 4K"）。其他名字原样返回；例外见 _4K_NAME_EXCEPTIONS。"""
    if name in _4K_NAME_EXCEPTIONS:
        return _4K_NAME_EXCEPTIONS[name]
    if name.endswith("4K超高清"):
        name = name[: -len("超高清")]
    if name.endswith("4K") and len(name) > len("4K"):
        name = re.sub(r"\s*4K$", " 4K", name)
    return name


def merge_channels(chans: list[dict]) -> list[dict]:
    """把同一个台的多个清晰度合并成一条记录：标清/高清合并成一条（取清晰度最高的播放
    地址），4K单独保留成另一条，不参与合并——4K版本实测不支持回看(timeshift=0)、
    FCC快速换频也不如高清稳定，混进去会导致高清本来能用的回看功能丢失，并把不稳定的
    4K地址顶替掉原本能用的高清地址。"""
    groups: dict[tuple[str, bool], list[dict]] = {}
    for c in chans:
        name = _NAME_ALIAS.get(c["name"], c["name"])
        base = strip_quality_suffix(name)
        base = _NAME_ALIAS.get(base, base)   # 去掉清晰度后缀后再查一次，"西安1套高清"才能命中"西安1套"
        is_4k = "4K" in name.upper()
        groups.setdefault((base, is_4k), []).append(c)

    merged = []
    for (base, is_4k), members in groups.items():
        best = max(members, key=lambda c: _quality_rank(c["name"]))
        rec = dict(best)
        # 4K组直接显示完整原名(比如"东方卫视4K超高清")，和标清/高清合并后的"东方卫视"区分开
        # logo_name 是改显示名之前的名字，台标匹配用它（台标仓库和 LOGO_ALIAS 都按这个写法），
        # 这样显示名怎么加横杠、空格都不会影响台标匹配
        rec["logo_name"] = best["name"] if is_4k else base
        rec["name"] = normalize_channel_name(normalize_4k_name(best["name"]) if is_4k else base)
        # 合并进来的全部原始频道ID：电信可能只把其中某个清晰度归进某个分类
        rec["member_ids"] = [c["id"] for c in members]
        # 节目单依次尝试的频道ID：先播放源自己，再是合并掉的其他清晰度（有些台电信只给
        # 标清ID配了节目单）；4K条目最后借用同台非4K版的（电信多数4K频道没有节目单）
        epg_ids = [best["id"]] + [i for i in rec["member_ids"] if i != best["id"]]
        if is_4k:
            epg_ids += [c["id"] for c in groups.get((base, False), [])]
        rec["epg_ids"] = epg_ids
        merged.append(rec)
    return merged


def _decode_json(content: bytes) -> dict:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        text = content.decode("gb18030")
    return json.loads(text, strict=False)


def fetch_categories(session: requests.Session) -> list[tuple[str, list[str]]]:
    """返回电信的频道分类 [(分类名, [ChannelID, ...]), ...]，分类和频道都保持电信的顺序。
    任何一步失败都直接抛异常，让本次刷新中止、保留上一次生成的 M3U（组名是播放地址的
    一部分，降级成单一分组会让客户端里的频道地址全部改变）。"""
    r = session.get(f"{EPG_PAGE_BASE}/page/channelList.jsp", timeout=15)
    r.raise_for_status()
    text = r.content.decode("utf-8", "replace")
    m = re.search(r"var\s+channelCategoryListData\s*=\s*", text)
    if not m:
        raise RuntimeError("频道列表页里没有找到分类数据 channelCategoryListData，页面可能已变化")
    data, _ = json.JSONDecoder(strict=False).raw_decode(text, m.end())

    categories = []
    for cat in data["categoryList"]:
        if cat["name"] in SKIP_CATEGORIES:
            continue
        r = session.get(
            f"{EPG_PAGE_BASE}/ztedatajsp/channelList.jsp",
            params={"categoryCode": cat["categoryCode"], "pageIndex": "1",
                    "pageSize": "9999", "isJson": "-1", "isAjax": "1"},
            timeout=15,
        )
        r.raise_for_status()
        items = _decode_json(r.content)["channelDataList"]
        categories.append((cat["name"], [it["channelID"] for it in items]))
    if not any(ids for _, ids in categories):
        raise RuntimeError("电信频道分类全部为空，页面或接口可能已变化")
    return categories


def natural_sort_key(name: str) -> tuple:
    """频道名的"自然排序"键：数字段按数值比（CCTV2 < CCTV10），汉字按 GB18030 编码比——
    常用汉字在 GB2312 里正好是按拼音排的，所以不用装 pypinyin 就能得到拼音序；
    英文字母(CCTV 等)的编码比汉字小，排在汉字前面。同名前缀的排在前面，所以
    "东方卫视"在"东方卫视 4K"之前。奇数位是数字、偶数位是文本，逐位比较类型一定一致。
    横杠当作最小的字符（比空格还小），这样"CCTV-1"…"CCTV-17"会排在"CCTV 4K 超高清"前面，
    和横杠的有无无关。"""
    parts = re.split(r"(\d+)", name.upper().replace("-", "\x01"))
    return tuple(int(p) if i % 2 else p.encode("gb18030", "replace") for i, p in enumerate(parts))


# 排序例外：这些台不按自己的名字排，而是紧跟在指定的台后面（组内多个台挂在同一个台后面时，
# 它们之间仍按自然排序）。CCTV4 中文国际的美洲/欧洲版要排在 CCTV 4K 超高清后面，而不是 CCTV4 后面。
_SORT_AFTER = {
    "CCTV-4 中文国际美洲": "CCTV 4K 超高清",
    "CCTV-4 中文国际欧洲": "CCTV 4K 超高清",
}


def channel_sort_key(name: str) -> tuple:
    anchor = _SORT_AFTER.get(name)
    return (natural_sort_key(anchor or name), 1 if anchor else 0, natural_sort_key(name))


def group_channels(merged: list[dict], categories: list[tuple[str, list[str]]]) -> list[tuple[str, dict]]:
    """按分类展开成最终输出顺序的 [(组名, 频道), ...]。合并后的频道只要有任一清晰度
    属于某分类就归入该分类；没有任何分类的归入"其他"。分组顺序沿用电信的，
    每个分组内部按频道名自然排序（见 natural_sort_key）。"""
    entries = []
    categorized = set()
    for group, ids in categories:
        position = {cid: i for i, cid in enumerate(ids)}
        members = [rec for rec in merged if any(cid in position for cid in rec["member_ids"])]
        members.sort(key=lambda rec: channel_sort_key(rec["name"]))
        for rec in members:
            entries.append((group, rec))
            categorized.add(rec["id"])
    others = [rec for rec in merged if rec["id"] not in categorized]
    others.sort(key=lambda rec: channel_sort_key(rec["name"]))
    entries += [(FALLBACK_CATEGORY, rec) for rec in others]
    return entries


# 台标永远缓存在本地（[output].dir/logos），由局域网里的静态文件服务（miniserve）提供；
# M3U 里的台标地址是 {[logo].http_base}/{台标名}.png。台标只在第一次遇到时从上游下载一次，
# 之后日常刷新不再访问公网（台标仓库文件列表另有缓存，见 LOGO_INDEX_MAX_AGE）。
# 台标缓存目录和仓库文件列表缓存在 [output].dir 下（OUTPUT.logo_cache_dir / OUTPUT.logo_index_cache）
LOGO_INDEX_MAX_AGE = 30 * 86400   # 台标仓库文件列表缓存30天，没必要每次都查GitHub
LOGO_QUALITY_SUFFIXES = ["超高清", "高清", "超清", "标清", "测试", "HD", "test"]
LOGO_4K_SUFFIXES = ["4K超高清", "4K超清", "超高清", "高清", "超清", "标清", "测试", "HD", "test", "4K"]
# 台标仓库：mytv-android/myTVlogo（6700+ 个台标）
LOGO_REPO_API = "https://api.github.com/repos/mytv-android/myTVlogo/git/trees/main?recursive=1"
LOGO_REPO_PREFIX = "img/"
# 台标下载地址，按顺序尝试：jsDelivr 对 @main 有缓存，刚合并进上游的新台标可能暂时 404，
# 这时退到 raw.githubusercontent.com（没有缓存延迟）。
LOGO_DOWNLOAD_URLS = [
    "https://cdn.jsdelivr.net/gh/mytv-android/myTVlogo@main/img/{name}.png",
    "https://raw.githubusercontent.com/mytv-android/myTVlogo/main/img/{name}.png",
]
# 别名映射：台标匹配用的名字（频道的 logo_name，即改显示名之前的名字）和仓库里的文件名不一致，手动对齐
LOGO_ALIAS = {
    "CGTN西班牙语": "CGTN西语",
    "CGTN阿拉伯语": "CGTN阿语",
    "CGTN英文纪录": "CGTN纪录",
    "CCTV4中文国际欧洲": "CCTV4欧洲",
    "CCTV4中文国际美洲": "CCTV4美洲",
    "西安教育台": "西安教育",
    "爱综艺IPTV3": "IPTV3",
    "爱体育IPTV5": "IPTV5",
    "爱电影IPTV6": "IPTV6",
    "爱大剧IPTV8": "IPTV8",
    "相声小品": "IPTV相声小品",
    "足球": "IPTV-足球",
    "西安戏剧影视": "西安影视频道",   # 台标仓库里没有"西安戏剧影视"，只有"西安影视频道"
}


def _logo_candidates_for(name: str) -> list[str]:
    """按"最保守→最激进"顺序生成候选名字。优先尝试只去掉清晰度后缀(保留CCTV4K这种名字本身含4K的)，
    不行再尝试把4K标识也剥掉(东方卫视4K超高清 -> 东方卫视)。name 是频道的 logo_name。"""
    primary = strip_suffixes(name, LOGO_QUALITY_SUFFIXES)
    secondary = strip_suffixes(name, LOGO_4K_SUFFIXES)
    return list(dict.fromkeys([primary, name, secondary]))   # 去重并保持顺序


def find_logo(logo_name: str, names: set[str]) -> str | None:
    """在可用台标名集合里找这个频道的台标：别名优先，其次是原名及其变体（去横杠、大写）。"""
    base = _logo_candidates_for(logo_name)
    candidates = [LOGO_ALIAS[b] for b in base if b in LOGO_ALIAS] + base + \
        [b.replace("-", "") for b in base] + [b.upper() for b in base]
    return next((cand for cand in candidates if cand in names), None)


def _download_logo(name: str) -> bytes:
    """依次从各下载地址取台标，全部失败时抛出最后一个错误；返回空内容也算失败"""
    last_err: Exception = RuntimeError("没有可用的下载地址")
    for tpl in LOGO_DOWNLOAD_URLS:
        try:
            r = requests.get(tpl.format(name=quote(name)), timeout=15)
            r.raise_for_status()
            if not r.content:
                raise requests.RequestException("返回内容为空")
            return r.content
        except requests.RequestException as e:
            last_err = e
    raise last_err


def _load_logo_names() -> list[str]:
    cache_path = OUTPUT.logo_index_cache
    if os.path.exists(cache_path) and time.time() - os.path.getmtime(cache_path) < LOGO_INDEX_MAX_AGE:
        try:
            with open(cache_path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    try:
        r = requests.get(LOGO_REPO_API, timeout=20)
        r.raise_for_status()
        data = r.json()
        if data.get("truncated"):
            print("[iptv_epg] 警告：台标仓库文件列表被 GitHub 截断，部分台标可能匹配不到", file=sys.stderr)
        prefix = LOGO_REPO_PREFIX
        names = [x["path"][len(prefix):-4] for x in data.get("tree", [])
                 if x["path"].startswith(prefix) and x["path"].endswith(".png")]
        atomic_write(cache_path, json.dumps(names, ensure_ascii=False).encode("utf-8"))
        print(f"[iptv_epg] 台标仓库文件列表已刷新，共 {len(names)} 个", file=sys.stderr)
        return names
    except requests.RequestException as e:
        print(f"[iptv_epg] 获取台标仓库文件列表失败: {e}", file=sys.stderr)
        if os.path.exists(cache_path):
            with open(cache_path, encoding="utf-8") as f:
                return json.load(f)
        return []


def build_logo_map(chans: list[dict]) -> dict[str, str]:
    """生成 {频道显示名: 台标URL}。台标永远缓存在本地目录，URL 指向 [logo].http_base（局域网里的
    静态文件服务）；缓存里没有且下载失败的台不会出现在结果里，M3U 不会引用提供不了的台标。"""
    names = set(_load_logo_names())
    cache_dir = OUTPUT.logo_cache_dir
    os.makedirs(cache_dir, exist_ok=True)
    # 本地手放的台标也参与匹配（上游仓库没有的台，比如多彩文体，直接把 <名字>.png 放进缓存目录即可）；
    # 本地已有的文件不会再去下载，也不会被上游同名文件覆盖。这也让上游仓库访问不了时（离线），
    # 已经缓存过的台标照样能匹配
    names |= {f[:-4] for f in os.listdir(cache_dir) if f.endswith(".png")}
    logo_map: dict[str, str] = {}
    matched, downloaded, failed = 0, 0, 0
    for c in chans:
        hit = find_logo(c["logo_name"], names)
        if not hit:
            continue
        matched += 1
        local_path = os.path.join(cache_dir, f"{hit}.png")
        if not os.path.exists(local_path):
            try:
                atomic_write(local_path, _download_logo(hit))
                downloaded += 1
            except requests.RequestException as e:
                print(f"[iptv_epg] 台标下载失败 {hit}: {e}", file=sys.stderr)
                failed += 1
                continue
        # 文件名做百分号编码：miniserve 等 Web 服务器不接受请求行里的原始中文字节（直接 400），
        # 播放器是否会自动编码因实现而异，所以 M3U 里就写编码后的地址
        logo_map[c["name"]] = f"{LOGO.http_base.rstrip('/')}/{quote(hit)}.png"
    print(f"[iptv_epg] 台标匹配 {matched}/{len(chans)}，新下载 {downloaded}，失败 {failed}", file=sys.stderr)
    return logo_map


def write_m3u(entries: list[tuple[str, dict]], path: str, logo_map: dict[str, str] | None = None):
    logo_map = logo_map or {}
    lines = [f'#EXTM3U x-tvg-url="{OUTPUT.xmltv_url}"']
    chnos: dict[str, int] = {}
    for group, c in entries:
        if not c["igmp"].startswith("igmp://"):
            continue
        # 同一个频道出现在多个分组时沿用同一个频道号
        chno = chnos.setdefault(c["id"], len(chnos) + 1)
        live = "rtp://" + c["igmp"].split("://", 1)[1]
        if c.get("fcc_enable") == "1" and c.get("fcc_ip") and c.get("fcc_port"):
            live += f'?fcc={c["fcc_ip"]}:{c["fcc_port"]}'
        extinf = f'#EXTINF:-1 tvg-id="{c["id"]}" tvg-name="{c["name"]}" tvg-chno="{chno}" group-title="{group}"'
        logo = logo_map.get(c["name"])
        if logo:
            extinf += f' tvg-logo="{logo}"'
        if c["timeshift"] == "1" and c["rtsp"].startswith("rtsp://"):
            # 电信服务器把 playseek 当 UTC 解析。这里不加固定的时间偏移，因为按标准填入真正
            # UTC 的客户端会被偏移带错 8 小时。TiviMate 实测填的是北京时间数字(2026-11-20)，
            # 需要在它的 User-Agent 里加 "TZ/UTC+8"，由 rtp2httpd 按该时区换算成 UTC。
            extinf += (f' catchup="append" catchup-source="{c["rtsp"]}'
                       f'&playseek={{utc:YmdHMS}}-{{utcend:YmdHMS}}"')
        extinf += f',{c["name"]}'
        lines.append(extinf)
        lines.append(live)
    atomic_write(path, ("\n".join(lines) + "\n").encode("utf-8"))


def fetch_prevue(session: requests.Session, channel_id: str, curdate: str) -> list[dict]:
    """拉单个频道单日节目单。curdate 格式 YYYYMMDD"""
    r = session.get(
        f"{EPG_PAGE_BASE}/ztedatajsp/prevueList.jsp",
        params={"channelID": channel_id, "curdate": curdate, "pageIndex": "1",
                "pageSize": "9999", "isJson": "-1", "isAjax": "1"},
        timeout=15,
    )
    r.encoding = "gb18030"
    try:
        data = r.json()
    except ValueError:
        return []
    return data.get("channelTvodList", [])


def fetch_first_prevue(session: requests.Session, channel_ids: list[str], curdate: str) -> list[dict]:
    """按顺序尝试多个频道ID，返回第一个非空的单日节目单"""
    for channel_id in channel_ids:
        try:
            items = fetch_prevue(session, channel_id, curdate)
        except requests.RequestException as e:
            print(f"[iptv_epg] 节目单请求失败 {channel_id} {curdate}: {e}", file=sys.stderr)
            continue
        finally:
            time.sleep(0.08)  # 别把负载均衡节点打太猛
        if items:
            return items
    return []


def _xml_escape(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;"))


def _to_xmltv_time(s: str) -> str:
    # "2026.11.21 00:00:00" -> "20261121000000 +0800"
    digits = re.sub(r"\D", "", s)
    return digits + " +0800"


def write_xmltv(session: requests.Session, chans: list[dict], path: str, days: int = 2):
    dates = [time.strftime("%Y%m%d", time.localtime(time.time() + 86400 * d)) for d in range(days)]
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<tv>"]
    for c in chans:
        lines.append(f'  <channel id="{_xml_escape(c["id"])}"><display-name>{_xml_escape(c["name"])}</display-name></channel>')
    n_prog = 0
    for c in chans:
        for d in dates:
            for it in fetch_first_prevue(session, c["epg_ids"], d):
                start = _to_xmltv_time(it.get("startTime", ""))
                stop = _to_xmltv_time(it.get("endTime", ""))
                title = _xml_escape(it.get("prevueName", ""))
                if not start or not stop:
                    continue
                lines.append(f'  <programme start="{start}" stop="{stop}" channel="{_xml_escape(c["id"])}">')
                lines.append(f"    <title>{title}</title>")
                lines.append("  </programme>")
                n_prog += 1
    lines.append("</tv>")
    atomic_write(path, ("\n".join(lines) + "\n").encode("utf-8"))
    print(f"[iptv_epg] XMLTV 写入 {path}，共 {n_prog} 条节目", file=sys.stderr)


def refresh(with_xmltv: bool = True, xmltv_days: int = 2):
    print("[iptv_epg] 开始登录...", file=sys.stderr)
    session, html = login()
    chans = parse_channels(html)
    print(f"[iptv_epg] 登录成功，拿到 {len(chans)} 个频道", file=sys.stderr)
    write_tsv(chans, OUTPUT.tsv)   # tsv 保留全量原始频道(含各清晰度)，方便排查问题

    merged = merge_channels(chans)
    print(f"[iptv_epg] 清晰度合并：{len(chans)} -> {len(merged)} 个台", file=sys.stderr)
    entries = group_channels(merged, fetch_categories(session))
    print(f"[iptv_epg] 按电信分类展开为 {len(entries)} 条", file=sys.stderr)

    logo_map = build_logo_map(merged)
    write_m3u(entries, OUTPUT.m3u, logo_map)
    print(f"[iptv_epg] 已写入 {OUTPUT.tsv} / {OUTPUT.m3u}", file=sys.stderr)
    if with_xmltv:
        # XMLTV 也按合并后的频道走：同一个台的不同清晰度共用一份节目单，不用重复拉取
        write_xmltv(session, merged, OUTPUT.xmltv, days=xmltv_days)


def main(argv: list[str]) -> None:
    args = argv[1:]
    config_path = os.environ.get("IPTV_EPG_CONFIG", DEFAULT_CONFIG)
    if "--config" in args:
        i = args.index("--config")
        if i + 1 >= len(args):
            raise SystemExit("[iptv_epg] --config 后面需要跟配置文件路径")
        config_path = args[i + 1]
        del args[i:i + 2]
    if args == ["refresh"]:
        load_config(config_path)
        refresh()
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv)
