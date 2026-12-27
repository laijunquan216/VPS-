"""Plain-text delivery only. Never evaluate template code or alter stored job logs."""
import re

DEFAULT = """{名称}（名称），{重置日}日 {重置时间}（北京时间）重置，需要续租请提前下单
IP address: {IP}
Your new root passwort is {root密码}
[[🌐 Vertex
管理地址: {VT地址}
用户名: {VT用户名}
密码: {VT密码}
--------]]
[[🧩 qBittorrent
管理地址: {qB地址}
--------]]
[[📁 FileBrowser
管理地址: {文件地址}
--------]]
[[📊 Netcup 限速面板
管理地址: {限速地址}
--------]]"""

EXAMPLE = {"名称": "NC十九号机", "重置日": "24", "重置时间": "01:00", "IP": "192.0.2.19",
           "root密码": "9A••••••", "VT地址": "http://192.0.2.19:54696", "VT用户名": "admin",
           "VT密码": "0K••••••", "qB地址": "http://192.0.2.19:48812",
           "文件地址": "http://192.0.2.19:35074", "限速地址": "http://192.0.2.19:34760"}
LINKS = {"教程地址": "#docs", "PT速查地址": "#pt", "VT教程地址": "docs/vertex", "限速教程地址": "docs/monitor"}
EXAMPLE.update({name: "https://stock.example.com/" + anchor for name, anchor in LINKS.items()})
TOKEN = re.compile(r"\{([^{}\n]+)\}")
PART = re.compile(r"\[\[(.*?)\]\]", re.S)


def validate(text):
    if not text.strip() or len(text) > 5000:
        raise ValueError("发货模板须为 1 至 5000 个字符")
    if any(key not in EXAMPLE for key in TOKEN.findall(text)):
        raise ValueError("模板含未知变量，请使用下方提供的变量")
    plain = TOKEN.sub("", text)
    if "{" in plain or "}" in plain:
        raise ValueError("变量请使用单层花括号")
    parts = PART.split(text)
    if any("[[" in part or "]]" in part for part in parts):
        raise ValueError("可选段需要成对使用 [[ 和 ]]，不能嵌套")
    if not "".join(parts[::2]).strip():
        raise ValueError("请保留可选段以外的发货内容")
    return text


def render(text, fields):
    # Decide which blocks to keep before inserting any user or password values.
    parts = PART.split(text)
    for i in range(1, len(parts), 2):
        if any(not fields.get(k) for k in TOKEN.findall(parts[i])):
            parts[i] = ""
            if parts[i-1].endswith("\n") and parts[i+1].startswith("\n"):
                parts[i+1] = parts[i+1][1:]
    return TOKEN.sub(lambda match: fields.get(match[1], ""), "".join(parts)).strip()


def format_delivery(template, row, base, port, links=None):
    if not template or not base:
        return None
    # Limit substitution to the current server's structured PT summary.
    ip = str(row["ip"])
    lines = base.splitlines()
    if len(lines) < 3 or lines[1].strip() != "IP address: " + ip:
        return None
    root = re.fullmatch(r"Your new root passwor[td] is (.*)", lines[2])
    if not root:
        return None
    fields = {"名称": row["name"], "重置日": str(row["reset_day"]),
              "重置时间": f"{int(row['reset_hour'] or 0):02d}:{int(row['reset_minute'] or 0):02d}",
              "IP": ip, "root密码": root[1], "限速地址": f"http://{ip}:{port}" if port else ""}
    section = ""
    for line in lines[3:]:
        stripped = line.strip()
        if stripped.startswith(("🌐", "🧩", "📁")):
            section = {"🌐": "VT", "🧩": "qB", "📁": "文件"}[stripped[0]]
        elif stripped == "--------":
            section = ""
        elif section:
            match = re.fullmatch(r"(管理地址|用户名|密码)\s*[:：]\s*(.*)", stripped)
            if match:
                key = section + ("地址" if match[1] == "管理地址" else match[1])
                if key in EXAMPLE:
                    fields[key] = match[2]
    fields.update(links or {})
    return render(template, fields) or None
