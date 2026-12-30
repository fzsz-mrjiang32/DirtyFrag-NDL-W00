#!/usr/bin/env python3
"""在 CIL 文本策略里查域转跳与能力，避免我犯过的两类错：
  (1) 关键字：CIL 里是 `typetransition`（无下划线）！写 `type_transition` 会得到假的"无规则"。
  (2) 属性展开：规则的**源和对象都可能是 attribute**，只匹配类型名会漏掉 netdomain 这类关键授权。

用法：
    python3 tools/cil_query.py <cil目录> trans <目标域>          # 谁能转进去
    python3 tools/cil_query.py <cil目录> grants <源域> <类> <对象>  # 展开 attribute 后的权限集
    python3 tools/cil_query.py <cil目录> entrypoint <标签type>    # 谁的 entrypoint
"""
import pathlib
import re
import sys

KW_TT = r"typetransition"          # CIL 写法；不是 type_transition
RULE = re.compile(r"\(\s*allow\s+([a-z_0-9]+)\s+([a-z_0-9]+)\s*\(\s*([a-z_0-9]+)\s*\(([^)]*)\)\s*\)\s*\)")


class Policy:
    def __init__(self, d):
        files = sorted(pathlib.Path(d).glob("*.cil"))
        assert files, "目录里没有 .cil 文件（先解压 0.zip）"
        self.all = "\n".join(f.read_text(errors="replace") for f in files)
        self.rules = RULE.findall(self.all)
        self.attr = {m.group(1) for m in re.finditer(r"\(\s*typeattributeset\s+([a-z_0-9]+)", self.all)}
        self.member_of = {}
        for m in re.finditer(r"\(\s*typeattributeset\s+([a-z_0-9]+)\s*\(([^)]*)\)\s*\)", self.all):
            for t in m.group(2).split():
                self.member_of.setdefault(t, set()).add(m.group(1))
        print("# %d 个 .cil / %d 字节 / %d 条 allow / %d 个 attribute"
              % (len(files), len(self.all), len(self.rules), len(self.attr)), file=sys.stderr)

    def names(self, x):
        """x 自身 + x 所属的 attribute（两侧都要展开）"""
        return {x} | self.member_of.get(x, set())

    def grants(self, src, cls, obj):
        srcs, objs = self.names(src), self.names(obj)
        out = set()
        for s, o, c, perms in self.rules:
            if s in srcs and c == cls and o in objs:
                out |= set(perms.split())
        return out

    def trans_to(self, target):
        rows = []
        for m in re.finditer(r"\(\s*%s\s+(\S+)\s+(\S+)\s+process\s+%s(?:\s+\S+)?\s*\)"
                             % (KW_TT, re.escape(target)), self.all):
            rows.append((m.group(1), m.group(2)))
        return rows

    def entrypoint_of(self, label):
        out = set()
        for m in re.finditer(r"\(\s*allow\s+([a-z_0-9]+)\s+%s\s*\(\s*file\s*\(([^)]*)\)\s*\)\s*\)"
                             % re.escape(label), self.all):
            if "entrypoint" in m.group(2).split():
                out.add(m.group(1))
        return sorted(out)

    def can_exec_from(self, src, label):
        """src 域 exec 该标签：execute（转跳用）还是 execute_no_trans（原地执行）"""
        g = self.names(src)
        found = set()
        for s, o, c, perms in self.rules:
            if s in g and o == label and c == "file":
                found |= set(perms.split()) & {"execute", "execute_no_trans", "read", "open", "map", "getattr"}
        return found


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        # 关键字自检，防止有人改坏
        assert "typetransition" in KW_TT and "_" not in KW_TT
        sys.exit(1)
    d, cmd = sys.argv[1], sys.argv[2]
    P = Policy(d)
    if cmd == "trans":
        t = sys.argv[3]
        rows = P.trans_to(t)
        print("转跳到 %s 的规则：%d 条" % (t, len(rows)))
        for s, f in rows[:25]:
            print("   %-14s + %-22s -> %s" % (s, f, t))
    elif cmd == "grants":
        s, c, o = sys.argv[3], sys.argv[4], sys.argv[5]
        print("allow %s %s:(%s …) = %s" % (s, o, c, sorted(P.grants(s, c, o))))
    elif cmd == "entrypoint":
        print("%s 的 entrypoint 域：%s" % (sys.argv[3], P.entrypoint_of(sys.argv[3])))
    elif cmd == "exec":
        print("%s 对 %s：%s" % (sys.argv[3], sys.argv[4], sorted(P.can_exec_from(sys.argv[3], sys.argv[4]))))
    else:
        sys.exit("未知子命令 " + cmd)


main()
