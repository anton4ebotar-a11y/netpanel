#!/usr/bin/env python3
"""Открывает WireGuard-серверу путь через файрвол роутера (запускается от root из wg-ctl.sh, только stdlib).

Если у ваших цепочек input/forward политика drop, обычное «accept» в отдельной таблице не поможет (drop в любой цепочке
перевешивает), поэтому здесь в такие цепочки вставляются несколько правил с комментарием netpanel-wg. Они идемпотентны:
перед вставкой старые правила с этим комментарием удаляются, команда `clear` убирает их совсем. Ничего больше не меняется.
"""
import json
import subprocess
import sys

TAG = "netpanel-wg"
OWN_TABLES = ("netpanel_wg_nat",)


def plan(ruleset: dict, port: int, wan: str, iface: str = "wg0", clear_only: bool = False) -> list[str]:
    items = ruleset.get("nftables", [])
    cmds: list[str] = []
    for it in items:  # 1) убрать наши прежние правила
        r = it.get("rule")
        if r and r.get("comment") == TAG:
            cmds.append(f"delete rule {r['family']} {r['table']} {r['chain']} handle {r['handle']}")
    if clear_only:
        return cmds
    for it in items:  # 2) вставить в цепочки с политикой drop
        c = it.get("chain")
        if not c or c.get("policy") != "drop" or c.get("family") not in ("ip", "inet") or c["table"] in OWN_TABLES:
            continue
        head = f"insert rule {c['family']} {c['table']} {c['name']}"
        if c.get("hook") == "input":
            cmds.append(f'{head} iifname "{wan}" udp dport {port} accept comment "{TAG}"')
            cmds.append(f'{head} iifname "{iface}" accept comment "{TAG}"')
        elif c.get("hook") == "forward":
            cmds.append(f'{head} iifname "{iface}" accept comment "{TAG}"')
            cmds.append(f'{head} oifname "{iface}" ct state established,related accept comment "{TAG}"')
    return cmds


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("apply", "clear"):
        print("usage: wg-fw.py apply <port> <wan_iface> | clear")
        return 2
    port = 0
    wan = "ppp0"
    if argv[0] == "apply":
        if len(argv) != 3 or not argv[1].isdigit() or not 1 <= int(argv[1]) <= 65535 or not argv[2].replace("-", "").replace("_", "").isalnum():
            print("bad arguments")
            return 2
        port, wan = int(argv[1]), argv[2]
    out = subprocess.run(["nft", "-a", "-j", "list", "ruleset"], capture_output=True, text=True)
    if out.returncode != 0:
        print(out.stderr.strip())
        return 1
    cmds = plan(json.loads(out.stdout), port, wan, clear_only=argv[0] == "clear")
    for cmd in cmds:  # по одному: сбой одного правила не должен оставлять остальные неприменёнными
        r = subprocess.run(["nft", cmd], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"nft: {cmd}: {r.stderr.strip()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
