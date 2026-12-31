import json
import secrets
import uuid
import asyncio
import contextlib
import hmac
import os
import re
import time
from urllib.parse import urlsplit
from collections import Counter, defaultdict

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from .adapters.base import Backend, NotAvailable
from .adapters.mock import MockBackend
from .adapters.real import RealBackend
from .config import Settings, get_settings
from .db import Store
from .models import DnsConfig, DnsIn, ModeIn, NameIn, AutotuneIn, CallsIn, TelegramIn, TgwsIn, Node, NodeImport, NodePatch, SubIn, SubPatch, PoolIn, TestIn, VpnSettingsIn, PolicyIn, RemoteConfigIn, RemotePeerIn, RemotePeerPatch, RemotePowerIn, Probe, Route, RouteIn, ServiceIn, default_dns
from . import vpn as vpnlib
from . import telegram as tg
from . import subscriptions as subs_mod
from . import wgserver as wg
from .render import render_all
from .updater import UpdateError, Updater
from .version import read_version

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$|^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$")
MODES_RU = {"smart": "умный", "direct": "чистая сеть (без обхода)"}


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or get_settings()
    store = Store(s.db_path)
    backend: Backend = MockBackend() if s.mode == "mock" else RealBackend(s)

    if s.mode == "mock" and store.count() == 0:
        seed(store)

    def specs() -> list[dict]:
        return store.get_setting("vpn_nodes", [])

    def pools() -> list[dict]:
        return store.get_setting("vpn_pools", [])

    def subs() -> list[dict]:
        return store.get_setting("vpn_subs", [])

    def vpn_health() -> dict:
        return store.get_setting("vpn_health", {})

    def vpn_groups() -> list[str]:
        return vpnlib.pool_names(specs(), pools())

    def valid_vpn_target(target: str | None) -> bool:
        if not target:
            return False
        if target.startswith("node:"):
            return any(x["id"] == target[5:] and x.get("enabled", True) for x in specs())
        return target in vpn_groups()

    def wanted_groups(routes: list[Route], extra: tuple[str, str] | None = None) -> set[tuple[str, str]]:
        w = {(r.target, r.policy) for r in routes if r.mode == "vpn" and valid_vpn_target(r.target)}
        w |= {(n, "soft") for n in vpn_groups()}
        if extra:
            w.add(extra)
        return w

    def dns_cfg() -> DnsConfig:
        raw = store.get_setting("dns")
        return DnsConfig(**raw) if raw else default_dns()

    def current_mode() -> dict:
        m = store.get_setting("mode", {"mode": "smart", "until": None})
        if m["mode"] == "direct" and m.get("until") and time.time() > m["until"]:
            m = {"mode": "smart", "until": None}
            store.set_setting("mode", m)
            store.add_event("mode", "Автовозврат в умный режим")
        return m

    backend.set_dns(dns_cfg())
    updater = Updater(s)
    version = read_version(s.release_root)
    enforced: dict = {"on": None, "result": None}
    enforce_lock = asyncio.Lock()

    async def enforce():
        """Привести службы обхода в соответствие с режимом (вкл/выкл обхода)."""
        async with enforce_lock:
            want = current_mode()["mode"] != "direct"
            if enforced["on"] == want:
                return
            try:
                enforced["result"] = await backend.set_bypass(want)
            except Exception as e:  # noqa: BLE001 — не роняем панель из-за службы
                enforced["result"] = {"enabled": want, "error": str(e)}
                store.add_event("mode", f"Ошибка переключения обхода: {e}")
            enforced["on"] = want

    async def watcher():
        while True:
            with contextlib.suppress(Exception):
                await enforce()
            with contextlib.suppress(Exception):
                await expire_routes()
            await asyncio.sleep(max(0.05, s.watch_interval))

    async def vpn_loop():
        """Проверка узлов: полный цикл раз в vpn_check_min минут, активные узлы чаще; обновление подписок по расписанию."""
        await asyncio.sleep(max(0.05, s.vpn_first_delay))
        last_full = 0.0
        while True:
            with contextlib.suppress(Exception):
                for sub in subs():
                    if subs_mod.due(sub):
                        await refresh_sub(sub)
                        save_sub(sub)
                        clean_pools()
                        await do_apply(quiet=True)
                if (await backend.vpn_status()).get("running"):
                    every = max(2, store.get_setting("vpn_check_min", 20)) * 60
                    if time.time() - last_full >= every:
                        await run_health(None)
                        last_full = time.time()
                    else:  # между полными проверками — только активные узлы
                        sel = set(store.get_setting("vpn_selected", {}).values())
                        await run_health([x["id"] for x in specs() if x["name"] in sel])
            await asyncio.sleep(max(0.05, s.vpn_loop_interval))

    async def update_checker():
        while updater.configured:
            with contextlib.suppress(Exception):
                r = await updater.check()
                if r["available"]:
                    store.add_event("update", f"Доступна версия {r['latest']}")
            await asyncio.sleep(max(60, s.update_check_hours * 3600))

    async def healthy_later():
        await asyncio.sleep(30 if s.self_restart else 0.2)
        updater.confirm_healthy()

    @contextlib.asynccontextmanager
    async def lifespan(_app):
        tasks = [asyncio.create_task(f()) for f in (watcher, update_checker, healthy_later, vpn_loop)]
        try:
            yield
        finally:
            for t in tasks:
                t.cancel()

    def auth(authorization: str = Header(default="")):
        tok = authorization.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(tok, s.token):
            raise HTTPException(401, "bad token")

    app = FastAPI(title="NetPanel API", version=version, lifespan=lifespan)
    # приложение (Tauri) ходит с другого origin; защита — токен, а не CORS
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
    app.state.store, app.state.backend, app.state.settings, app.state.updater = store, backend, s, updater

    @app.exception_handler(NotAvailable)
    async def _na(_req, exc):
        return JSONResponse({"detail": str(exc) or "not available"}, status_code=501)

    @app.exception_handler(UpdateError)
    async def _ue(_req, exc):
        return JSONResponse({"detail": str(exc)}, status_code=400)
    A = [Depends(auth)]

    @app.get("/api/health")
    def health():
        return {"ok": True, "mode": s.mode, "version": version}

    @app.get("/api/options", dependencies=A)
    def options():
        return {"zapret_profiles": backend.zapret_profiles, "vpn_groups": vpn_groups(), "vpn_nodes": [{"id": x["id"], "name": x["name"]} for x in specs() if x.get("enabled", True)],
                "dns_upstreams": [u.name for u in dns_cfg().upstreams if u.enabled], "modes": ["direct", "zapret", "vpn", "block"]}

    # ---- режим «чистая сеть» ----
    @app.get("/api/mode", dependencies=A)
    def get_mode():
        m = current_mode()
        return {**m, "remaining_s": max(0, int(m["until"] - time.time())) if m.get("until") else None,
                "bypass_on": m["mode"] != "direct", "applied": enforced["on"], "bypass": enforced["result"]}

    @app.put("/api/mode", dependencies=A)
    async def put_mode(body: ModeIn):
        until = time.time() + body.minutes * 60 if body.mode == "direct" and body.minutes else None
        store.set_setting("mode", {"mode": body.mode, "until": until})
        store.add_event("mode", f"Режим: {MODES_RU[body.mode]}" + (f" на {body.minutes} мин" if until else ""))
        await enforce()
        return get_mode()

    # ---- раздельные службы ----
    @app.get("/api/services", dependencies=A)
    async def services():
        return {"master_on": current_mode()["mode"] != "direct", "items": await backend.services()}

    @app.put("/api/services/{sid}", dependencies=A)
    async def put_service(sid: str, body: ServiceIn):
        if sid not in ("zapret", "vpn"):
            raise HTTPException(404, "нет такой службы")
        master = current_mode()["mode"] != "direct"
        try:
            st = await backend.set_service(sid, body.enabled, master)
        except RuntimeError as e:
            raise HTTPException(500, str(e))
        store.add_event("service", f"{st['title']}: {'включена' if body.enabled else 'выключена'}")
        return st

    # ---- обновление программы ----
    @app.get("/api/update/status", dependencies=A)
    def update_status():
        return updater.status()

    @app.post("/api/update/check", dependencies=A)
    async def update_check():
        return await updater.check()

    @app.post("/api/update/apply", dependencies=A)
    async def update_apply():
        r = await updater.apply()
        store.add_event("update", f"Установлена версия {r['version']}, перезапуск")
        return r

    @app.post("/api/update/rollback", dependencies=A)
    async def update_rollback():
        r = await updater.rollback()
        store.add_event("update", f"Откат на версию {r['version']}")
        return r

    # ---- обзор / система ----
    @app.get("/api/system", dependencies=A)
    async def system():
        return await backend.system()

    @app.get("/api/overview", dependencies=A)
    async def overview():
        routes = store.list()
        by_mode = {m: 0 for m in ("direct", "zapret", "vpn", "block")}
        for r in routes:
            by_mode[r.mode] += 1
        nodes = node_views(await backend.vpn_status())
        log = await backend.dns_log(500)
        return {"routes_total": len(routes), "by_mode": by_mode, "manual": sum(r.source == "manual" for r in routes),
                "nodes_alive": sum(n.alive for n in nodes), "nodes_total": len(nodes),
                "dns_errors": sum(q.status in ("servfail", "timeout", "nxdomain") for q in log),
                "dns_total": len(log), "mode": get_mode()}

    # ---- временные правила ----
    def temp_fields(old: Route | None, minutes: int | None) -> tuple[float | None, dict | None]:
        """(expires_at, prev) для правила. Постоянное правило — (None, None); временное запоминает, что было до него."""
        if not minutes:
            return None, None
        if old is None:
            return time.time() + minutes * 60, None
        if old.expires_at:  # продлеваем временное: исходное состояние уже запомнено
            return time.time() + minutes * 60, old.prev
        return time.time() + minutes * 60, {"mode": old.mode, "target": old.target, "policy": old.policy}

    async def expire_routes() -> int:
        now, changed = time.time(), 0
        for r in store.list():
            if r.expires_at and r.expires_at <= now:
                if r.prev and r.prev.get("mode"):
                    store.upsert(Route(domain=r.domain, mode=r.prev["mode"], target=r.prev.get("target"), dns=r.dns,
                                       source="manual", note=r.note, probe=r.probe, policy=r.prev.get("policy", "soft")))
                else:
                    store.delete(r.domain)
                store.add_event("route", f"{r.domain}: временное правило закончилось")
                changed += 1
        if changed:
            await do_apply(quiet=True)
        return changed

    # ---- домены ----
    @app.get("/api/routes", dependencies=A)
    def routes(q: str = "", mode: str | None = None):
        return store.list(q, mode)

    @app.put("/api/routes/{domain}", dependencies=A)
    def put_route(domain: str, body: RouteIn):
        domain = domain.lower().strip()
        if not DOMAIN_RE.match(domain):
            raise HTTPException(422, "bad domain")
        if body.mode == "zapret" and body.target not in backend.zapret_profiles:
            raise HTTPException(422, "unknown zapret profile")
        if body.mode == "vpn" and not valid_vpn_target(body.target):
            raise HTTPException(422, "unknown vpn group")
        if body.dns and body.dns not in [u.name for u in dns_cfg().upstreams]:
            raise HTTPException(422, "unknown dns upstream")
        old = store.get(domain)
        target = body.target if body.mode in ("zapret", "vpn") else None
        exp, prev = temp_fields(old, body.minutes)
        r = store.upsert(Route(domain=domain, mode=body.mode, target=target, dns=body.dns, source="manual", note=body.note,
                               probe=old.probe if old else None, expires_at=exp, prev=prev,
                               policy=body.policy if body.mode == "vpn" else "soft"))
        store.add_event("route", f"{domain} → {body.mode}{':' + target if target else ''}" + (f" на {body.minutes} мин" if body.minutes else ""))
        return r

    @app.put("/api/routes/{domain}/dns", dependencies=A)
    def put_route_dns(domain: str, body: DnsIn):
        """Быстрая смена DNS у домена (из раздела DNS). Если правила нет — создаётся direct."""
        domain = domain.lower().strip()
        if not DOMAIN_RE.match(domain):
            raise HTTPException(422, "bad domain")
        if body.dns and body.dns not in [u.name for u in dns_cfg().upstreams]:
            raise HTTPException(422, "unknown dns upstream")
        r = store.get(domain) or Route(domain=domain, mode="direct")
        r.dns, r.source = body.dns, "manual"
        store.upsert(r)
        store.add_event("dns", f"{domain}: DNS → {body.dns or 'по умолчанию'}")
        return r

    @app.delete("/api/routes/{domain}", dependencies=A)
    def del_route(domain: str):
        if not store.delete(domain.lower()):
            raise HTTPException(404, "not found")
        store.add_event("route", f"{domain}: правило удалено")
        return {"ok": True}

    @app.post("/api/routes/{domain}/probe", dependencies=A)
    async def probe(domain: str):
        r = store.get(domain.lower())
        if not r:
            raise HTTPException(404, "not found")
        r.probe = await backend.probe(r.domain)
        return store.upsert(r)

    # ---- VPN: узлы, подписки, пулы, проверки ----
    def node_views(status: dict) -> list[Node]:
        h, active, spd = vpn_health(), set(status.get("chosen", {}).values()), store.get_setting("vpn_speed", {})
        res = []
        for sp in specs():
            x = h.get(sp["id"], {})
            on = sp.get("enabled", True)
            res.append(Node(id=sp["id"], name=sp["name"], protocol=sp["protocol"], transport=vpnlib.transport_label(sp),
                            server=f"{sp['server']}:{sp['port']}", group=sp.get("group", "main"), alive=on and x.get("state") == "ok",
                            latency_ms=x.get("ms"), selected=sp["name"] in active, enabled=on, sub=sp.get("sub") or "",
                            state=x.get("state", "unknown"), ip_ok=x.get("ip_ok"), kb=x.get("kb", 0), detail=x.get("detail", ""),
                            tested_at=x.get("at"), speed_mbps=spd.get(sp["id"], {}).get("mbps"), speed_at=spd.get(sp["id"], {}).get("at"),
                            speed_detail=spd.get(sp["id"], {}).get("detail", "")))
        return res

    def plan(routes: list[Route] | None = None, extra: tuple[str, str] | None = None) -> list[dict]:
        return vpnlib.plan_groups(specs(), pools(), wanted_groups(routes if routes is not None else store.list(), extra))

    def health_by_name() -> dict[str, dict]:
        h = vpn_health()
        return {x["name"]: h.get(x["id"], {}) for x in specs()}

    async def rebalance(groups: list[dict] | None = None, push: bool = True) -> int:
        """Выбирает активный узел в каждой группе по результатам проверок и закреплениям; при необходимости переключает sing-box."""
        groups = groups if groups is not None else plan()
        hn, sel, pins = health_by_name(), store.get_setting("vpn_selected", {}), store.get_setting("vpn_pins", {})
        changed = 0
        for g in groups:
            cur = sel.get(g["tag"])
            pick = vpnlib.choose(g, hn, cur, pins.get(g["tag"]))
            if pick != cur:
                sel[g["tag"]] = pick
                changed += 1
                if cur:
                    store.add_event("node", f"VPN «{g['tag']}»: {cur} → {pick}")
                if push:
                    await backend.select_node(g["tag"], pick)
        if changed:
            store.set_setting("vpn_selected", sel)
        return changed

    vpn_lock = asyncio.Lock()

    async def run_health(ids: list[str] | None = None) -> dict:
        async with vpn_lock:
            todo = [x for x in specs() if x.get("enabled", True) and (ids is None or x["id"] in ids)]
            if not todo:
                return {}
            res = await backend.node_health(todo, store.get_setting("vpn_test_targets"))
            h, now = vpn_health(), time.time()
            for x in todo:
                new = res.get(x["id"])
                if not new:
                    continue
                old = h.get(x["id"], {}).get("state")
                h[x["id"]] = {**new, "at": now}
                if old and old != new["state"] and "unknown" not in (old, new["state"]):
                    store.add_event("node", f"{x['name']}: {STATE_RU.get(old, old)} → {STATE_RU.get(new['state'], new['state'])}")
            live = {x["id"] for x in specs()}
            store.set_setting("vpn_health", {k: v for k, v in h.items() if k in live})
        await rebalance()
        return res

    speed_job = {"running": False, "done": 0, "total": 0}

    async def run_speed(todo: list[dict]) -> None:
        speed_job.update(running=True, done=0, total=len(todo))
        try:
            for x in todo:
                res = (await backend.node_speed([x])).get(x["id"]) or {"mbps": None, "detail": "нет данных"}
                spd = store.get_setting("vpn_speed", {})
                spd[x["id"]] = {"mbps": res.get("mbps"), "detail": res.get("detail", ""), "at": time.time()}
                live = {s["id"] for s in specs()}
                store.set_setting("vpn_speed", {k: v for k, v in spd.items() if k in live})
                speed_job["done"] += 1
        except Exception as e:  # noqa: BLE001
            store.add_event("node", f"Замер скорости прерван: {e}")
        finally:
            speed_job["running"] = False

    speed_tasks: set = set()

    @app.post("/api/vpn/speed", dependencies=A)
    async def vpn_speed(body: TestIn):
        if speed_job["running"]:
            raise HTTPException(409, "Замер уже идёт")
        h = vpn_health()
        todo = [x for x in specs() if x.get("enabled", True) and (x["id"] in body.ids if body.ids is not None else h.get(x["id"], {}).get("state") == "ok")]
        if not todo:
            raise HTTPException(422, "Нет рабочих узлов для замера: сначала нажмите «Проверить все»")
        speed_job.update(running=True, done=0, total=len(todo))
        task = asyncio.create_task(run_speed(todo))
        speed_tasks.add(task)
        task.add_done_callback(speed_tasks.discard)
        return {"started": len(todo)}

    STATE_RU = {"ok": "работает", "ip_blocked": "адрес заблокирован", "cut": "обрыв на 16–32 КБ", "down": "не отвечает", "unknown": "не проверен"}

    async def refresh_sub(sub: dict) -> dict:
        """Скачивает подписку и обновляет её узлы. Ошибка не стирает старые узлы."""
        try:
            body, info = await subs_mod.fetch(backend, sub["url"])
            fresh, skipped = vpnlib.parse_subscription(body)
        except vpnlib.VpnError as e:
            sub["error"], sub["updated_at"] = str(e), time.time()
            return {"ok": False, "error": str(e)}
        merged, st = subs_mod.merge(specs(), sub, fresh)
        store.set_setting("vpn_nodes", merged)
        sub.update(error="", updated_at=time.time(), count=sum(1 for x in merged if x.get("sub") == sub["id"]), skipped=len(skipped),
                   skipped_why=sorted(set(skipped))[:3], userinfo={k: v for k, v in info.items() if k != "interval_h"})
        store.add_event("node", f"Подписка «{sub['name']}»: +{st['added']} −{st['removed']} (всего {sub['count']})")
        return {"ok": True, **st, "skipped": len(skipped)}

    def save_sub(sub: dict) -> None:
        cur = [x for x in subs() if x["id"] != sub["id"]] + [sub]
        store.set_setting("vpn_subs", sorted(cur, key=lambda x: x["name"].lower()))

    def clean_pools() -> None:
        """Убирает из пулов ссылки на удалённые узлы и подписки."""
        ids, sids = {x["id"] for x in specs()}, {x["id"] for x in subs()}
        out = []
        for pl in pools():
            keep = [m for m in pl["members"] if not ((m.startswith("node:") and m[5:] not in ids) or (m.startswith("sub:") and m[4:] not in sids))]
            out.append({**pl, "members": keep})
        store.set_setting("vpn_pools", out)

    @app.get("/api/vpn", dependencies=A)
    async def vpn_state():
        status = await backend.vpn_status()
        groups = plan()
        sel, pins = store.get_setting("vpn_selected", {}), store.get_setting("vpn_pins", {})
        ex = {p["name"]: p for p in pools()}
        pl_out = []
        for name in vpn_groups():
            tokens, order = vpnlib.pool_def(name, pools())
            pl_out.append({"name": name, "members": tokens, "order": order, "implicit": name not in ex,
                           "count": len(vpnlib.resolve_members(tokens, specs())),
                           "active": {g["policy"]: status.get("chosen", {}).get(g["tag"]) or sel.get(g["tag"]) for g in groups if g["target"] == name}})
        return {"speed": dict(speed_job), "running": status.get("running", False), "interval_min": store.get_setting("vpn_check_min", 20),
                "nodes": node_views(status), "subs": subs(), "pools": pl_out,
                "groups": [{"tag": g["tag"], "target": g["target"], "policy": g["policy"], "active": status.get("chosen", {}).get(g["tag"]) or sel.get(g["tag"]),
                            "pinned": pins.get(g["tag"]), "members": g["members"], "pref": g["pref"]} for g in groups]}

    @app.post("/api/vpn/test", dependencies=A)
    async def vpn_test(body: TestIn):
        res = await run_health(body.ids)
        return {"tested": len(res), **(await vpn_state())}

    @app.put("/api/vpn/settings", dependencies=A)
    def vpn_settings(body: VpnSettingsIn):
        store.set_setting("vpn_check_min", body.check_interval_min)
        return {"ok": True}

    @app.get("/api/nodes", dependencies=A)
    async def nodes():
        return node_views(await backend.vpn_status())

    @app.post("/api/nodes/test", dependencies=A)
    async def nodes_test():
        await run_health(None)
        return node_views(await backend.vpn_status())

    @app.post("/api/nodes/import", dependencies=A)
    async def nodes_import(body: NodeImport):
        if not vpnlib.GROUP_RE.match(body.group):
            raise HTTPException(422, "Группа: латиница, цифры, - и _, до 24 символов")
        try:
            new = vpnlib.parse_input(body.text)
        except vpnlib.VpnError as e:
            raise HTTPException(422, str(e))
        cur = specs()
        names = {x["name"] for x in cur}
        for n in new:
            if body.name and len(new) == 1:
                n["name"] = body.name.strip()[:40]
            base = (n["name"] or "node")[:40]
            name, i = base, 2
            while name in names or name in vpnlib.RESERVED_NAMES or name == body.group:
                name, i = f"{base} {i}", i + 1
            n["name"] = name
            names.add(name)
            n.update(id=uuid.uuid4().hex[:8], group=body.group, enabled=True, sub=None)
            cur.append(n)
        store.set_setting("vpn_nodes", cur)
        store.add_event("node", f"Добавлено узлов: {len(new)} ({', '.join(n['name'] for n in new)})")
        res = await do_apply(quiet=True)
        return {"ok": True, "added": [n["name"] for n in new], "note": res.get("note", "") if isinstance(res, dict) else ""}

    @app.patch("/api/nodes/{nid}", dependencies=A)
    async def nodes_patch(nid: str, body: NodePatch):
        cur = specs()
        n = next((x for x in cur if x["id"] == nid), None)
        if not n:
            raise HTTPException(404, "unknown node")
        if body.group is not None:
            if not vpnlib.GROUP_RE.match(body.group):
                raise HTTPException(422, "Группа: латиница, цифры, - и _, до 24 символов")
            n["group"] = body.group
        if body.name is not None and body.name.strip():
            nm = body.name.strip()
            if nm != n["name"] and (nm in {x["name"] for x in cur} or nm in vpnlib.RESERVED_NAMES):
                raise HTTPException(409, "Такое имя уже есть")
            n["name"] = nm
            n["name_custom"] = True
        if body.enabled is not None:
            n["enabled"] = body.enabled
        store.set_setting("vpn_nodes", cur)
        await do_apply(quiet=True)
        return {"ok": True}

    @app.delete("/api/nodes/{nid}", dependencies=A)
    async def nodes_delete(nid: str):
        cur = specs()
        gone = next((x for x in cur if x["id"] == nid), None)
        if not gone:
            raise HTTPException(404, "unknown node")
        store.set_setting("vpn_nodes", [x for x in cur if x["id"] != nid])
        clean_pools()
        store.add_event("node", f"Узел удалён: {gone['name']}")
        await do_apply(quiet=True)
        return {"ok": True}

    @app.post("/api/nodes/{group}/{name}/select", dependencies=A)
    async def select(group: str, name: str):
        """Закрепить узел в группе (авто-выбор для этой группы отключается, пока не снять закрепление)."""
        g = next((x for x in plan() if x["tag"] == group), None)
        if not g or name not in g["members"]:
            raise HTTPException(404, "unknown node")
        pins = store.get_setting("vpn_pins", {})
        pins[group] = name
        store.set_setting("vpn_pins", pins)
        await rebalance()
        store.add_event("node", f"Группа {group}: закреплён {name}")
        return {"ok": True}

    @app.delete("/api/vpn/pins/{group}", dependencies=A)
    async def unpin(group: str):
        pins = store.get_setting("vpn_pins", {})
        pins.pop(group, None)
        store.set_setting("vpn_pins", pins)
        await rebalance()
        return {"ok": True}

    # подписки
    @app.post("/api/subs", dependencies=A)
    async def subs_add(body: SubIn):
        url = body.url.strip()
        if not re.match(r"^https?://[^\s]+$", url):
            raise HTTPException(422, "Нужна ссылка вида https://…")
        if any(x["url"] == url for x in subs()):
            raise HTTPException(409, "Такая подписка уже добавлена")
        host = urlsplit(url).hostname or "подписка"
        sub = {"id": uuid.uuid4().hex[:8], "name": body.name.strip() or host, "url": url, "interval_h": body.interval_h,
               "exclude": body.exclude.strip(), "enabled": True, "updated_at": 0, "count": 0, "error": "", "skipped": 0}
        try:
            if body.exclude:
                re.compile(body.exclude)
        except re.error:
            raise HTTPException(422, "Фильтр исключения: неверное регулярное выражение")
        res = await refresh_sub(sub)
        if not res["ok"]:
            raise HTTPException(422, res["error"])
        save_sub(sub)
        await do_apply(quiet=True)
        return {**res, "sub": sub}

    @app.patch("/api/subs/{sid}", dependencies=A)
    async def subs_patch(sid: str, body: SubPatch):
        sub = next((x for x in subs() if x["id"] == sid), None)
        if not sub:
            raise HTTPException(404, "unknown subscription")
        for k in ("name", "url", "interval_h", "exclude", "enabled"):
            v = getattr(body, k)
            if v is not None:
                sub[k] = v.strip() if isinstance(v, str) else v
        try:
            re.compile(sub.get("exclude") or "")
        except re.error:
            raise HTTPException(422, "Фильтр исключения: неверное регулярное выражение")
        save_sub(sub)
        if not sub.get("enabled", True):  # выключенная подписка: её узлы не участвуют
            store.set_setting("vpn_nodes", [{**x, "enabled": False} if x.get("sub") == sid else x for x in specs()])
            await do_apply(quiet=True)
        return {"ok": True}

    @app.post("/api/subs/{sid}/refresh", dependencies=A)
    async def subs_refresh(sid: str):
        sub = next((x for x in subs() if x["id"] == sid), None)
        if not sub:
            raise HTTPException(404, "unknown subscription")
        res = await refresh_sub(sub)
        save_sub(sub)
        clean_pools()
        await do_apply(quiet=True)
        return res

    @app.delete("/api/subs/{sid}", dependencies=A)
    async def subs_delete(sid: str):
        sub = next((x for x in subs() if x["id"] == sid), None)
        if not sub:
            raise HTTPException(404, "unknown subscription")
        store.set_setting("vpn_subs", [x for x in subs() if x["id"] != sid])
        store.set_setting("vpn_nodes", [x for x in specs() if x.get("sub") != sid])
        clean_pools()
        store.add_event("node", f"Подписка «{sub['name']}» удалена вместе с узлами")
        await do_apply(quiet=True)
        return {"ok": True}

    # пулы
    @app.put("/api/pools/{name}", dependencies=A)
    async def pools_put(name: str, body: PoolIn):
        if not vpnlib.GROUP_RE.match(name) or name in vpnlib.RESERVED_NAMES:
            raise HTTPException(422, "Имя пула: латиница, цифры, - и _, до 24 символов (auto и direct заняты)")
        ids, sids = {x["id"] for x in specs()}, {x["id"] for x in subs()}
        labels = {x.get("group", "main") for x in specs()}
        for m in body.members:
            ok = (m == "all") or (m.startswith("node:") and m[5:] in ids) or (m.startswith("sub:") and m[4:] in sids) or (m.startswith("group:") and m[6:] in labels)
            if not ok:
                raise HTTPException(422, f"Неизвестный участник пула: {m}")
        store.set_setting("vpn_pools", [x for x in pools() if x["name"] != name] + [{"name": name, "members": body.members, "order": body.order}])
        await do_apply(quiet=True)
        return {"ok": True}

    @app.delete("/api/pools/{name}", dependencies=A)
    async def pools_delete(name: str):
        if not any(x["name"] == name for x in pools()):
            raise HTTPException(404, "unknown pool")
        used = [r.domain for r in store.list() if r.mode == "vpn" and r.target == name]
        if used:
            raise HTTPException(409, f"Пул используют домены ({len(used)}): {', '.join(used[:3])}. Сначала переназначьте их.")
        store.set_setting("vpn_pools", [x for x in pools() if x["name"] != name])
        await do_apply(quiet=True)
        return {"ok": True}

    # ---- удалённый доступ (WireGuard-сервер) ----
    LAN_NETS = ["192.168.50.0/24", "192.168.60.0/24"]

    def wg_cfg() -> dict:
        return store.get_setting("wg", {})

    def wg_peers() -> list[dict]:
        return store.get_setting("wg_peers", [])

    def wg_ensure_keys() -> dict:
        c = wg_cfg()
        if not c.get("private_key"):
            c["private_key"], c["public_key"] = wg.gen_keypair()
        c.setdefault("port", wg.DEFAULT_PORT)
        store.set_setting("wg", c)
        return c

    async def wg_push() -> None:
        c = wg_ensure_keys()
        await backend.wg_write(wg.render_server_conf(c["private_key"], c["port"], wg_peers()))

    async def wg_view() -> dict:
        c, st = wg_cfg(), await backend.wg_state()
        live = wg.parse_dump(st["dump"]) if st["dump"] else {}
        wan = await backend.wan_ip()
        endpoint = c.get("endpoint") or ""
        peers = []
        for p in wg_peers():
            lv = live.get(p["public_key"], {})
            peers.append({"id": p["id"], "name": p["name"], "ip": p["ip"], "mode": p["mode"], "enabled": p.get("enabled", True),
                          "online": lv.get("online", False), "handshake": lv.get("handshake"), "endpoint": lv.get("endpoint", ""),
                          "down": lv.get("tx", 0), "up": lv.get("rx", 0)})  # с точки зрения клиента: скачал = отправил сервер
        return {"installed": st["installed"], "active": st["active"], "port": c.get("port", wg.DEFAULT_PORT), "endpoint": endpoint,
                "wan_ip": wan, "public_ip": wg.is_public_ip(wan) if wan else None, "peers": peers}

    @app.get("/api/remote", dependencies=A)
    async def remote():
        return await wg_view()

    @app.put("/api/remote", dependencies=A)
    async def remote_config(body: RemoteConfigIn):
        c = wg_ensure_keys()
        try:
            if body.endpoint is not None:
                c["endpoint"] = wg.valid_endpoint(body.endpoint) if body.endpoint.strip() else ""
            if body.port is not None:
                c["port"] = wg.valid_port(body.port)
        except wg.WgError as e:
            raise HTTPException(422, str(e))
        store.set_setting("wg", c)
        await wg_push()
        return await wg_view()

    @app.put("/api/remote/power", dependencies=A)
    async def remote_power(body: RemotePowerIn):
        if body.enabled:
            await wg_push()
        await backend.wg_power(body.enabled)
        store.add_event("remote", "Удалённый доступ " + ("включён" if body.enabled else "выключен"))
        return await wg_view()

    @app.post("/api/remote/peers", dependencies=A)
    async def remote_peer_add(body: RemotePeerIn):
        c = wg_ensure_keys()
        endpoint = c.get("endpoint") or await backend.wan_ip()
        if not endpoint:
            raise HTTPException(422, "Сначала укажите адрес мини-ПК снаружи (домен или белый IP)")
        peers = wg_peers()
        try:
            peer, priv = wg.new_peer(peers, body.name, body.mode)
        except wg.WgError as e:
            raise HTTPException(422, str(e))
        peers.append(peer)
        store.set_setting("wg_peers", peers)
        await wg_push()
        text = wg.client_conf(peer, priv, c["public_key"], endpoint, c["port"], LAN_NETS)
        store.add_event("remote", f"Добавлен клиент {peer['name']} ({peer['ip']})")
        # приватный ключ клиента отдаётся один раз и нигде не сохраняется
        return {"id": peer["id"], "name": peer["name"], "config": text, "qr": wg.qr_data_uri(text)}

    @app.patch("/api/remote/peers/{pid}", dependencies=A)
    async def remote_peer_patch(pid: str, body: RemotePeerPatch):
        peers = wg_peers()
        p = next((x for x in peers if x["id"] == pid), None)
        if not p:
            raise HTTPException(404, "unknown peer")
        if body.name is not None and body.name.strip():
            nm = " ".join(body.name.split())
            if any(x["name"].lower() == nm.lower() and x["id"] != pid for x in peers):
                raise HTTPException(409, "Такое имя уже есть")
            p["name"] = nm
        if body.enabled is not None:
            p["enabled"] = body.enabled
        store.set_setting("wg_peers", peers)
        await wg_push()
        return await wg_view()

    @app.delete("/api/remote/peers/{pid}", dependencies=A)
    async def remote_peer_del(pid: str):
        peers = wg_peers()
        gone = next((x for x in peers if x["id"] == pid), None)
        if not gone:
            raise HTTPException(404, "unknown peer")
        store.set_setting("wg_peers", [x for x in peers if x["id"] != pid])
        await wg_push()
        store.add_event("remote", f"Клиент удалён: {gone['name']}")
        return await wg_view()

    # ---- DNS ----
    @app.get("/api/dns/config", dependencies=A)
    def get_dns_config():
        return dns_cfg()

    @app.put("/api/dns/config", dependencies=A)
    def put_dns_config(cfg: DnsConfig):
        names = [u.name for u in cfg.upstreams]
        if len(set(names)) != len(names):
            raise HTTPException(422, "duplicate upstream name")
        if not any(u.enabled for u in cfg.upstreams):
            raise HTTPException(422, "need at least one enabled upstream")
        for old in dns_cfg().upstreams:
            if old.name not in names:
                store.clear_dns(old.name)
        for u in cfg.upstreams:
            if not u.enabled:
                pass  # привязки доменов сохраняем: при рендере такие домены идут через общие
        store.set_setting("dns", cfg.model_dump())
        backend.set_dns(cfg)
        store.add_event("dns", f"DNS: серверов {sum(u.enabled for u in cfg.upstreams)}, режим {cfg.mode}")
        return cfg

    @app.post("/api/dns/test", dependencies=A)
    async def dns_test():
        return await backend.dns_test(dns_cfg())

    @app.get("/api/dns/queries", dependencies=A)
    async def dns_queries(limit: int = Query(100, le=1000), status: str = "", client: str = "", q: str = "", errors: bool = False):
        log = await backend.dns_log(3000)
        res = []
        for x in log:
            if errors and x.status in ("ok", "blocked"):
                continue
            if status and x.status != status:
                continue
            if client and client not in (x.client, x.client_name):
                continue
            if q and q.lower() not in x.domain:
                continue
            res.append(x)
            if len(res) >= limit:
                break
        return res

    @app.get("/api/dns/stats", dependencies=A)
    async def dns_stats():
        log = await backend.dns_log(3000)
        per: dict[str, list] = defaultdict(list)
        err = Counter()
        for x in log:
            per[x.upstream].append(x)
            if x.status in ("servfail", "timeout", "nxdomain"):
                err[x.upstream] += 1
        upstreams = []
        for name, items in per.items():
            real = [i.ms for i in items if i.status == "ok" and not i.cached and i.ms is not None]
            upstreams.append({"name": name, "queries": len(items), "errors": err[name],
                              "avg_ms": round(sum(real) / len(real)) if real else None})
        total = len(log)
        by_status = Counter(x.status for x in log)
        dom_err = Counter(x.domain for x in log if x.status in ("servfail", "timeout", "nxdomain"))
        return {"total": total, "by_status": dict(by_status), "cached": sum(x.cached for x in log),
                "upstreams": sorted(upstreams, key=lambda u: -u["queries"]),
                "top_clients": [{"client": k, "queries": v} for k, v in Counter(x.client_name or x.client for x in log).most_common(5)],
                "top_errors": [{"domain": k, "count": v} for k, v in dom_err.most_common(5)],
                "note": await backend.dns_log_status()}

    # ---- zapret ----
    @app.get("/api/zapret", dependencies=A)
    async def zapret():
        info = await backend.zapret_info()
        cnt = Counter(r.target for r in store.list() if r.mode == "zapret")
        for p in info["profiles"]:
            p["domains"] = cnt.get(p["name"], 0)
        return info

    @app.post("/api/zapret/selfcheck", dependencies=A)
    async def zapret_selfcheck():
        """Пошаговая проверка, почему zapret может «не работать»: служба, правила nft, конфиг, списки, живой трафик."""
        rs = [r for r in store.list() if r.mode == "zapret"]
        return {"checks": await backend.zapret_selfcheck(dict(Counter(r.target for r in rs)))}

    @app.post("/api/zapret/check", dependencies=A)
    async def zapret_check():
        r = await backend.zapret_check()
        store.add_event("zapret", "Проверка обновлений: " + (f"доступна {r['latest']}" if r["update_available"] else "актуальная версия"))
        return r

    @app.post("/api/zapret/update", dependencies=A)
    async def zapret_update():
        r = await backend.zapret_update()
        store.add_event("zapret", f"Обновлён до {r['version']}")
        return r

    @app.post("/api/zapret/restart", dependencies=A)
    async def zapret_restart():
        r = await backend.zapret_restart()
        store.add_event("zapret", "Перезапуск службы")
        return r

    # ---- устройства ----
    @app.get("/api/devices", dependencies=A)
    async def devices():
        pol = store.policies()
        out = await backend.devices()
        names = store.get_setting("device_names", {})
        for d in out:
            d.policy = pol.get(d.mac, "smart")
            d.auto_name = d.name
            if names.get(d.mac):
                d.name, d.renamed = names[d.mac], True
        return out

    @app.put("/api/devices/{mac}/name", dependencies=A)
    async def device_name(mac: str, body: NameIn):
        mac = mac.lower()
        names = store.get_setting("device_names", {})
        name = " ".join(body.name.split())
        if name:
            names[mac] = name
        else:
            names.pop(mac, None)
        store.set_setting("device_names", names)
        return {"ok": True, "name": name}

    @app.put("/api/devices/{mac}/policy", dependencies=A)
    async def device_policy(mac: str, body: PolicyIn):
        mac = mac.lower()
        dev = next((d for d in await backend.devices() if d.mac == mac), None)
        if not dev:
            raise HTTPException(404, "unknown device")
        store.set_policy(mac, body.policy)
        store.add_event("device", f"{dev.name}: {'без обхода' if body.policy == 'direct' else 'умный режим'}")
        return {"ok": True, "policy": body.policy}

    # ---- события ----
    @app.get("/api/events", dependencies=A)
    def events(limit: int = Query(100, le=500), kind: str | None = None):
        return store.events(limit, kind)

    # ---- применить ----
    async def do_apply(quiet: bool = False):
        pol = store.policies()
        direct = [d.ip for d in await backend.devices() if pol.get(d.mac) == "direct"]
        routes_now = store.list()
        sp = specs()
        tgc = store.get_setting("telegram", {"enabled": False, "group": "auto"})
        ip_route, tg_extra = None, None
        if tgc.get("enabled") and tgc.get("group") in vpn_groups():
            have = {r.domain for r in routes_now}
            routes_now = routes_now + [Route(domain=d, mode="vpn", target=tgc["group"], source="auto", note="Telegram")
                                       for d in tg.TG_DOMAINS if d not in have]
            tg_extra = (tgc["group"], "soft")
            ip_route = (vpnlib.group_tag(tgc["group"], "soft"), tg.TG_CIDRS)
        groups = plan(routes_now, tg_extra)
        tags = {g["tag"] for g in groups}
        await rebalance(groups, push=False)  # дефолт selector'ов в конфиге = то, что выбрали по проверкам

        def tag_of(r: Route) -> str:
            return vpnlib.group_tag(r.target, r.policy)
        vpn_ok = [r for r in routes_now if r.mode == "vpn" and valid_vpn_target(r.target) and tag_of(r) in tags]
        # в рендер правил идёт тег группы вместо названия пула; домены VPN-правил без рабочих узлов не заворачиваем
        render_routes = [r.model_copy(update={"target": tag_of(r)}) if r in vpn_ok else r for r in routes_now if r.mode != "vpn" or r in vpn_ok]
        files = render_all(render_routes, dns_cfg(), direct, current_mode()["mode"])
        secret = store.get_setting("clash_secret")
        if not secret:
            secret = secrets.token_hex(16)
            store.set_setting("clash_secret", secret)
        cfg = vpnlib.render_config(sp, groups, store.get_setting("vpn_selected", {}), secret, f"{s.singbox_dir}", ip_route,
                                   {tag_of(r) for r in vpn_ok})
        files["singbox/config.json"] = json.dumps(cfg, indent=2, ensure_ascii=False)
        files["policy/tg-vpn"] = "1" if ip_route else "0"
        xcfg = vpnlib.render_xray(sp)
        files["xray/config.json"] = json.dumps(xcfg, indent=2, ensure_ascii=False) if xcfg else ""
        files["dnsmasq/netpanel-vpn.conf"] = vpnlib.render_dnsmasq(
            [r.domain for r in vpn_ok if "/" not in r.domain and not r.domain.replace(".", "").isdigit()])
        files["dnsmasq/netpanel-vpn.conf"] += vpnlib.render_dnsmasq_dns(routes_now, dns_cfg())
        for rel, content in files.items():
            path = os.path.join(s.out_dir, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if rel in ("singbox/config.json", "xray/config.json") else 0o644)
            with os.fdopen(fd, "w") as f:
                f.write(content)
        res = await backend.apply(files)
        if not quiet:
            store.add_event("apply", f"Применено: {len(files)} файлов")
        return res

    # ---- Telegram через VPN (по IP-подсетям + домены) ----
    def tg_state():
        c = store.get_setting("telegram", {"enabled": False, "group": "auto"})
        groups = vpn_groups()
        return {"enabled": bool(c.get("enabled")), "group": c.get("group", "auto"), "groups": groups,
                "active": bool(c.get("enabled")) and c.get("group") in groups, "cidrs": tg.TG_CIDRS, "domains": tg.TG_DOMAINS}

    @app.get("/api/telegram", dependencies=A)
    def telegram_get():
        return tg_state()

    @app.put("/api/telegram", dependencies=A)
    async def telegram_put(body: TelegramIn):
        if body.enabled and body.group not in vpn_groups():
            raise HTTPException(400, "Сначала добавьте VPN-узел: без него Telegram некуда направить")
        store.set_setting("telegram", {"enabled": body.enabled, "group": body.group})
        store.add_event("apply", f"Telegram через VPN: {'включён (' + body.group + ')' if body.enabled else 'выключен'}")
        res = await do_apply(quiet=True)
        return {**tg_state(), "note": res.get("note", "")}

    # ---- звонки (UDP/STUN) через zapret ----
    @app.get("/api/zapret/calls", dependencies=A)
    async def calls_get():
        from .zapret2 import load_calls
        return {"active": await backend.zapret_calls(), "catalog": [{"id": c["id"], "title": c["title"]} for c in load_calls()]}

    @app.put("/api/zapret/calls", dependencies=A)
    async def calls_put(body: CallsIn):
        from .zapret2 import load_calls
        if body.strategy and body.strategy not in {c["id"] for c in load_calls()}:
            raise HTTPException(400, "Неизвестная стратегия")
        try:
            await backend.zapret_set_calls(body.strategy)
        except NotAvailable as e:
            raise HTTPException(409, str(e))
        store.add_event("apply", f"Звонки через zapret: {body.strategy or 'выключено'}")
        return await calls_get()

    # ---- Telegram через tg-ws-proxy: прозрачный режим, настраивать Telegram на устройствах не нужно ----
    IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")

    def tgws_env(cfg: dict, ifaces: list[str]) -> dict[str, str]:
        env = {"TG_TRANSPARENT": "true", "TG_TRANSPARENT_INTERFACE": ",".join(ifaces), "TG_PORT": "1443"}
        if cfg.get("mode") == "cf":
            env.update({"TG_DEFAULT_DOMAINS": "true", "TG_CF_PRIORITY": "true"})
        return env

    async def tgws_view(note: str = ""):
        c = store.get_setting("tgws", {"enabled": False, "mode": "ws", "interfaces": ""})
        st = await backend.tgws_state()
        return {"enabled": bool(c.get("enabled")), "mode": c.get("mode", "ws"), "interfaces": c.get("interfaces", ""),
                "installed": st["installed"], "running": st["running"], "detected": st["ifaces"], "log": st["log"], "note": note}

    @app.get("/api/tgws", dependencies=A)
    async def tgws_get():
        return await tgws_view()

    @app.put("/api/tgws", dependencies=A)
    async def tgws_put(body: TgwsIn):
        names = [x.strip() for x in body.interfaces.split(",") if x.strip()]
        if not all(IFACE_RE.match(x) for x in names):
            raise HTTPException(400, "Имя интерфейса: буквы, цифры, . _ : - (до 15 символов)")
        ifaces = names or (await backend.tgws_state())["ifaces"]
        if body.enabled and not ifaces:
            raise HTTPException(400, "Не удалось определить LAN-интерфейс: впишите его имя (например br-lan или enp2s0)")
        cfg = {"enabled": body.enabled, "mode": body.mode, "interfaces": ",".join(names)}
        try:
            await backend.tgws_apply(body.enabled, tgws_env(cfg, ifaces))
        except NotAvailable as e:
            raise HTTPException(409, str(e))
        store.set_setting("tgws", cfg)
        note = ""
        tgv = store.get_setting("telegram", {})
        if body.enabled and tgv.get("enabled"):  # два перехвата Telegram одновременно не нужны
            store.set_setting("telegram", {**tgv, "enabled": False})
            await do_apply(quiet=True)
            note = "Режим «Telegram через VPN» выключен: теперь Telegram идёт через tg-ws-proxy"
        store.add_event("apply", f"tg-ws-proxy: {'включён (' + body.mode + ')' if body.enabled else 'выключен'}")
        return await tgws_view(note)

    @app.post("/api/tgws/check", dependencies=A)
    async def tgws_check():
        c = store.get_setting("tgws", {"enabled": False, "mode": "ws", "interfaces": ""})
        ifaces = [x for x in c.get("interfaces", "").split(",") if x] or (await backend.tgws_state())["ifaces"] or ["br-lan"]
        try:
            return await backend.tgws_check(tgws_env(c, ifaces))
        except NotAvailable as e:
            raise HTTPException(409, str(e))

    @app.post("/api/apply", dependencies=A)
    async def apply():
        return await do_apply()

    # ---- автоподбор стратегии zapret ----
    tune_lock = asyncio.Lock()

    @app.post("/api/routes/{domain}/autotune", dependencies=A)
    async def autotune(domain: str, body: AutotuneIn | None = None):
        """Находит стратегию, при которой сайт реально открывается (включая проверку 32 КБ).
        Сначала без обхода, затем стратегии по очереди; сначала те, что чаще срабатывали."""
        domain = domain.lower().strip()
        if not DOMAIN_RE.match(domain):
            raise HTTPException(422, "bad domain")
        profiles = list(backend.zapret_profiles)
        if not profiles:
            raise NotAvailable("Нет доступных стратегий zapret")
        if tune_lock.locked():
            raise HTTPException(409, "Подбор уже идёт, дождитесь окончания")
        async with tune_lock:
            orig = store.get(domain)
            exp, prev = temp_fields(orig, body.minutes if body else None)
            scores = store.get_setting("zapret_scores", {})
            order = sorted(profiles, key=lambda p: (-scores.get(p, 0), profiles.index(p)))
            trace: list[dict] = []

            async def attempt(mode: str, target: str | None):
                store.upsert(Route(domain=domain, mode=mode, target=target, dns=orig.dns if orig else None,
                                   source=orig.source if orig else "manual", note=orig.note if orig else "",
                                   expires_at=exp if mode == "zapret" else None, prev=prev if mode == "zapret" else None))
                await do_apply(quiet=True)
                await asyncio.sleep(s.tune_settle)
                pr = await backend.probe(domain)
                trace.append({"strategy": target or "direct", "ok": pr.ok, "ms": pr.ms, "kb": pr.kb, "detail": pr.detail})
                return pr

            async def finish(mode: str, target: str | None, pr, text: str):
                r = store.get(domain)
                r.probe = pr
                store.upsert(r)
                store.add_event("zapret", f"{domain}: {text}")
                return {"ok": True, "mode": mode, "strategy": target, "trace": trace, "message": text}

            pr = await attempt("direct", None)
            if pr.ok:
                return await finish("direct", None, pr, "открывается и без обхода — оставлен напрямую")
            for p in order:
                pr = await attempt("zapret", p)
                if pr.ok:
                    scores[p] = scores.get(p, 0) + 1
                    store.set_setting("zapret_scores", scores)
                    return await finish("zapret", p, pr, f"подобрана стратегия {p}")
            # ничего не помогло: возвращаем всё как было
            if orig:
                store.upsert(orig)
            else:
                store.delete(domain)
            await do_apply(quiet=True)
            store.add_event("zapret", f"{domain}: ни одна стратегия не помогла")
            return {"ok": False, "mode": orig.mode if orig else None, "strategy": None, "trace": trace,
                    "message": "Ни одна стратегия zapret не помогла. Для этого сайта нужен VPN."}

    @app.websocket("/api/connections")
    async def ws_conns(ws: WebSocket, token: str = ""):
        if not hmac.compare_digest(token, s.token):
            await ws.close(code=4401)
            return
        await ws.accept()
        try:
            async for batch in backend.connections():
                routes = {r.domain: r for r in store.list()}
                for c in batch:
                    if c.rule:
                        continue
                    host = c.host.split(":")[0]
                    parts = host.split(".")
                    r = next((routes[".".join(parts[i:])] for i in range(len(parts)) if ".".join(parts[i:]) in routes), None)
                    if r is None or r.mode == "direct":
                        c.rule, c.chain = ("direct", "direct") if r is None else (f"direct ({r.domain})", "direct")
                    elif r.mode == "zapret":
                        c.rule, c.chain = f"zapret:{r.target} ({r.domain})", "zapret2"
                    else:
                        c.rule, c.chain = f"vpn:{r.target} ({r.domain})", "sing-box"
                await ws.send_json([c.model_dump() for c in batch])
        except (WebSocketDisconnect, RuntimeError):
            pass

    web = s.web_dir or os.path.join(s.release_root, "web")
    if os.path.isfile(os.path.join(web, "index.html")):
        app.mount("/", StaticFiles(directory=web, html=True), name="web")  # интерфейс обновляется вместе с сервером

    return app


def seed(store: Store):
    now = time.time()
    rows = [
        ("youtube.com", "zapret", "yt-split", None, "auto", True, 120),
        ("googlevideo.com", "zapret", "yt-split", None, "auto", True, 95),
        ("discord.com", "zapret", "tls-fake", "doh-cloudflare", "auto", True, 210),
        ("telegram.org", "vpn", "finland", None, "auto", True, 160),
        ("openai.com", "vpn", "finland", "doh-quad9", "manual", True, 180),
        ("rutracker.org", "vpn", "auto", None, "auto", False, None),
        ("ya.ru", "direct", None, "provider", "auto", True, 14),
        ("vk.com", "direct", None, None, "auto", True, 22),
        ("github.com", "direct", None, None, "manual", True, 70),
    ]
    for d, m, t, dns, src, ok, ms in rows:
        store.upsert(Route(domain=d, mode=m, target=t, dns=dns, source=src, probe=Probe(ok=ok, ms=ms, at=now)))
    store.set_setting("vpn_nodes", [
        {"id": "demo0001", "name": "fi-vless-reality", "protocol": "vless", "server": "hel.example", "port": 443, "group": "finland", "enabled": True,
         "p": {"uuid": "11111111-1111-1111-1111-111111111111", "network": "tcp", "security": "reality", "flow": "xtls-rprx-vision", "sni": "x.com",
               "fp": "chrome", "pbk": "AAAA", "sid": "01"}},
        {"id": "demo0002", "name": "fi-ws", "protocol": "vless", "server": "hel.example", "port": 443, "group": "finland", "enabled": True,
         "p": {"uuid": "11111111-1111-1111-1111-111111111111", "network": "ws", "security": "tls", "sni": "hel.example", "path": "/ws", "host": "hel.example"}},
        {"id": "demo0003", "name": "de-http", "protocol": "http", "server": "de.example", "port": 8080, "group": "main", "enabled": True,
         "p": {"username": "", "password": "", "tls": False}},
    ])
    store.add_event("system", "Панель запущена (тестовый режим)")


app = None


def get_app():
    global app
    if app is None:
        app = create_app()
    return app
