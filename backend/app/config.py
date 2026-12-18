import os
from dataclasses import dataclass, field
from pathlib import Path

# корень текущего релиза: <root>/backend/app/config.py -> <root>
RELEASE_ROOT = Path(__file__).resolve().parents[2]


def _b(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    mode: str = os.getenv("PANEL_MODE", "mock")  # mock | real
    token: str = os.getenv("PANEL_TOKEN", "dev-token")
    db_path: str = os.getenv("PANEL_DB", "panel.db")
    out_dir: str = os.getenv("PANEL_OUT", "./generated")
    singbox_api: str = os.getenv("SINGBOX_API", "http://127.0.0.1:9090")
    singbox_secret: str = os.getenv("SINGBOX_SECRET", "")
    adguard_api: str = os.getenv("ADGUARD_API", "http://127.0.0.1:3000")
    adguard_user: str = os.getenv("ADGUARD_USER", "")
    adguard_pass: str = os.getenv("ADGUARD_PASS", "")
    # --- обновления и установка ---
    release_root: str = os.getenv("PANEL_ROOT", str(RELEASE_ROOT))
    base_dir: str = os.getenv("PANEL_BASE", "")  # /opt/netpanel; пусто = обновление недоступно (запуск из папки)
    var_dir: str = os.getenv("PANEL_VAR", ".")  # служебные файлы обновления
    update_url: str = os.getenv("PANEL_UPDATE_URL", "")
    update_pubkey: str = os.getenv("PANEL_UPDATE_PUBKEY", "")  # base64 Ed25519; если задан — подпись обязательна
    update_allow_http: bool = field(default_factory=lambda: _b("PANEL_UPDATE_ALLOW_HTTP"))
    update_check_hours: float = float(os.getenv("PANEL_UPDATE_CHECK_HOURS", "6"))
    web_dir: str = os.getenv("PANEL_WEB", "")  # по умолчанию <release_root>/web
    watch_interval: float = float(os.getenv("PANEL_WATCH_INTERVAL", "5"))
    dns_log: str = os.getenv("PANEL_DNS_LOG", "/var/log/dnsmasq.log")
    tune_settle: float = float(os.getenv("PANEL_TUNE_SETTLE", "0.8"))  # пауза после перезагрузки списков перед проверкой
    singbox_dir: str = os.getenv("PANEL_SINGBOX_DIR", "/var/lib/netpanel/singbox")
    xray_dir: str = os.getenv("PANEL_XRAY_DIR", "/var/lib/netpanel/xray")
    dnsmasq_vpn_conf: str = os.getenv("PANEL_DNSMASQ_VPN", "/etc/dnsmasq.d/netpanel-vpn.conf")
    wg_dir: str = os.getenv("PANEL_WG_DIR", "/var/lib/netpanel/wg")
    vpn_first_delay: float = 20.0  # пауза перед первой проверкой узлов после старта, сек
    vpn_loop_interval: float = 180.0  # период фонового цикла VPN, сек
    tgws_env: str = os.getenv("PANEL_TGWS_ENV", "/var/lib/netpanel/tgws.env")
    zapret_dir: str = os.getenv("PANEL_ZAPRET_DIR", "/opt/zapret2")
    bypass_services: str = "zapret2,sing-box"  # службы обхода (имена systemd-юнитов)
    self_restart: bool = field(default_factory=lambda: _b("PANEL_SELF_RESTART", "1"))


def get_settings() -> Settings:
    return Settings()
