def render_policy(direct_devices: list[str], mode: str) -> dict[str, str]:
    """Устройства, которым обход выключен (чистая сеть), и глобальный режим."""
    return {
        "policy/direct-devices.txt": "\n".join(sorted(direct_devices)) + ("\n" if direct_devices else ""),
        "policy/mode": mode + "\n",
    }
