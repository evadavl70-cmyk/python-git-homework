"""Учебный мониторинг Suricata + VirusTotal. Автор: Давлетшина Ева."""

import argparse
import ipaddress
import json
import logging
import math
import os
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests


ROOT = Path(__file__).resolve().parent
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses"
LEVELS = ("Низкий", "Средний", "Высокий", "Критический")
LOGGER = logging.getLogger("threat_monitor")
REPORT_FIELDS = [
    "ip", "event_count", "dns_requests", "max_dns_per_minute", "alerts",
    "vt_malicious", "vt_suspicious", "source_suricata", "source_vt",
    "risk_score", "risk_level", "risk_complete", "is_threat", "response",
    "notification_status",
]


def load_config(path):
    """Загрузить настройки; наличия секретов в примере не требуется."""
    with (ROOT / "config.example.json").open(encoding="utf-8") as file:
        settings = json.load(file)
    if path.exists():
        try:
            with path.open(encoding="utf-8-sig") as file:
                overrides = json.load(file)
            if not isinstance(overrides, dict):
                raise ValueError("ожидается объект JSON")
            settings.update(overrides)
        except (OSError, ValueError) as error:
            LOGGER.warning("Некорректный config, использую настройки по умолчанию: %s", error)
    # Переменные окружения имеют преимущество перед локальным config.json.
    for field in ("virustotal_api_key", "telegram_bot_token", "telegram_chat_id"):
        settings[field] = os.environ.get(field.upper(), settings.get(field, ""))
    return settings


def load_suricata(path):
    """Прочитать EVE JSONL, пропуская отдельные поврежденные записи."""
    records = []
    try:
        with Path(path).open(encoding="utf-8-sig", errors="replace") as file:
            for number, line in enumerate(file, 1):
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                    if not isinstance(item, dict):
                        raise ValueError("строка не является объектом")
                    # EVE хранит IP и отметку времени как скалярные строки.
                    # Массив или объект нельзя принять даже при корректном содержимом.
                    if not isinstance(item["src_ip"], str):
                        raise ValueError("src_ip должен быть строкой")
                    if not isinstance(item["timestamp"], str):
                        raise ValueError("timestamp должен быть строкой")
                    ip = str(ipaddress.ip_address(item["src_ip"]))
                    timestamp = pd.to_datetime(item["timestamp"], utc=True, errors="raise")
                    if pd.isna(timestamp):
                        raise ValueError("время отсутствует")
                    dns = item.get("dns") or {}
                    is_dns = (item.get("event_type") == "dns" and
                              isinstance(dns, dict) and dns.get("type") in ("query", "request"))
                    records.append({
                        "ip": ip, "timestamp": timestamp,
                        "is_dns": int(is_dns),
                        "is_alert": int(item.get("event_type") == "alert"),
                    })
                except (ValueError, KeyError, TypeError, OverflowError) as error:
                    LOGGER.warning("Пропущена строка журнала %d: %s", number, error)
    except OSError as error:
        LOGGER.error("Не удалось прочитать Suricata: %s", error)
    LOGGER.info("Прочитано корректных событий Suricata: %d", len(records))
    return records


def aggregate_events(records):
    """Сгруппировать события по IP и найти максимум DNS-запросов в минуту."""
    if not records:
        return []
    frame = pd.DataFrame(records)
    summary = frame.groupby("ip").agg(
        event_count=("ip", "size"),
        dns_requests=("is_dns", "sum"),
        alerts=("is_alert", "sum"),
    )
    queries = frame[frame["is_dns"] == 1].copy()
    queries["minute"] = queries["timestamp"].dt.floor("min")
    dns_peak = queries.groupby(["ip", "minute"]).size().groupby(level=0).max()
    summary["max_dns_per_minute"] = dns_peak.reindex(summary.index).fillna(0).astype(int)
    result = []
    for ip, row in summary.iterrows():
        result.append({"ip": ip, **{key: int(value) for key, value in row.items()}})
    return sorted(result, key=lambda row: (-row["event_count"], row["ip"]))


@contextmanager
def demo_api(path):
    """Локальный HTTP-сервис с синтетическими ответами формата VirusTotal."""
    with Path(path).open(encoding="utf-8-sig") as file:
        fixtures = json.load(file)
    if not isinstance(fixtures, dict):
        raise ValueError("неверный формат демонстрационных данных")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            prefix = "/api/v3/ip_addresses/"
            ip = unquote(self.path[len(prefix):]) if self.path.startswith(prefix) else ""
            if ip not in fixtures:
                self.send_error(404)
                return
            data = json.dumps(fixtures[ip]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt, *args):
            LOGGER.debug("Учебный HTTP API: " + fmt, *args)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:{}/api/v3/ip_addresses".format(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def query_virustotal(ip, base_url, timeout, api_key=""):
    """Получить репутацию IP; None означает, что сведения недоступны."""
    headers = {"accept": "application/json"}
    if api_key:
        headers["x-apikey"] = api_key
    try:
        response = requests.get(f"{base_url}/{ip}", headers=headers, timeout=timeout)
        if response.status_code == 429:
            LOGGER.warning("API: лимит запросов (429), IP %s", ip)
            return None
        response.raise_for_status()
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        malicious, suspicious = stats["malicious"], stats["suspicious"]
        if any(type(value) is not int or value < 0 for value in (malicious, suspicious)):
            raise ValueError("счетчики должны быть неотрицательными целыми числами")
        return {"malicious": malicious, "suspicious": suspicious}
    except requests.Timeout:
        LOGGER.warning("API: превышение времени ожидания, IP %s", ip)
    except requests.RequestException:
        LOGGER.warning("API недоступен или вернул HTTP-ошибку, IP %s", ip)
    except (ValueError, KeyError, TypeError, OverflowError):
        LOGGER.warning("API: некорректный ответ для IP %s", ip)
    return None


def calculate_risk(dns_peak, alerts, reputation, settings):
    """Взвешенная модель риска: 40% DNS, 25% IDS, 35% репутация."""
    dns_factor = min(dns_peak / settings["dns_threshold"], 1)
    alert_factor = min(alerts / settings["alert_limit"], 1)
    detections = sum(reputation.values()) if reputation is not None else 0
    vt_factor = min(detections / settings["reputation_limit"], 1)
    score = round(40 * dns_factor + 25 * alert_factor + 35 * vt_factor, 2)
    level = LEVELS[3] if score >= 75 else LEVELS[2] if score >= 50 else LEVELS[1] if score >= 25 else LEVELS[0]
    return score, level


def assess_ip(event, reputation, settings, source):
    """Объединить сведения об IP и определить наличие признаков угрозы."""
    score, level = calculate_risk(event["max_dns_per_minute"], event["alerts"], reputation, settings)
    detections = sum(reputation.values()) if reputation is not None else 0
    is_threat = (event["max_dns_per_minute"] >= settings["dns_threshold"]
                 or event["alerts"] > 0 or detections > 0)
    return {
        **event, "vt_malicious": reputation["malicious"] if reputation is not None else None,
        "vt_suspicious": reputation["suspicious"] if reputation is not None else None,
        "source_suricata": "Suricata EVE JSONL",
        "source_vt": source if reputation is not None else "unavailable",
        "risk_score": score, "risk_level": level,
        "risk_complete": reputation is not None, "is_threat": is_threat,
    }


def notify_telegram(message, settings):
    """Опциональная отправка уведомления; без реквизитов только имитация."""
    token = settings.get("telegram_bot_token")
    chat_id = settings.get("telegram_chat_id")
    if not settings.get("send_telegram") or not token or not chat_id:
        LOGGER.info("[ИМИТАЦИЯ УВЕДОМЛЕНИЯ] %s", message)
        return "simulated"
    try:
        response = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": message}, timeout=settings["api_timeout"],
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            raise ValueError("отправка отклонена")
        return "sent"
    except (requests.RequestException, ValueError, TypeError):
        # Не журналируем URL или исключение, чтобы токен не попал в журнал.
        LOGGER.warning("Telegram недоступен, уведомление сохранено в журнале: %s", message)
        return "failed_logged"


def respond(row, settings):
    """Реагирование только имитирует блокировку; firewall не изменяется."""
    level, ip = row["risk_level"], row["ip"]
    message = f"IP {ip}: {level}, риск {row['risk_score']:.2f}/100"
    if not row["risk_complete"]:
        message += " (неполная оценка: нет данных API)"
    if not row["is_threat"]:
        LOGGER.info("Нет признаков угрозы: %s", message)
        return "no_action", "not_required"
    if level == "Критический":
        LOGGER.warning("[ИМИТАЦИЯ БЛОКИРОВКИ] %s", message)
        return "simulated_block_and_notify", notify_telegram(message, settings)
    if level in ("Высокий", "Средний"):
        LOGGER.warning("[УГРОЗА] %s", message)
        return "notify", notify_telegram(message, settings)
    LOGGER.info("[ЗАПИСЬ В ЖУРНАЛ] %s", message)
    return "log", "not_required"


def correlate(events, settings, base_url=None):
    """Сопоставить результаты API и логи по одному и тому же IP."""
    results = []
    queried = 0
    mode = settings["mode"]
    # В demo проверяем все IP; в live — только глобальные адреса, не PII.
    for event in events:
        ip = event["ip"]
        reputation = None
        can_query = base_url is not None
        if mode == "live":
            can_query = (can_query and ipaddress.ip_address(ip).is_global and
                         queried < settings["max_api_ips"])
        if can_query:
            if mode == "live" and queried:
                time.sleep(settings["api_delay"])
            reputation = query_virustotal(
                ip, base_url, settings["api_timeout"],
                settings["virustotal_api_key"] if mode == "live" else "",
            )
            queried += 1
        row = assess_ip(event, reputation, settings, "VirusTotal live" if mode == "live" else "VirusTotal demo API (synthetic)")
        row["response"], row["notification_status"] = respond(row, settings)
        results.append(row)
    return sorted(results, key=lambda row: (-row["risk_score"], row["ip"]))


def save_outputs(rows, settings, output_dir):
    """Записать отчет и два графика; работает также при отсутствии угроз."""
    frame = pd.DataFrame(rows, columns=REPORT_FIELDS)
    output_dir.mkdir(parents=True, exist_ok=True)
    if settings["report_format"] == "csv":
        report_path = output_dir / "report.csv"
        frame.to_csv(report_path, index=False, encoding="utf-8-sig")
    else:
        report_path = output_dir / "report.json"
        report = {
            "mode": settings["mode"],
            "data_notice": "Синтетические ответы API в учебном режиме; не реальные индикаторы компрометации." if settings["mode"] == "demo" else "Результаты live API и журнала; неполные оценки являются нижней границей.",
            "total_ips": len(rows), "threats": sum(row["is_threat"] for row in rows),
            "risk_model": "40*min(DNS/threshold,1)+25*min(alerts/alert_limit,1)+35*min(VT/reputation_limit,1)",
            "thresholds": {key: settings[key] for key in ("dns_threshold", "alert_limit", "reputation_limit")},
            "results": rows,
        }
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    top = frame.sort_values(["event_count", "ip"], ascending=[False, True]).head(5)
    fig, ax = plt.subplots(figsize=(9, 5), dpi=140)
    if top.empty:
        ax.text(0.5, 0.5, "Нет корректных событий", ha="center", va="center", transform=ax.transAxes)
    else:
        bars = ax.barh(top["ip"], top["event_count"], color="#316b99")
        ax.invert_yaxis()
        ax.bar_label(bars, padding=4)
        ax.set_xlim(0, max(top["event_count"]) * 1.18)
    ax.set(title="Топ-5 IP по числу событий Suricata", xlabel="Количество событий", ylabel="IP-адрес")
    ax.grid(axis="x", alpha=0.25)
    fig.tight_layout()
    fig.savefig(output_dir / "top_ips.png")
    plt.close(fig)

    counts = [sum(row["is_threat"] and row["risk_level"] == level for row in rows) for level in LEVELS]
    fig, ax = plt.subplots(figsize=(9, 5), dpi=140)
    bars = ax.bar(LEVELS, counts, color=["#498b70", "#e4b450", "#e07c3f", "#ad3842"])
    ax.bar_label(bars, padding=4)
    ax.set(title="Распределение найденных угроз по уровням риска", ylabel="Количество угроз", ylim=(0, max(counts + [1]) + 0.6))
    ax.set_yticks(range(max(counts + [1]) + 1))
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(output_dir / "risk_levels.png")
    plt.close(fig)
    LOGGER.info("Отчет и графики сохранены: %s", output_dir)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Мониторинг угроз Suricata + VirusTotal")
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    parser.add_argument("--logs", type=Path, help="Путь к журналу EVE JSONL")
    parser.add_argument("--mode", choices=("demo", "live"))
    parser.add_argument("--format", dest="report_format", choices=("json", "csv"))
    parser.add_argument("--dns-threshold", type=int, help="Порог DNS-запросов за минуту")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--send-telegram", action="store_true", help="Разрешить реальную отправку Telegram")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    settings = load_config(args.config)
    for key in ("logs", "mode", "report_format", "dns_threshold", "output_dir"):
        if getattr(args, key) is not None:
            settings[key] = getattr(args, key)
    settings["send_telegram"] = args.send_telegram
    for key in ("dns_threshold", "alert_limit", "reputation_limit", "api_timeout", "max_api_ips"):
        value = settings[key]
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise SystemExit(f"Настройка {key} должна быть положительным числом")
    if type(settings["max_api_ips"]) is not int:
        raise SystemExit("Настройка max_api_ips должна быть целым числом")
    delay = settings["api_delay"]
    if type(delay) not in (int, float) or not math.isfinite(delay) or delay < 0:
        raise SystemExit("Настройка api_delay должна быть неотрицательным числом")
    if settings["mode"] not in ("demo", "live") or settings["report_format"] not in ("json", "csv"):
        raise SystemExit("Неверный режим или формат отчета")
    for key in ("logs", "demo_data", "output_dir"):
        if not isinstance(settings[key], (str, Path)) or not str(settings[key]).strip():
            raise SystemExit(f"Настройка {key} должна содержать непустой путь")
    output_dir = Path(args.output_dir) if args.output_dir else ROOT / settings["output_dir"]
    output_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[logging.FileHandler(output_dir / "monitor.log", encoding="utf-8"), logging.StreamHandler()],
        force=True,
    )
    LOGGER.info("Запуск. Режим: %s", settings["mode"])
    events = aggregate_events(load_suricata(Path(args.logs) if args.logs else ROOT / settings["logs"]))
    if not events:
        LOGGER.warning("Нет доступных событий. Создаю пустой отчет и графики.")
    if settings["mode"] == "demo":
        try:
            with demo_api(ROOT / settings["demo_data"]) as base_url:
                rows = correlate(events, settings, base_url)
        except (OSError, ValueError) as error:
            LOGGER.warning("Учебный API недоступен: %s. Продолжаю по логам.", error)
            rows = correlate(events, settings)
    elif settings["virustotal_api_key"]:
        rows = correlate(events, settings, VT_URL)
    else:
        LOGGER.warning("Ключ VirusTotal не задан. Продолжаю только по логам.")
        rows = correlate(events, settings)
    save_outputs(rows, settings, output_dir)
    LOGGER.info("Проанализировано IP: %d; угроз: %d", len(rows), sum(row["is_threat"] for row in rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
