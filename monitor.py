"""Запуск мониторинга сетевых событий из командной строки."""

import argparse
import json
import logging
import os
from pathlib import Path

from analysis import analyze, read_log, summarize
from charts import plot_reports
from services import query_virustotal, react, read_samples

ROOT = Path(__file__).resolve().parent


def load_config(path):
    with open(ROOT / "config.example.json", encoding="utf-8-sig") as stream:
        config = json.load(stream)
    if path:
        with open(path, encoding="utf-8-sig") as stream:
            config.update(json.load(stream))
    for key in ("vt_api_key", "telegram_bot_token", "telegram_chat_id"):
        config[key] = os.getenv(key.upper(), config[key])
    return config


def arguments():
    parser = argparse.ArgumentParser(description="Мониторинг угроз по журналу Suricata")
    default = ROOT / "config.json"
    parser.add_argument("--config", type=Path, default=default if default.exists() else None,
                        help="локальные настройки JSON")
    parser.add_argument("--log", type=Path, help="путь к журналу EVE JSON")
    parser.add_argument("--output", type=Path, help="папка для отчёта и графиков")
    parser.add_argument("--dns-threshold", type=int, help="порог DNS-запросов за минуту")
    parser.add_argument("--live", action="store_true", help="запросить VirusTotal по API")
    parser.add_argument("--notify", action="store_true", help="отправлять сообщения в Telegram")
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        if args.dns_threshold is not None:
            config["dns_threshold"] = args.dns_threshold
        low, high, critical = config["risk_thresholds"]
        if not 0 < low < high < critical <= 100:
            parser.error("Пороги риска должны возрастать от 1 до 100")
        if config["dns_threshold"] < 1 or config["timeout"] <= 0:
            parser.error("Порог DNS и время ожидания должны быть положительными")
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(f"Проверьте файл настроек: {error}")
    return args, config


def run(args, config):
    log_path = args.log or ROOT / config["log_path"]
    folder = args.output or ROOT / config["output_dir"]
    folder.mkdir(parents=True, exist_ok=True)
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(folder / "monitor.log", encoding="utf-8"), console],
    )
    mode = "live" if args.live else "sample"
    logging.info("Начало анализа %s, режим VirusTotal: %s", log_path, mode)
    events = read_log(log_path)
    summary = summarize(events)
    if not summary:
        logging.warning("Нет пригодных событий. Нет адресов для сопоставления")
    if args.live:
        print("VirusTotal: запросы к API для публичных адресов")
        verdicts = query_virustotal(summary, config)
    else:
        print("VirusTotal: учебные ответы из файла, без запросов к API")
        verdicts = read_samples(ROOT / config["vt_sample"])

    matched = len(summary.keys() & verdicts.keys())
    threats = analyze(summary, verdicts, config)
    for threat in threats:
        threat["actions"] = react(threat, config, args.notify)

    report = {
        "virustotal_mode": mode,
        "events": len(events),
        "unique_ips": len(summary),
        "vt_matches": matched,
        "dns_threshold": config["dns_threshold"],
        "risk_thresholds": config["risk_thresholds"],
        "threat_count": len(threats),
        "threats": threats,
    }
    with open(folder / "report.json", "w", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    plot_reports(threats, folder)
    result = f"Адресов: {len(summary)}, оценок VirusTotal: {matched}, угроз: {len(threats)}"
    logging.info(result)
    print(result)
    print("Результаты:", folder)


if __name__ == "__main__":
    try:
        run(*arguments())
    except OSError as error:
        raise SystemExit(f"Не удалось сохранить результаты: {error}") from None
