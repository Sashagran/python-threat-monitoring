"""Чтение событий Suricata и расчёт риска для каждого адреса."""

import json
import logging
from datetime import datetime, timezone
from ipaddress import ip_address

import pandas as pd

LEVELS = ["Низкий", "Средний", "Высокий", "Критический"]


def parse_event(event):
    kind = event["event_type"]
    if kind == "dns":
        if event["dns"]["type"] not in ("query", "request"):
            return None  # Ответы DNS не считаем повторно.
    elif kind != "alert":
        return None

    ip = str(ip_address(event["src_ip"]))
    stamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if stamp.tzinfo:
        stamp = stamp.astimezone(timezone.utc)
    minute = stamp.strftime("%Y-%m-%d %H:%M")
    return ip, minute, int(kind == "dns"), int(kind == "alert")


def read_log(path):
    events = []
    try:
        with open(path, "rb") as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    event = parse_event(json.loads(line))
                    if event:
                        events.append(event)
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                    logging.warning("Пропущена некорректная строка %d", number)
    except OSError as error:
        logging.error("Не удалось прочитать %s: %s", path, error)
    logging.info("Прочитано событий DNS и alert: %d", len(events))
    return pd.DataFrame(events, columns=["ip", "minute", "dns", "alerts"])


def summarize(events):
    if events.empty:
        return {}
    minutes = events.groupby(["ip", "minute"])[["dns", "alerts"]].sum()
    summary = minutes.groupby("ip").agg(
        dns_total=("dns", "sum"),
        dns_peak=("dns", "max"),
        alerts=("alerts", "sum"),
    )
    return summary.to_dict("index")


def risk_score(alerts, dns_peak, malicious, dns_threshold):
    alert_points = min(30, alerts * 10)
    dns_points = min(30, dns_peak * 3) if dns_peak >= dns_threshold else 0
    vt_points = min(40, (malicious or 0) * 8)
    return alert_points + dns_points + vt_points


def risk_level(score, thresholds):
    index = sum(score >= limit for limit in thresholds)
    return LEVELS[index]


def analyze(summary, verdicts, config):
    threats = []
    for ip, stats in summary.items():
        malicious = verdicts.get(ip)
        score = risk_score(stats["alerts"], stats["dns_peak"], malicious,
                           config["dns_threshold"])
        if score == 0:
            continue
        threats.append({
            "ip": ip, **stats,
            "vt_malicious": malicious,
            "risk_score": score,
            "risk_level": risk_level(score, config["risk_thresholds"]),
        })
    return sorted(threats, key=lambda row: (-row["risk_score"], row["ip"]))
