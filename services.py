"""Получение оценок VirusTotal и отправка уведомлений."""

import json
import logging
from ipaddress import ip_address

import requests


def parse_report(data, ip):
    if data["id"] != ip or data["type"] != "ip_address":
        raise ValueError("Отчёт относится к другому объекту")
    count = data["attributes"]["last_analysis_stats"]["malicious"]
    if type(count) is not int or count < 0:
        raise ValueError("Некорректное число срабатываний")
    return count


def read_samples(path):
    results = {}
    try:
        with open(path, encoding="utf-8") as stream:
            reports = json.load(stream)["data"]
        for item in reports:
            try:
                ip = str(ip_address(item["id"]))
                results[ip] = parse_report(item, ip)
            except (ValueError, TypeError, KeyError):
                logging.warning("Пропущен повреждённый пример VirusTotal")
    except (OSError, ValueError, TypeError, KeyError) as error:
        logging.warning("Ошибка чтения примеров VirusTotal: %s", error)
    return results


def query_virustotal(ips, config):
    results = {}
    key = config["vt_api_key"]
    if not key:
        logging.warning("Нет ключа VirusTotal, анализ продолжается по журналу")
        return results
    for ip in ips:
        address = ip_address(ip)
        if not address.is_global or address.is_multicast:
            logging.info("Пропущен непубличный адрес %s", ip)
            continue
        try:
            response = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": key}, timeout=config["timeout"],
                allow_redirects=False,
            )
            if response.status_code == 429:
                logging.warning("Лимит VirusTotal (429). Остальные запросы пропущены")
                break
            if response.status_code in (401, 403):
                logging.warning("Нет доступа к VirusTotal. Проверьте ключ")
                break
            response.raise_for_status()
            results[ip] = parse_report(response.json()["data"], ip)
        except requests.Timeout:
            logging.warning("Истекло время ожидания VirusTotal для %s", ip)
        except requests.RequestException:
            logging.warning("Ошибка запроса VirusTotal для %s", ip)
        except (ValueError, KeyError, TypeError):
            logging.warning("Некорректный ответ VirusTotal для %s", ip)
    return results


def send_telegram(message, config):
    token = config["telegram_bot_token"]
    chat = config["telegram_chat_id"]
    if not token or not chat:
        logging.warning("Для Telegram нужны токен и идентификатор чата")
        return False
    try:
        response = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat, "text": message},
            timeout=config["timeout"], allow_redirects=False,
        )
        return response.status_code == 200 and response.json()["ok"] is True
    except (requests.RequestException, ValueError, KeyError, TypeError):
        # Текст исключения может содержать URL с токеном.
        return False


def react(threat, config, notify):
    level = threat["risk_level"]
    message = f'{threat["ip"]} | {level} риск | {threat["risk_score"]}/100'
    actions = ["Запись в журнал"]
    logging.info(message)
    if level != "Низкий":
        print(message)
        actions.append("Предупреждение в консоли")
    if level == "Критический":
        print("  Имитация блокировки IP", threat["ip"])
        actions.append("Имитация блокировки")
    if level in ("Высокий", "Критический"):
        if not notify:
            status = "Имитация уведомления Telegram"
        elif send_telegram(message, config):
            status = "Telegram отправлен"
        else:
            status = "Ошибка отправки Telegram"
            logging.warning("Не удалось отправить уведомление для %s", threat["ip"])
        print(" ", status)
        actions.append(status)
    return actions
