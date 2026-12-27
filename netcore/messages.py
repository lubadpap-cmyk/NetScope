"""English display text for values produced by NetScope's data sources."""
import re


_EN = {
    # TCP states and address scopes
    "Установлено": "Established",
    "Запрос": "SYN sent",
    "Ответ": "SYN received",
    "Закрытие": "Closing",
    "Завершено": "Closed",
    "Удаление": "Deleting",
    "Разрешено": "Allowed",
    "Исчезло": "No longer seen",
    "Неизвестно": "Unknown",
    "Этот ПК": "This PC",
    "Групповой": "Multicast",
    "Публичный": "Public",
    "Локальный / служебный": "Local / special-use",
    "таблица меняется слишком быстро": "the table is changing too quickly",
    "неполная таблица соединений": "incomplete connection table",

    # DNS cache
    "кэш DNS недоступен": "DNS cache unavailable",
    "нет адресных записей в кэше": "no address records in the cache",
    "не удалось прочитать кэш DNS": "could not read the DNS cache",

    # File inspection
    "Недоступно": "Unavailable",
    "Подпись верна": "Valid signature",
    "Нет встроенной подписи": "No embedded signature",
    "Подпись повреждена": "Signature mismatch",
    "Не подтверждена": "Unverified",
    "Нужен доступный локальный файл без ссылок и перенаправлений.":
        "Select a readable local file without links or redirects in its path.",
    "Проверка доступна только для обычных локальных файлов.":
        "Only regular local files can be checked.",
    "Не удалось прочитать файл. Он мог быть перемещён или занят.":
        "Could not read the file. It may have moved or be in use.",
    "Windows подтвердила встроенную подпись локально. Отзыв сертификата не проверялся.":
        "Windows verified the embedded signature offline. Certificate revocation was not checked.",
    "Подписи в каталогах Windows не проверяются. Файл может быть подписан через каталог.":
        "The file may have a Windows catalog signature. NetScope does not check catalog signatures.",
    "Данные файла не соответствуют встроенной подписи.":
        "The file contents do not match the embedded signature.",

    # Security log and startup
    "Нет прав на чтение журнала «Безопасность» Windows.":
        "You do not have permission to read the Windows Security log.",
    "Истекло время чтения журнала Windows. Попробуйте ещё раз.":
        "Reading the Windows event log timed out. Try again.",
    "Часть записей Windows не удалось разобрать.":
        "Some Windows event records could not be parsed.",
    "За час нет исходящих событий 5156. Возможно, аудит подключений выключен.":
        "No outbound 5156 events in the past hour. Connection auditing may be off.",
    "Показаны последние 1 000 исходящих событий за час.":
        "Showing the latest 1,000 outbound events from the past hour.",
    "(без имени)": "(unnamed)",
    "Папка пользователя": "User startup folder",
    "Общая папка": "Shared startup folder",
    "Часть разделов или папок автозагрузки недоступна.":
        "Some startup registry keys or folders are unavailable.",

    # CSV fields
    "Источник": "Source",
    "Первое наблюдение": "First seen",
    "Последнее наблюдение": "Last seen",
    "Процесс": "Process",
    "Путь": "Path",
    "Протокол": "Protocol",
    "Локальный IP": "Local IP",
    "Локальный порт": "Local port",
    "Удалённый IP": "Remote IP",
    "Удалённый порт": "Remote port",
    "Тип адреса": "Address scope",
    "Состояние": "State",
    "Отметка": "Flag",
    "Номер события": "Event record ID",
    "Домен по DNS (возможно)": "Possible domain (DNS)",
    "Родитель": "Parent process",
    "Службы процесса": "Hosted services",
    "Владелец по предыдущему снимку": "Owner inferred from previous snapshot",
    "Windows 5156, исходящее": "Windows 5156, outbound",
    "Таблица TCP": "TCP table",
    "Да": "Yes",
    "Нет": "No",
}

_FLAGS = {
    "широкое исключение Defender": "broad Defender exclusion",
    "новое исключение Defender": "new Defender exclusion",
    "повреждённая подпись, изменение автозагрузки и внешнее соединение за 10 минут":
        "broken signature, startup change and external connection within 10 minutes",
    "установлено внешнее соединение": "external connection established",
    "повторное соединение с тем же адресом и портом": "another connection to the same address and port",
    "запуск процесса": "process started",
    "системное имя вне штатной папки": "system name outside the expected folder",
    "офисное приложение запустило интерпретатор": "an Office application started an interpreter",
    "изменился SHA-256 файла": "file SHA-256 changed",
    "совпадение с локальным списком SHA-256": "local SHA-256 blocklist match",
    "активное обнаружение Defender по пути": "active Defender detection at this path",
    "повторные TCP-соединения с равным интервалом": "regularly recurring TCP connections",
    "новая или изменённая запись автозагрузки": "new or changed startup entry",
    "отключена защита в реальном времени": "real-time protection is off",
    "отключён профиль брандмауэра": "firewall profile disabled",
    "всплеск исходящего трафика адаптера": "adapter upload spike",
    "активная угроза Defender": "active Defender threat",
    "в имени есть символы смены направления текста": "the name contains text direction controls",
    "запуск из временной папки": "launched from a temporary folder",
    "запуск из папки загрузок": "launched from the Downloads folder",
    "сетевое подключение системной утилиты или интерпретатора":
        "network connection by a system utility or interpreter",
    "нарушена целостность встроенной подписи": "the embedded signature does not match the file",
}
_FLAGS.update({ru.capitalize(): en[0].upper() + en[1:] for ru, en in _FLAGS.items()})
_EN.update(_FLAGS)


def _tcp_warning(part):
    match = re.fullmatch(r"(IPv[46]) недоступен \((.+)\)", part)
    if match:
        return f"{match[1]} unavailable ({translated(match[2], 'en')})"
    return None


def translated(text, lang):
    """Translate complete app messages only. Leave native names and values intact."""
    if lang != "en" or not isinstance(text, str) or not text:
        return text
    if text in _EN:
        return _EN[text]
    if " · " in text:
        parts = text.split(" · ")
        if all(part in _FLAGS for part in parts):
            return " · ".join(_FLAGS[part] for part in parts)
        warnings = [_tcp_warning(part) for part in parts]
        return " · ".join(warnings) if all(warnings) else text
    match = re.fullmatch(r"Ошибка чтения данных Windows \((\w+)\)\.", text)
    if match:
        return f"Could not read Windows data ({match[1]})."
    match = re.fullmatch(r"ошибка Windows (\d+)", text)
    if match:
        return f"Windows error {match[1]}"
    match = re.fullmatch(r"Не удалось прочитать журнал Windows \(код (\d+|None)\)\.", text)
    if match:
        return f"Could not read the Windows event log (code {match[1]})."
    match = re.fullmatch(
        r"Windows не подтвердила встроенную подпись без доступа к сети \((0x[\da-fA-F]{8})\)\.", text)
    if match:
        return f"Windows could not verify the embedded signature offline ({match[1]})."
    return _tcp_warning(text) or text
