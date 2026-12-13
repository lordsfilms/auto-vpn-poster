import glob
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid

BOT_TOKEN = os.environ.get("BOT_TOKEN")
CHAT_ID = os.environ.get("CHAT_ID")
OUTPUT_PREFIX = "vpn_keys"

MAX_KEYS = 9500  # None — без ограничения количества ключей
SPLIT_THRESHOLD = 400  # Если ключей больше этого числа — разбиваем на файлы по SPLIT_THRESHOLD
CHUNK_SIZE = 400  # Сколько ключей класть в один текстовый файл при разбивке
SLEEP_BETWEEN_FILES = 2.0  # Пауза между отправкой файлов (сек)
CLEANUP_CHUNKS = True  # Удалять созданные .txt файлы после отправки

ALLOWED_PREFIXES = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hy2://",
    "hysteria2://",
    "tuic://",
    "wireguard://",
)  # Оставьте пустым кортежем (), чтобы брать любые непустые строки
EXCLUDE_KEYWORDS = ("expired", "invalid", "test", "example")


def collect_keys(source_files: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()

    for path in source_files:
        if not os.path.exists(path):
            print(f"Предупреждение: файл {path} не найден, пропускаю.")
            continue

        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.strip()
                if not line or line in seen:
                    continue

                lower_line = line.lower()
                if ALLOWED_PREFIXES and not lower_line.startswith(ALLOWED_PREFIXES):
                    continue

                if any(word.lower() in lower_line for word in EXCLUDE_KEYWORDS):
                    continue

                seen.add(line)
                result.append(line)

                if MAX_KEYS is not None and len(result) >= MAX_KEYS:
                    return result

    return result


def build_key_files(keys: list[str]) -> list[tuple[str, int]]:
    """
    Возвращает список кортежей (путь_к_файлу, количество_ключей_в_файле).
    Если ключей <= SPLIT_THRESHOLD — формирует один файл.
    Если ключей > SPLIT_THRESHOLD — разбивает на файлы по CHUNK_SIZE.
    """
    if len(keys) <= SPLIT_THRESHOLD:
        file_path = f"{OUTPUT_PREFIX}.txt"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write("\n".join(keys) + "\n")
        return [(file_path, len(keys))]

    chunks = [keys[i : i + CHUNK_SIZE] for i in range(0, len(keys), CHUNK_SIZE)]
    total_parts = len(chunks)
    created_files: list[tuple[str, int]] = []

    for idx, part in enumerate(chunks, start=1):
        file_path = f"{OUTPUT_PREFIX}_part{idx}_of_{total_parts}.txt"
        with open(file_path, "w", encoding="utf-8") as f:
            f.write("\n".join(part) + "\n")
        created_files.append((file_path, len(part)))

    return created_files


def send_telegram_document(file_path: str, caption: str, retries: int = 4) -> bool:
    if not BOT_TOKEN or not CHAT_ID:
        print("Ошибка: не заданы BOT_TOKEN или CHAT_ID в переменных окружения.")
        return False

    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendDocument"

    with open(file_path, "rb") as f:
        file_bytes = f.read()

    for attempt in range(1, retries + 1):
        boundary = f"----WebKitFormBoundary{uuid.uuid4().hex}"
        crlf = "\r\n"

        body_parts = [
            f"--{boundary}{crlf}".encode("utf-8"),
            f'Content-Disposition: form-data; name="chat_id"{crlf}{crlf}'.encode("utf-8"),
            f"{CHAT_ID}{crlf}".encode("utf-8"),
            f"--{boundary}{crlf}".encode("utf-8"),
            f'Content-Disposition: form-data; name="caption"{crlf}{crlf}'.encode("utf-8"),
            f"{caption}{crlf}".encode("utf-8"),
            f"--{boundary}{crlf}".encode("utf-8"),
            f'Content-Disposition: form-data; name="document"; filename="{os.path.basename(file_path)}"{crlf}'.encode("utf-8"),
            f"Content-Type: text/plain; charset=utf-8{crlf}{crlf}".encode("utf-8"),
            file_bytes,
            f"{crlf}--{boundary}--{crlf}".encode("utf-8"),
        ]
        payload = b"".join(body_parts)

        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )

        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                result = json.loads(response.read().decode("utf-8"))
                if result.get("ok"):
                    return True
                print("Ошибка Telegram API:", result)
                return False
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            print(f"HTTP ошибка Telegram ({e.code}): {err_body}")
            if e.code == 429 and attempt < retries:
                wait_sec = 3 * attempt
                print(f"Лимит запросов, жду {wait_sec} сек и повторяю...")
                time.sleep(wait_sec)
                continue
            return False
        except (urllib.error.URLError, TimeoutError, ConnectionResetError) as e:
            print(f"Сетевая ошибка (попытка {attempt}/{retries}): {e}")
            if attempt < retries:
                wait_sec = 2 * attempt
                print(f"Повтор через {wait_sec} сек...")
                time.sleep(wait_sec)
                continue
            return False
        except Exception as e:
            print(f"Неожиданная ошибка при отправке файла: {e}")
            return False

    return False


def main():
    source_files = sorted(glob.glob("sources/*.txt"))
    if not source_files and os.path.exists("keys.txt"):
        source_files = ["keys.txt"]

    if not source_files:
        print("Ошибка: не найдены исходные файлы с ключами.")
        sys.exit(1)

    keys = collect_keys(source_files)
    if not keys:
        print("Ошибка: после сбора и фильтрации ключей не осталось.")
        sys.exit(1)

    files_to_send = build_key_files(keys)
    total_files = len(files_to_send)
    sent_count = 0

    for idx, (file_path, part_keys_count) in enumerate(files_to_send, start=1):
        if total_files == 1:
            caption = f"🔄 Обновление VPN-ключей (.txt)\n📊 Ключей в файле: {part_keys_count}"
        else:
            caption = (
                f"🔄 Обновление VPN-ключей — часть {idx}/{total_files}\n"
                f"📊 Ключей в файле: {part_keys_count} (всего: {len(keys)})"
            )

        if send_telegram_document(file_path, caption):
            print(f"Файл {file_path} ({part_keys_count} ключей) успешно отправлен в Telegram!")
            sent_count += 1
        else:
            print(f"Ошибка при отправке файла {file_path}.")

        if CLEANUP_CHUNKS and os.path.exists(file_path):
            try:
                os.remove(file_path)
            except OSError:
                pass

        if idx < total_files:
            time.sleep(SLEEP_BETWEEN_FILES)

    if sent_count == 0:
        sys.exit(1)

    print(f"Готово! Отправлено файлов: {sent_count}/{total_files}, всего ключей: {len(keys)}.")


if __name__ == "__main__":
    main()
