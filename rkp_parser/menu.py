#!/usr/bin/env python3
"""Bunker RKP Parser interactive Termux menu."""
from __future__ import annotations
import os, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MAIN = ROOT / "main.py"
OUT = ROOT / "output"

def clear():
    os.system("clear")

def banner():
    print("\033[1;36m╔══════════════════════════════════════════════╗")
    print("║             🐈‍⬛  BUNKER RKP PARSER             ║")
    print("║           LIVE CONSOLE • TERMUX               ║")
    print("╚══════════════════════════════════════════════╝\033[0m")

def pause():
    input("\nНажми Enter для возврата в меню...")

def choose_engine():
    print("\n  [1] Xray")
    print("  [2] Mihomo")
    print("  [3] Оба движка (два отдельных прохода)")
    v = input("\n  Движок [3]: ").strip() or "3"
    return {"1":"xray","2":"mihomo","3":"both"}.get(v)

def live_run(engine):
    workers = input("Параллельность [4, максимум 12]: ").strip() or "4"
    try: workers = str(max(1, min(12, int(workers))))
    except ValueError: workers = "4"
    limit = input("Лимит узлов [0 = без лимита]: ").strip() or "0"
    try: limit = str(max(0, int(limit)))
    except ValueError: limit = "0"
    cmd = [sys.executable, str(MAIN), "--engine", engine, "--workers", workers, "--limit", limit]
    clear(); banner()
    print(f"\nРЕЖИМ: {engine.upper()}  |  WORKERS: {workers}  |  LIMIT: {limit}")
    print("Остановка: Ctrl+C\n" + "─"*54)
    started = time.time()
    proc = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1, errors="replace")
    try:
        assert proc.stdout
        for line in proc.stdout:
            line = line.rstrip()
            elapsed = int(time.time()-started)
            print(f"\033[90m[{elapsed:>4}s]\033[0m {line}", flush=True)
        code = proc.wait()
        print("\n" + ("\033[1;32mПРОВЕРКА ЗАВЕРШЕНА\033[0m" if code == 0 else "\033[1;31mЗАВЕРШИЛОСЬ С ОШИБКОЙ\033[0m"))
    except KeyboardInterrupt:
        print("\nОстанавливаю проверку...")
        proc.terminate()
        try: proc.wait(timeout=4)
        except subprocess.TimeoutExpired: proc.kill()
    pause()

def edit_list(filename, title):
    path = ROOT / filename
    path.touch(exist_ok=True)
    editor = os.environ.get("EDITOR")
    if editor:
        subprocess.call([editor, str(path)])
    else:
        print(f"Файл: {path}")
        print("Открой его любым редактором Android, например:")
        print(f"  nano {path}")
        subprocess.call(["nano", str(path)]) if os.system("command -v nano >/dev/null 2>&1") == 0 else None
    pause()

def show_results():
    clear(); banner()
    print("\nРЕЗУЛЬТАТЫ:")
    for name in ("all.txt","xray.txt","mihomo.txt","failed.txt","unsupported.txt","report.json"):
        p = OUT / name
        if p.exists():
            count = sum(1 for _ in p.open(encoding="utf-8", errors="ignore")) if p.suffix == ".txt" else "-"
            print(f"  {name:<18} {count if count != '-' else 'отчёт'}")
        else: print(f"  {name:<18} ещё нет")
    pause()

def main():
    while True:
        clear(); banner()
        print("\n  [1] ▶  Начать проверку")
        print("  [2] ☰  Источники конфигураций")
        print("  [3] ☰  Telegram-каналы")
        print("  [4] ⛔ Чёрный список")
        print("  [5] ✓  Белый список")
        print("  [6] ▣  Последние результаты")
        print("  [7] ⟳  Установить / обновить ядра")
        print("  [0] Выход")
        choice = input("\n  BUNKER > ").strip()
        if choice == "1":
            engine = choose_engine()
            if engine: live_run(engine)
        elif choice == "2": edit_list("sources.txt", "Источники")
        elif choice == "3": edit_list("tg.txt", "Telegram")
        elif choice == "4": edit_list("blacklist.txt", "Чёрный список")
        elif choice == "5": edit_list("whitelist.txt", "Белый список")
        elif choice == "6": show_results()
        elif choice == "7":
            clear(); banner()
            subprocess.call([sys.executable, str(MAIN), "--install-cores"], cwd=ROOT)
            pause()
        elif choice == "0": break

if __name__ == "__main__":
    try: main()
    except KeyboardInterrupt: print("\nВыход.")
