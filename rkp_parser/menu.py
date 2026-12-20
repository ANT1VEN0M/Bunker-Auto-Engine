#!/usr/bin/env python3
"""Bunker RKP Parser - clean interactive Termux menu."""
from __future__ import annotations
import os, subprocess, sys, time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
MAIN=ROOT/"main.py"
OUT=ROOT/"output"
CYAN="\033[1;36m"; GREEN="\033[1;32m"; DIM="\033[90m"; RESET="\033[0m"

def clear():
    os.system("clear")

def banner():
    print(CYAN+"+"+"-"*42+"+")
    print("|"+"BUNKER RKP PARSER".center(42)+"|")
    print("|"+"LIVE CONSOLE / TERMUX".center(42)+"|")
    print("+"+"-"*42+"+"+RESET)

def pause():
    input("\nEnter - назад в меню...")

def choose_engine():
    print("\n  [1] Xray")
    print("  [2] Mihomo")
    print("  [3] Оба движка (по очереди)")
    v=input("\n  Движок [3]: ").strip() or "3"
    return {"1":"xray","2":"mihomo","3":"both"}.get(v)

def live_run(engine):
    raw=input("Параллельность движка [4, максимум 16]: ").strip() or "4"
    try: workers=str(max(1,min(16,int(raw))))
    except ValueError: workers="4"
    raw=input("Лимит узлов [0 = все]: ").strip() or "0"
    try: limit=str(max(0,int(raw)))
    except ValueError: limit="0"
    cmd=[sys.executable,str(MAIN),"--engine",engine,"--workers",workers,"--limit",limit]
    clear(); banner()
    print(f"\nРЕЖИМ  : {engine.upper()}")
    print(f"ПОТОКИ : {workers}     ЛИМИТ: {limit}")
    print("ОСТАНОВКА: CTRL+C")
    print("-"*44)
    started=time.time()
    proc=subprocess.Popen(cmd,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                           text=True,bufsize=1,errors="replace")
    try:
        assert proc.stdout
        for line in proc.stdout:
            elapsed=int(time.time()-started)
            print(f"{DIM}{elapsed:>4}s{RESET} {line.rstrip()}",flush=True)
        code=proc.wait()
        print("\n"+(GREEN+"ПРОВЕРКА ЗАВЕРШЕНА"+RESET if code==0 else "\033[1;31mОШИБКА ВЫПОЛНЕНИЯ"+RESET))
    except KeyboardInterrupt:
        print("\nОстанавливаю процессы...")
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired: proc.kill()
    pause()

def edit_file(filename):
    path=ROOT/filename
    path.touch(exist_ok=True)
    clear(); banner()
    print(f"\nФАЙЛ: {filename}")
    if os.system("command -v nano >/dev/null 2>&1")==0:
        subprocess.call(["nano",str(path)])
    else:
        print(f"Установи nano: pkg install nano")
        print(f"Путь к файлу: {path}")
    pause()

def results():
    clear(); banner()
    print("\nРЕЗУЛЬТАТЫ ПОСЛЕДНЕГО ЗАПУСКА")
    for name in ("all.txt","xray.txt","mihomo.txt","failed.txt","unsupported.txt"):
        p=OUT/name
        count=sum(1 for _ in p.open(encoding="utf-8",errors="ignore")) if p.exists() else 0
        print(f"  {name:<17} {count:>7}")
    report=OUT/"report.json"
    print(f"\n  Отчёт: {'есть' if report.exists() else 'нет'}")
    pause()

def main():
    while True:
        clear(); banner()
        print("\n  [1]  ЗАПУСТИТЬ ПРОВЕРКУ")
        print("  [2]  ИСТОЧНИКИ")
        print("  [3]  TELEGRAM-КАНАЛЫ")
        print("  [4]  ЧЁРНЫЙ СПИСОК")
        print("  [5]  БЕЛЫЙ СПИСОК")
        print("  [6]  РЕЗУЛЬТАТЫ")
        print("  [7]  УСТАНОВИТЬ / ОБНОВИТЬ ЯДРА")
        print("  [0]  ВЫХОД")
        choice=input("\nBUNKER > ").strip()
        if choice=="1":
            engine=choose_engine()
            if engine: live_run(engine)
        elif choice=="2": edit_file("sources.txt")
        elif choice=="3": edit_file("tg.txt")
        elif choice=="4": edit_file("blacklist.txt")
        elif choice=="5": edit_file("whitelist.txt")
        elif choice=="6": results()
        elif choice=="7":
            clear(); banner()
            subprocess.call([sys.executable,str(MAIN),"--install-cores"],cwd=ROOT)
            pause()
        elif choice=="0": break

if __name__=="__main__":
    try: main()
    except KeyboardInterrupt: print("\nВыход.")
