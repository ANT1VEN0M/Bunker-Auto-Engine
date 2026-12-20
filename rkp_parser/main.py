#!/usr/bin/env python3
from __future__ import annotations
import argparse, asyncio, base64, concurrent.futures, gzip, hashlib, html, ipaddress, json, os, re, shutil, socket, subprocess, sys, tempfile, time, urllib.parse, urllib.request, zipfile
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any
try:
    import yaml
except ImportError:
    yaml = None

ROOT=Path(__file__).resolve().parent
OUT=ROOT/"output"; CORES=ROOT/"cores"
try: CFG=json.loads((ROOT/"config.json").read_text("utf-8"))
except Exception: CFG={}
SCHEMES=("vless://","vmess://","trojan://","hysteria2://","hy2://")
UA="Bunker-RKP-Parser/0.1"
TEST_URL=str(CFG.get("test_url","https://www.gstatic.com/generate_204"))

LIVE = os.environ.get("BUNKER_LIVE") == "1"
DEBUG_LOG = OUT/"debug.log"
STATE = {"stage":"Подготовка","done":0,"total":0,"working":0,"available":0,"rate":0.0,"eta":0,"detail":""}
def log(s):
    OUT.mkdir(parents=True,exist_ok=True)
    with DEBUG_LOG.open("a",encoding="utf-8") as f: f.write(time.strftime("[%H:%M:%S] ")+str(s)+"\n")
    if not LIVE: print(time.strftime("[%H:%M:%S]"),s,flush=True)
def set_state(**kwargs): STATE.update(kwargs)
def draw_panel():
    if not LIVE: return
    total=STATE["total"]; done=STATE["done"]; pct=(done*100/total) if total else 0
    width=24; filled=int(width*pct/100); bar="█"*filled+"░"*(width-filled)
    eta=max(0,int(STATE["eta"])); mm,ss=divmod(eta,60)
    print("\033[2J\033[H",end="")
    print("╔══════════════════════════════╗")
    print("║       BUNKER RKP PARSER      ║")
    print("║         LIVE STATUS          ║")
    print("╚══════════════════════════════╝")
    print(f"ЭТАП: {STATE['stage']}")
    if total:
        print(f"[{bar}] {pct:5.1f}%")
        print(f"Проверено : {done:>7}/{total:<7}")
    print(f"Рабочих   : {STATE['working']}")
    print(f"Доступно  : {STATE['available']}")
    print(f"Скорость  : {STATE['rate']:.1f} узл/с")
    print(f"Осталось  : {mm:02d}:{ss:02d}")
    if STATE["detail"]: print(STATE["detail"])
    print("\nCTRL+C — остановить | Логи: output/debug.log",flush=True)
async def panel_loop():
    while True:
        draw_panel()
        await asyncio.sleep(1)
def lines(path):
    if not path.exists(): return []
    return [x.strip() for x in path.read_text("utf-8",errors="ignore").splitlines() if x.strip() and not x.lstrip().startswith("#")]
def http_get(url,timeout=12,limit=12_000_000):
    req=urllib.request.Request(url,headers={"User-Agent":UA,"Accept":"*/*"})
    with urllib.request.urlopen(req,timeout=timeout) as r: data=r.read(limit+1)
    if len(data)>limit: raise ValueError("response exceeds size limit")
    return data
def decode_text(raw):
    s=(raw.decode("utf-8-sig",errors="replace") if isinstance(raw,(bytes,bytearray)) else str(raw).lstrip(chr(0xfeff))).strip()
    if not s: return ""
    if "://" in "\n".join(s.splitlines()[:5]) or "proxies:" in s or '"outbounds"' in s: return s
    compact=re.sub(r"\s+","",s)
    if len(compact)>24 and re.fullmatch(r"[A-Za-z0-9+/=_-]+",compact):
        try:
            d=base64.b64decode(compact.replace("-","+").replace("_","/")+"="*(-len(compact)%4)).decode("utf-8",errors="replace").strip()
            if "://" in d or "proxies:" in d or '"outbounds"' in d: return d
        except Exception: pass
    return s
@dataclass
class Node:
    uri:str; protocol:str; host:str; port:int; name:str=""; country:str="??"; source:str=""; tcp_ms:int|None=None; engine:str=""; check_ms:int|None=None; status:str="new"
    @property
    def key(self):
        base=self.uri.partition("#")[0]
        try:
            p=urllib.parse.urlsplit(base); q=urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(p.query,keep_blank_values=True)))
            base=urllib.parse.urlunsplit((p.scheme.lower(),p.netloc,p.path,q,""))
        except Exception: pass
        return hashlib.sha256(base.encode()).hexdigest()
def vmess_fields(uri):
    raw=uri.split("://",1)[1].split("#",1)[0]
    obj=json.loads(base64.urlsafe_b64decode(raw+"="*(-len(raw)%4)))
    host=str(obj.get("add") or obj.get("server") or ""); port=int(obj.get("port") or 0)
    if not host or not 1<=port<=65535: raise ValueError("bad vmess endpoint")
    return obj,host,port
def parse_uri(uri,source=""):
    uri=uri.strip().strip(" \t\r\n'\"<>,"); low=uri.lower()
    if low.startswith(("ss://","shadowsocks://")) or not low.startswith(SCHEMES): return None
    scheme=low.split("://",1)[0]; protocol="hysteria2" if scheme=="hy2" else scheme
    try:
        if scheme=="vmess":
            obj,host,port=vmess_fields(uri); name=str(obj.get("ps") or "")
        else:
            p=urllib.parse.urlsplit(uri); host=p.hostname; port=p.port; name=urllib.parse.unquote(p.fragment or "")
            if not host or not port: return None
        return Node(uri,protocol,str(host),int(port),name=name,source=source) if 1<=int(port)<=65535 else None
    except Exception: return None
def extract_json(text):
    try: root=json.loads(text)
    except Exception: return []
    found=[]
    def walk(v):
        if isinstance(v,dict):
            proto=str(v.get("protocol") or v.get("type") or "").lower()
            settings=v.get("settings") or {}
            servers=settings.get("vnext") or settings.get("servers") or []
            if proto in ("vless","vmess","trojan") and servers:
                s=servers[0]; users=s.get("users") or []
                u=users[0] if users else {}
                host=s.get("address") or s.get("server"); port=s.get("port")
                if host and port:
                    if proto=="vless" and u.get("id"):
                        found.append(f"vless://{u['id']}@{host}:{port}?encryption=none")
                    elif proto=="trojan" and (s.get("password") or u.get("password")):
                        pw=s.get("password") or u.get("password")
                        found.append(f"trojan://{urllib.parse.quote(str(pw),safe='')}@{host}:{port}")
                    elif proto=="vmess" and u.get("id"):
                        payload={"v":"2","ps":str(v.get("tag") or "imported"),"add":host,"port":str(port),"id":str(u["id"]),"aid":int(u.get("alterId",0)),"scy":str(u.get("security","auto")),"net":"tcp","type":"none","tls":""}
                        found.append("vmess://"+base64.b64encode(json.dumps(payload,separators=(",",":")).encode()).decode())
            for x in v.values(): walk(x)
        elif isinstance(v,list):
            for x in v: walk(x)
    walk(root); return found
def extract_nodes(text,source):
    text=decode_text(text); candidates=[]
    candidates += [x.strip() for x in text.splitlines() if x.strip().lower().startswith(SCHEMES)]
    candidates += re.findall(r"(?i)(?:vless|vmess|trojan|hysteria2|hy2|ss)://[^\s<>\"']+",text)
    candidates += extract_json(text)
    if yaml and ("proxies:" in text or "proxy-providers:" in text):
        try:
            doc=yaml.safe_load(text); proxies=doc.get("proxies",[]) if isinstance(doc,dict) else []
            for x in proxies if isinstance(proxies,list) else []:
                if not isinstance(x,dict): continue
                typ=str(x.get("type","")).lower(); host=x.get("server"); port=x.get("port")
                if typ in ("ss","shadowsocks") or not host or not port: continue
                if typ=="vmess":
                    obj={"v":"2","ps":str(x.get("name") or "clash-import"),"add":host,"port":str(port),"id":str(x.get("uuid") or ""),"aid":int(x.get("alterId",0)),"scy":str(x.get("cipher","auto")),"net":str(x.get("network","tcp")),"type":"none","tls":"tls" if x.get("tls") else ""}
                    ws=x.get("ws-opts") or {}; headers=ws.get("headers") or {}
                    if ws: obj.update({"path":str(ws.get("path") or "/"),"host":str(headers.get("Host") or "")})
                    if x.get("servername"): obj["sni"]=x["servername"]
                    candidates.append("vmess://"+base64.b64encode(json.dumps(obj,separators=(",",":")).encode()).decode())
                elif typ=="vless":
                    q={"encryption":"none","type":x.get("network","tcp")}
                    sec=x.get("tls") or {}
                    if sec: q["security"]="tls"
                    reality=x.get("reality-opts") or {}
                    if reality:
                        q["security"]="reality"; q["pbk"]=reality.get("public-key",""); q["sid"]=reality.get("short-id","")
                    if x.get("servername"): q["sni"]=x["servername"]
                    if x.get("client-fingerprint"): q["fp"]=x["client-fingerprint"]
                    ws=x.get("ws-opts") or {}; headers=ws.get("headers") or {}
                    if ws: q["path"]=ws.get("path","/"); q["host"]=headers.get("Host","")
                    grpc=x.get("grpc-opts") or {}
                    if grpc: q["serviceName"]=grpc.get("grpc-service-name","")
                    if x.get("flow"): q["flow"]=x["flow"]
                    candidates.append(f"vless://{x.get('uuid')}@{host}:{port}?{urllib.parse.urlencode(q)}")
                elif typ=="trojan":
                    q={}
                    if x.get("network"): q["type"]=x["network"]
                    if x.get("sni") or x.get("servername"): q["sni"]=x.get("sni") or x.get("servername")
                    if x.get("skip-cert-verify"): q["allowInsecure"]="1"
                    ws=x.get("ws-opts") or {}; headers=ws.get("headers") or {}
                    if ws: q["path"]=ws.get("path","/"); q["host"]=headers.get("Host","")
                    candidates.append(f"trojan://{urllib.parse.quote(str(x.get('password','')),safe='')}@{host}:{port}?{urllib.parse.urlencode(q)}")
                elif typ=="hysteria2":
                    q={}
                    if x.get("sni"): q["sni"]=x["sni"]
                    if x.get("obfs"): q["obfs"]=x["obfs"]
                    if x.get("obfs-password"): q["obfs-password"]=x["obfs-password"]
                    candidates.append(f"hysteria2://{urllib.parse.quote(str(x.get('password','')),safe='')}@{host}:{port}?{urllib.parse.urlencode(q)}")
        except Exception: pass
    found={}; 
    for u in candidates:
        n=parse_uri(u,source)
        if n: found.setdefault(n.key,n)
    return list(found.values())
def telegram_preview_url(value):
    value=value.strip()
    if value.startswith("@"):
        value=value[1:]
        if re.fullmatch(r"[A-Za-z0-9_]{4,64}",value):
            return "https://t.me/s/"+value
        return None
    if value.startswith(("https://t.me/","http://t.me/")):
        value=urllib.parse.urlsplit(value).path.strip("/")
        if value.startswith("s/"): value=value[2:]
        value=value.split("/")[0]
    elif value.startswith("t.me/"):
        value=value[5:].split("/")[0]
    else: return None
    if not re.fullmatch(r"[A-Za-z0-9_]{4,64}",value): return None
    return "https://t.me/s/"+value
def telegram_to_text(page):
    page=html.unescape(page)
    page=re.sub(r"<(script|style)[^>]*>.*?</\1>"," ",page,flags=re.I|re.S)
    return re.sub(r"<[^>]+>"," ",page)
async def fetch_source(url,sem):
    async with sem:
        try:
            tg=telegram_preview_url(url)
            target=tg or url
            raw=await asyncio.to_thread(http_get,target,15,4_000_000)
            text=raw.decode("utf-8-sig",errors="replace")
            return url,telegram_to_text(text) if tg else decode_text(raw)
        except Exception as e: log(f"[SOURCE FAIL] {url}: {e}"); return url,""
def extract_source_links(text):
    found=[]
    for u in re.findall(r"https?://[^\s<>\"']+",text):
        u=html.unescape(u).rstrip(".,);]")
        if "t.me/" in u or u.lower().endswith((".png",".jpg",".jpeg",".webp",".mp4")): continue
        if u not in found: found.append(u)
    return found
async def collect_sources():
    urls=list(dict.fromkeys(lines(ROOT/"sources.txt")+lines(ROOT/"tg.txt")))
    valid=[u for u in urls if u.startswith(("http://","https://","@")) or u.startswith("t.me/")]
    sem=asyncio.Semaphore(max(1,min(int(CFG.get("source_workers",12)),32))); log(f"Источников: {len(valid)}")
    fetched=await asyncio.gather(*(fetch_source(u,sem) for u in valid))
    # Public Telegram previews may contain subscription URLs; fetch those as a second bounded pass.
    tg_text="\n".join(text for url,text in fetched if telegram_preview_url(url))
    discovered=extract_source_links(tg_text)[:250]
    known=set(valid)
    second=[u for u in discovered if u not in known]
    if second:
        log(f"Ссылок из Telegram: {len(second)}")
        fetched += await asyncio.gather(*(fetch_source(u,sem) for u in second))
    nodes=[]
    for url,text in fetched: nodes.extend(extract_nodes(text,url))
    manual=ROOT/"my_configs.txt"
    if manual.exists(): nodes.extend(extract_nodes(manual.read_text("utf-8",errors="ignore"),"my_configs.txt"))
    unique={}
    for n in nodes: unique.setdefault(n.key,n)
    log(f"Собрано: {len(nodes)} | уникальных: {len(unique)}")
    return list(unique.values())
def apply_filters(nodes):
    blocked=[x.lower() for x in lines(ROOT/"blacklist.txt")]; allowed=[x.lower() for x in lines(ROOT/"whitelist.txt")]
    out=[]
    for n in nodes:
        h=n.host.lower()
        if any(x in h for x in blocked): continue
        if allowed and not any(x in h for x in allowed): continue
        out.append(n)
    return out
def tcp_probe(n,timeout):
    try:
        t=time.perf_counter()
        with socket.create_connection((n.host,n.port),timeout=timeout): return int((time.perf_counter()-t)*1000)
    except Exception: return None
async def tcp_filter(nodes,workers,timeout):
    # Hysteria2 is UDP-based: retain it for the native Mihomo UDP check.
    udp_nodes=[n for n in nodes if n.protocol=="hysteria2"]
    tcp_nodes=[n for n in nodes if n.protocol!="hysteria2"]
    tcp_workers=max(16,min(int(CFG.get("tcp_workers",128)),256))
    sem=asyncio.Semaphore(tcp_workers); good=list(udp_nodes); done=0; started=time.monotonic()
    set_state(stage="TCP prefilter",done=0,total=len(tcp_nodes),available=len(good),working=0,rate=0,eta=0,detail=f"Потоки TCP: {tcp_workers}")
    async def one(n):
        async with sem: return n,await asyncio.to_thread(tcp_probe,n,timeout)
    tasks=[asyncio.create_task(one(n)) for n in tcp_nodes]
    for task in asyncio.as_completed(tasks):
        n,ms=await task; done+=1; n.tcp_ms=ms
        if ms is not None: good.append(n)
        elapsed=max(time.monotonic()-started,.001); rate=done/elapsed
        set_state(done=done,total=len(tcp_nodes),available=len(good),rate=rate,eta=(len(tcp_nodes)-done)/rate if rate else 0)
    log(f"TCP завершён: {len(good)}/{len(nodes)} доступно")
    return good
def core_path(name):
    for p in (CORES/name,Path(shutil.which(name) or "/nonexistent")):
        if p.exists() and os.access(p,os.X_OK): return str(p)
    return None
def xray_outbound(n):
    p=urllib.parse.urlsplit(n.uri); q=urllib.parse.parse_qs(p.query)
    obj={}
    if n.protocol=="vmess":
        obj,_,_=vmess_fields(n.uri)
    sec=(q.get("security") or (["tls"] if str(obj.get("tls","")).lower()=="tls" else ["none"]))[0]
    net=(q.get("type") or [str(obj.get("net","tcp"))])[0]
    server=(q.get("sni") or [str(obj.get("sni") or n.host)])[0]
    fp=(q.get("fp") or [str(obj.get("fp") or "chrome")])[0]
    stream={"network":net}
    if sec in ("tls","reality"):
        if sec=="reality":
            stream["security"]="reality"
            stream["realitySettings"]={"serverName":server,"fingerprint":fp,"publicKey":(q.get("pbk") or [""])[0],"shortId":(q.get("sid") or [""])[0],"spiderX":(q.get("spx") or ["/"])[0]}
        else:
            stream["security"]="tls"; stream["tlsSettings"]={"serverName":server,"fingerprint":fp}
            alpn=(q.get("alpn") or ([str(obj.get("alpn"))] if obj.get("alpn") else []))
            if alpn: stream["tlsSettings"]["alpn"]=alpn[0].split(",")
            if str(obj.get("allowInsecure","0")) in ("1","true"): stream["tlsSettings"]["allowInsecure"]=True
    if net=="ws":
        stream["wsSettings"]={"path":(q.get("path") or [str(obj.get("path") or "/")])[0],"headers":{"Host":(q.get("host") or [str(obj.get("host") or "")])[0]}}
    elif net=="grpc":
        stream["grpcSettings"]={"serviceName":(q.get("serviceName") or [str(obj.get("path") or "")])[0]}
    elif net=="h2":
        stream["httpSettings"]={"path":(q.get("path") or [str(obj.get("path") or "/")])[0],"host":(q.get("host") or [str(obj.get("host") or n.host)])[0].split(",")}
    elif net=="kcp":
        stream["kcpSettings"]={"header":{"type":(q.get("headerType") or ["none"])[0]}}
        if q.get("seed"): stream["kcpSettings"]["seed"]=q["seed"][0]
    elif net=="quic":
        stream["quicSettings"]={"security":(q.get("quicSecurity") or ["none"])[0],"key":(q.get("key") or [""])[0],"header":{"type":(q.get("headerType") or ["none"])[0]}}
    elif net=="tcp" and q.get("headerType") and q["headerType"][0]!="none":
        stream["tcpSettings"]={"header":{"type":q["headerType"][0]}}
    elif net in ("httpupgrade","xhttp"):
        stream["httpupgradeSettings" if net=="httpupgrade" else "xhttpSettings"]={"path":(q.get("path") or [str(obj.get("path") or "/")])[0],"host":(q.get("host") or [str(obj.get("host") or "")])[0]}
    if n.protocol=="vless":
        u={"id":urllib.parse.unquote(p.username or ""),"encryption":"none"}
        if q.get("flow"): u["flow"]=q["flow"][0]
        return {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":n.host,"port":n.port,"users":[u]}]},"streamSettings":stream}
    if n.protocol=="trojan":
        return {"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":n.host,"port":n.port,"password":urllib.parse.unquote(p.username or "")}]},"streamSettings":stream}
    if n.protocol=="vmess":
        return {"tag":"proxy","protocol":"vmess","settings":{"vnext":[{"address":n.host,"port":n.port,"users":[{"id":str(obj.get("id","")),"alterId":int(obj.get("aid",0)),"security":str(obj.get("scy","auto"))}]}]},"streamSettings":stream}
    raise ValueError("Xray does not support this protocol")
def mihomo_proxy(n):
    p=urllib.parse.urlsplit(n.uri); q=urllib.parse.parse_qs(p.query)
    obj={}
    if n.protocol=="vmess": obj,_,_=vmess_fields(n.uri)
    d={"name":"bunker-node","type":n.protocol,"server":n.host,"port":n.port}
    if n.protocol=="vless":
        d.update({"uuid":urllib.parse.unquote(p.username or ""),"network":(q.get("type") or ["tcp"])[0],"tls":(q.get("security") or ["none"])[0] in ("tls","reality"),"client-fingerprint":(q.get("fp") or ["chrome"])[0]})
        if (q.get("security") or [""])[0]=="reality":
            d["reality-opts"]={"public-key":(q.get("pbk") or [""])[0],"short-id":(q.get("sid") or [""])[0]}
    elif n.protocol=="vmess":
        d.update({"uuid":str(obj.get("id","")),"alterId":int(obj.get("aid",0)),"cipher":str(obj.get("scy","auto")),"network":str(obj.get("net","tcp")),"tls":str(obj.get("tls","")).lower()=="tls"})
        if obj.get("sni"): d["servername"]=str(obj["sni"])
    elif n.protocol=="trojan":
        d.update({"password":urllib.parse.unquote(p.username or ""),"sni":(q.get("sni") or [n.host])[0],"skip-cert-verify":(q.get("allowInsecure") or ["0"])[0] in ("1","true")})
        if q.get("type"): d["network"]=q["type"][0]
    elif n.protocol=="hysteria2":
        d.update({"password":urllib.parse.unquote(p.username or ""),"sni":(q.get("sni") or [n.host])[0]})
        if q.get("obfs"): d["obfs"]=q["obfs"][0]; d["obfs-password"]=(q.get("obfs-password") or [""])[0]
    if n.protocol=="vless" and d.get("tls"): d["servername"]=(q.get("sni") or [n.host])[0]
    net=d.get("network")
    if net=="ws":
        path=(q.get("path") or [str(obj.get("path") or "/")])[0]
        host=(q.get("host") or [str(obj.get("host") or n.host)])[0]
        d["ws-opts"]={"path":path,"headers":{"Host":host}}
    elif net=="grpc":
        d["grpc-opts"]={"grpc-service-name":(q.get("serviceName") or [str(obj.get("path") or "")])[0]}
    elif net=="h2":
        d["h2-opts"]={"path":(q.get("path") or [str(obj.get("path") or "/")])[0],"host":(q.get("host") or [str(obj.get("host") or n.host)])[0].split(",")}
    return d
def curl_test(port,url,timeout):
    cmd=["curl","-k","-L","-sS","-o","/dev/null","-w","%{http_code}","--connect-timeout",str(timeout),"--max-time",str(timeout), "--socks5-hostname",f"127.0.0.1:{port}",url]
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout+2)
        return p.returncode==0 and p.stdout.strip() in ("200","204")
    except Exception: return False
def build_xray_batch_config(nodes,base_port):
    inbounds=[]; outbounds=[{"protocol":"freedom","tag":"direct"}]; rules=[]; ports=[]
    for i,n in enumerate(nodes):
        port=base_port+i; inbound_tag=f"in-{i}"; outbound_tag=f"proxy-{i}"
        ports.append(port)
        inbounds.append({"listen":"127.0.0.1","port":port,"protocol":"socks","tag":inbound_tag,"settings":{"auth":"noauth","udp":False}})
        outbound=xray_outbound(n); outbound["tag"]=outbound_tag; outbounds.append(outbound)
        rules.append({"type":"field","inboundTag":[inbound_tag],"outboundTag":outbound_tag})
    return {"log":{"loglevel":"error"},"inbounds":inbounds,"outbounds":outbounds,"routing":{"domainStrategy":"AsIs","rules":rules}},ports

def build_mihomo_batch_config(nodes,api_port):
    proxies=[]; names=[]
    for i,n in enumerate(nodes):
        name=f"bkr-{i}"
        proxy=mihomo_proxy(n); proxy["name"]=name
        proxies.append(proxy); names.append(name)
    cfg={"mixed-port":api_port+1000,"external-controller":f"127.0.0.1:{api_port}","secret":"","allow-lan":False,"mode":"rule","log-level":"error","proxies":proxies}
    return cfg,names

def run_xray_batch(nodes,core,timeout,base_port):
    """Run one Xray process for a batch; each node gets its own SOCKS inbound."""
    if not nodes: return []
    with tempfile.TemporaryDirectory(prefix="bkr_xray_batch_") as td:
        cfg,ports=build_xray_batch_config(nodes,base_port)
        f=Path(td)/"config.json"; f.write_text(json.dumps(cfg),encoding="utf-8")
        proc=subprocess.Popen([core,"run","-c",str(f)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            def check(item):
                i,n=item; t=time.perf_counter()
                # Wait until this inbound accepts connections, then run one HTTP probe.
                deadline=time.monotonic()+5
                ready=False
                while time.monotonic()<deadline and proc.poll() is None:
                    try:
                        with socket.create_connection(("127.0.0.1",ports[i]),timeout=.35):
                            ready=True
                            break
                    except OSError:
                        time.sleep(.15)
                ok=ready and curl_test(ports[i],TEST_URL,min(6,max(3,timeout)))
                return (n,int((time.perf_counter()-t)*1000)) if ok else (n,None)
            # Limit curl subprocesses to four to protect Android RAM/CPU.
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(nodes),4)) as pool:
                return list(pool.map(check,enumerate(nodes)))
        finally:
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill()

def run_mihomo_batch(nodes,core,timeout,api_port):
    """Run one Mihomo process for a batch and query each proxy through its controller."""
    if yaml is None: raise RuntimeError("PyYAML missing: pip install -r rkp_parser/requirements.txt")
    if not nodes: return []
    with tempfile.TemporaryDirectory(prefix="bkr_mihomo_batch_") as td:
        cfg,names=build_mihomo_batch_config(nodes,api_port)
        f=Path(td)/"config.yaml"; f.write_text(yaml.safe_dump(cfg,allow_unicode=True,sort_keys=False),encoding="utf-8")
        proc=subprocess.Popen([core,"-d",td,"-f",str(f)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            def check(item):
                i,n=item; started=time.perf_counter()
                url=urllib.parse.quote(names[i],safe="")
                target=f"http://127.0.0.1:{api_port}/proxies/{url}/delay?url={urllib.parse.quote(TEST_URL,safe='')}&timeout={int(timeout*1000)}"
                deadline=time.monotonic()+min(8,max(3,timeout))
                while time.monotonic()<deadline and proc.poll() is None:
                    try:
                        req=urllib.request.Request(target)
                        with urllib.request.urlopen(req,timeout=2) as response: obj=json.loads(response.read().decode())
                        delay=int(obj.get("delay",0))
                        if delay>0: return n,delay
                    except Exception: time.sleep(.15)
                return n,None
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(nodes),32)) as pool:
                return list(pool.map(check,enumerate(nodes)))
        finally:
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill()

async def check_engine(nodes,engine,workers,timeout):
    core=core_path(engine)
    if not core:
        log(f"[{engine.upper()}] Ядро не найдено: установи его в rkp_parser/cores/{engine} или PATH")
        return []
    protocols=("vless","vmess","trojan") if engine=="xray" else ("vless","vmess","trojan","hysteria2")
    selected=[n for n in nodes if n.protocol in protocols]
    total=len(selected)
    if not total:
        log(f"[{engine.upper()}] Нет узлов для проверки")
        return []
    batch_size=max(4,min(int(CFG.get("batch_size",8)),16))
    batches=[selected[i:i+batch_size] for i in range(0,total,batch_size)]
    good=[]; done=0; started=time.monotonic()
    set_state(stage=engine.upper()+" batch check",done=0,total=total,working=0,available=len(nodes),rate=0,eta=0,detail=f"Один процесс на пачку | размер пачки: {batch_size}")
    partial=OUT/f"{engine}.partial.txt"
    partial.write_text("",encoding="utf-8")
    for batch_no,batch in enumerate(batches):
        try:
            base=18000+(batch_no*batch_size)%30000 if engine=="xray" else int(CFG.get("mihomo_api_port",17891))
            if engine=="xray":
                results=await asyncio.to_thread(run_xray_batch,batch,core,timeout,base)
            else:
                results=await asyncio.to_thread(run_mihomo_batch,batch,core,timeout,base)
            for node,ms in results:
                done+=1
                if ms is not None:
                    node.engine=engine; node.check_ms=ms; node.status="working"; good.append(node)
            # Checkpoint after every batch: completed results survive interruption.
            partial.write_text("\n".join(n.uri for n in good)+("\n" if good else ""),encoding="utf-8")
        except Exception as exc:
            done+=len(batch)
            log(f"[{engine.upper()} BATCH {batch_no+1}/{len(batches)} ERROR] {type(exc).__name__}: {exc}")
        elapsed=max(time.monotonic()-started,.001); rate=done/elapsed
        set_state(done=done,total=total,working=len(good),rate=rate,eta=(total-done)/rate if rate else 0,
                  detail=f"Пачка {batch_no+1}/{len(batches)} | узлов в пачке: {len(batch)}")
    good.sort(key=lambda n:(n.check_ms or 999999,n.tcp_ms or 999999))
    partial.write_text("\n".join(n.uri for n in good)+("\n" if good else ""),encoding="utf-8")
    log(f"[{engine.upper()}] Рабочих: {len(good)}/{total}; пачек: {len(batches)}")
    return good
def geo_lookup(host):
    # Prefer the same offline MaxMind database used by the existing Bunker engine.
    # It avoids per-IP public API limits and gives consistent country results.
    try:
        sys.path.insert(0,str(ROOT.parent))
        from engine.geo import get_country_code
        code=get_country_code(host)
        if code and code not in ("UN","??"):
            return code.upper()
    except Exception:
        pass
    try: ip=str(ipaddress.ip_address(host))
    except ValueError:
        try: ip=socket.gethostbyname(host)
        except Exception: return "??"
    cache=OUT/"geo_cache.json"
    try: data=json.loads(cache.read_text("utf-8")) if cache.exists() else {}
    except Exception: data={}
    if ip in data: return data[ip]
    try:
        req=urllib.request.Request(f"https://ipwho.is/{ip}?fields=success,country_code",headers={"User-Agent":UA})
        with urllib.request.urlopen(req,timeout=float(CFG.get("geoip_timeout",4))) as r: obj=json.loads(r.read().decode())
        code=obj.get("country_code","??") if obj.get("success") else "??"
    except Exception: code="??"
    data[ip]=code
    try: cache.write_text(json.dumps(data),encoding="utf-8")
    except Exception: pass
    return code
def save(verified,xray,mihomo,failed,unsupported):
    OUT.mkdir(parents=True,exist_ok=True)
    for name,items in (("all.txt",verified),("xray.txt",xray),("mihomo.txt",mihomo),("failed.txt",failed),("unsupported.txt",unsupported)):
        (OUT/name).write_text("\n".join(n.uri for n in items)+("\n" if items else ""),encoding="utf-8")
    report={"generated_at":time.strftime("%Y-%m-%dT%H:%M:%S%z"),"working_xray":len(xray),"working_mihomo":len(mihomo),"unique_working":len(verified),"failed":len(failed),"unsupported":len(unsupported),"results":[asdict(n) for n in verified+failed+unsupported]}
    (OUT/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8")
def install_cores():
    CORES.mkdir(parents=True,exist_ok=True)
    arch=os.uname().machine.lower()
    android=bool(os.environ.get("PREFIX","").startswith("/data/data/com.termux"))
    arm=arch in ("aarch64","arm64")
    if not arm and arch not in ("x86_64","amd64"): raise RuntimeError(f"Unsupported CPU: {arch}")
    if android:
        xpat="Xray-android-arm64-v8a.zip" if arm else "Xray-android-amd64.zip"
        mpat="mihomo-android-arm64-v8-" if arm else "mihomo-android-amd64-"
    else:
        xpat="Xray-linux-arm64-v8a.zip" if arm else "Xray-linux-64.zip"
        mpat="mihomo-linux-arm64" if arm else "mihomo-linux-amd64-v1."
    for repo,pattern,binary in (("XTLS/Xray-core",xpat,"xray"),("MetaCubeX/mihomo",mpat,"mihomo")):
        try:
            rel=json.loads(http_get(f"https://api.github.com/repos/{repo}/releases/latest",20,2_000_000))
            assets=rel.get("assets",[])
            asset=next((x for x in assets if pattern in x.get("name","") and x["name"].endswith((".zip",".gz"))),None)
            if not asset: raise RuntimeError(f"no matching release asset: {pattern}")
            raw=http_get(asset["browser_download_url"],60,100_000_000)
            target=CORES/binary
            if asset["name"].endswith(".zip"):
                archive=CORES/(binary+".zip"); archive.write_bytes(raw)
                with zipfile.ZipFile(archive) as z:
                    member=next((x for x in z.namelist() if Path(x).name in (binary,"xray","mihomo")),None)
                    if not member: member=next((x for x in z.namelist() if Path(x).name.startswith(binary)),None)
                    if not member: raise RuntimeError("binary missing in archive")
                    target.write_bytes(z.read(member))
                archive.unlink(missing_ok=True)
            else:
                target.write_bytes(gzip.decompress(raw))
            target.chmod(0o755)
            log(f"[CORE] Установлено: {binary} ({asset['name']})")
        except Exception as e: log(f"[CORE FAIL] {binary}: {e}")
async def run(args):
    OUT.mkdir(parents=True,exist_ok=True)
    if LIVE:
        DEBUG_LOG.write_text("",encoding="utf-8")
    panel=asyncio.create_task(panel_loop()) if LIVE else None
    try:
        set_state(stage="Сбор источников",done=0,total=0,working=0,available=0,rate=0,eta=0,detail="Загрузка подписок и Telegram")
        nodes=apply_filters(await collect_sources())
        if args.limit>0: nodes=nodes[:args.limit]
        set_state(stage="Фильтрация",done=0,total=0,detail=f"После фильтров: {len(nodes)} узлов")
        if not args.no_tcp_prefilter: nodes=await tcp_filter(nodes,args.workers,args.timeout)
        x=[]; m=[]
        if args.engine in ("xray","both"): x=await check_engine(nodes,"xray",args.workers,args.core_timeout)
        if args.engine in ("mihomo","both"): m=await check_engine(nodes,"mihomo",args.workers,args.core_timeout)
        set_state(stage="Определение стран",done=0,total=len(x)+len(m),working=len({n.key for n in x+m}),rate=0,eta=0)
        union={}
        for n in x+m: union.setdefault(n.key,n)
        verified=list(union.values())
        for i,n in enumerate(verified,1):
            n.country=await asyncio.to_thread(geo_lookup,n.host)
            set_state(done=i,total=len(verified),working=len(verified),rate=0,eta=0)
        good_keys=set(union)
        supported=set()
        if args.engine in ("xray","both"): supported.update(("vless","vmess","trojan"))
        if args.engine in ("mihomo","both"): supported.update(("vless","vmess","trojan","hysteria2"))
        failed=[n for n in nodes if n.protocol in supported and n.key not in good_keys]
        unsupported=[n for n in nodes if n.protocol not in supported]
        set_state(stage="Сохранение",done=0,total=0,working=len(verified),available=len(nodes),rate=0,eta=0,detail="Запись результатов")
        save(verified,x,m,failed,unsupported)
        set_state(stage="ЗАВЕРШЕНО",done=1,total=1,working=len(verified),available=len(nodes),rate=0,eta=0,detail=f"Xray {len(x)} | Mihomo {len(m)} | Ошибки {len(failed)}")
        log(f"ГОТОВО | Xray: {len(x)} | Mihomo: {len(m)} | рабочих: {len(verified)} | не прошли: {len(failed)} | не поддерживаются выбранным режимом: {len(unsupported)} | результаты: {OUT}")
        if LIVE: draw_panel()
    finally:
        if panel:
            panel.cancel()
            try: await panel
            except asyncio.CancelledError: pass
def main():
    p=argparse.ArgumentParser(description="Bunker RKP Parser — Termux")
    p.add_argument("--engine",choices=("xray","mihomo","both"),default="both")
    p.add_argument("--workers",type=int,default=int(CFG.get("workers",4))); p.add_argument("--timeout",type=float,default=float(CFG.get("tcp_timeout",1.5)))
    p.add_argument("--core-timeout",type=int,default=int(CFG.get("core_timeout",18))); p.add_argument("--limit",type=int,default=0)
    p.add_argument("--no-tcp-prefilter",action="store_true"); p.add_argument("--install-cores",action="store_true")
    a=p.parse_args(); a.workers=max(1,min(a.workers,16))
    if a.install_cores: install_cores()
    loop=asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(max_workers=max(32,min(int(CFG.get("tcp_workers",128)),256))))
    try: loop.run_until_complete(run(a))
    finally: loop.close()
if __name__=="__main__":
    try: main()
    except KeyboardInterrupt: log("Остановлено пользователем"); sys.exit(130)
