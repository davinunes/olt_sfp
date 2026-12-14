#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
oltweb.py — interface web para a OLT SFP Stick.

Sobe um servidor local (por padrão 127.0.0.1:8080) usando APENAS a biblioteca
padrão + a mesma camada de protocolo de oltctl.py/olt_protocol.py.

Uso:
    python oltweb.py
    python oltweb.py --bind 0.0.0.0 --port 8080 --open

Requer: pip install scapy (Npcap no Windows).
"""

import argparse
import hashlib
import json
import os
import threading
import time
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from olt_protocol import (
    DISCOVERY_IDS, FLASH_BLOCK, FLASH_READ_DATA, FLASH_READ_HDR, FLASH_SIZE,
    HOST_MAC, MSG_ID_NAMES, MSG_IDS, OLT_MAC, REG_DOCS, OltClient,
    decode_content, discover_olts, find_interface, list_interfaces,
)
from oltctl import SET_SPECS, resolve_set_key

CLIENT = None
API_LOCK = threading.Lock()
EVENTS = deque(maxlen=200)

STATUS_FIELDS = [
    ('Versão', 'OltVersion'), ('DNA', 'FpgaDna'), ('Uptime', 'OltUpTime'),
    ('Temperatura', 'OltTemperature'), ('Temp. máx.', 'OltTemperatureMax'),
    ('V. interna', 'OltIntVoltage'), ('V. auxiliar', 'OltAuxVoltage'),
    ('Máx. ONUs', 'MaxONU'), ('Modo OMCI', 'OmciMode'),
    ('ONUs online', 'OnuOnlineNumber'),
]

OPTICAL_FIELDS = [
    ('TX Óptico', 'OpticalTxEnable'), ('Tensão Óptica', 'OpticalVoltage'),
    ('Corrente Óptica', 'OpticalCurrent'), ('Potência Óptica', 'OpticalPower'),
    ('Temp. Óptica', 'OpticalTemperature'), ('Sinal (SD)', 'OpticalSD'),
    ('Broadcast TX', 'BroadcastTxCnt'), ('Broadcast RX', 'BroadcastRxCnt'),
    ('Multicast TX', 'MulticastTxCnt'), ('Multicast RX', 'MulticastRxCnt'),
    ('Unicast TX', 'UnicastTxCnt'), ('Unicast RX', 'UnicastRxCnt'),
    ('Erros OMCI', 'OmciErrorCnt'), ('Erros BIP', 'BipErrorCnt'),
]

DUMP = {
    'running': False, 'done': 0, 'total': 0, 'missing': 0,
    'file': None, 'sha256': None, 'error': None, 'started': 0,
}
DUMP_LOCK = threading.Lock()
CONFIG = {}


def log_event(kind, text):
    EVENTS.append({'t': time.strftime('%H:%M:%S'), 'kind': kind, 'text': text})


def as_int(value, default=0):
    if value is None:
        return default
    return int(value, 0) if isinstance(value, str) else int(value)


def frame_json(frame):
    if not frame:
        return None
    return {
        'tsx': frame.tsx, 'len': frame.len, 'type': frame.type_name,
        'msg_id': f'0x{frame.msg_id:04x}', 'msg_name': frame.msg_name,
        'onuid': f'0x{frame.onuid:02x}',
        'content_hex': frame.content.hex(),
        'decoded': decode_content(frame.msg_id, frame.content),
    }


def api_get(name, onuid=0xFF, timeout=None):
    mid = resolve_get(name)
    frame = CLIENT.get(mid, onuid & 0xFF, timeout)
    log_event('rx' if frame else 'warn',
              f'Get {MSG_IDS.get(mid, hex(mid))} onu=0x{onuid & 0xFF:02x} '
              f'{"OK" if frame else "sem resposta"}')
    return frame_json(frame)


def resolve_get(text):
    key = str(text).strip()
    if key in MSG_IDS:
        return MSG_IDS[key]
    for name, mid in MSG_IDS.items():
        if name.lower() == key.lower():
            return mid
    try:
        return int(key, 0) & 0xFFFF
    except ValueError:
        raise ValueError(f'comando desconhecido: {text}') from None


def api_status(timeout=None):
    out = []
    with API_LOCK:
        for label, name in STATUS_FIELDS:
            mid = MSG_IDS[name]
            frame = CLIENT.get(mid, 0xFF, timeout)
            out.append({
                'label': label, 'name': name,
                'value': decode_content(mid, frame.content) if frame else 'sem resposta',
                'ok': bool(frame),
            })
    return out


def api_onus(timeout=None, refresh_opt=False):
    with API_LOCK:
        m = CLIENT.get(MSG_IDS['MaxONU'], 0xFF, timeout)
        total = m.content[0] if m and m.content else 32
        rows = []
        for onuid in range(total):
            st = CLIENT.get(MSG_IDS['OnuStatus'], onuid, timeout)
            is_online = bool(st and st.content and st.content[0] == 1)
            if refresh_opt and is_online:
                CLIENT.get(MSG_IDS['OnuOpticalInfoUpdate'], onuid, timeout)
                time.sleep(0.15)
            sn = CLIENT.get(MSG_IDS['OnuGponSn'], onuid, timeout)
            up = CLIENT.get(MSG_IDS['OnuUpTime'], onuid, timeout)
            rx = CLIENT.get(MSG_IDS['OnuRxPower'], onuid, timeout)
            opt = CLIENT.get(MSG_IDS['OnuOpticalInfo'], onuid, timeout)
            rs = CLIENT.get(MSG_IDS['OnuLastOfflineReason'], onuid, timeout)
            rows.append({
                'onu': onuid,
                'status': decode_content(0x0201, st.content) if st else 'sem resposta',
                'serial': decode_content(0x0206, sn.content) if sn else '-',
                'uptime': decode_content(0x0202, up.content) if up else '-',
                'rx': decode_content(0x0205, rx.content) if rx else '-',
                'optical': decode_content(0x020F, opt.content) if opt else '-',
                'reason': decode_content(0x020D, rs.content) if rs else '-',
            })
    return {'max': total, 'rows': rows}


def api_scan(timeout=None):
    out = []
    with API_LOCK:
        for name in DISCOVERY_IDS:
            mid = MSG_IDS[name]
            frame = CLIENT.get(mid, 0xFF, timeout)
            out.append({
                'name': name,
                'ok': bool(frame),
                'value': decode_content(mid, frame.content) if frame else '',
            })
    return out


def api_optical(timeout=None):
    out = []
    with API_LOCK:
        for label, name in OPTICAL_FIELDS:
            mid = MSG_IDS[name]
            frame = CLIENT.get(mid, 0xFF, timeout)
            out.append({
                'label': label, 'name': name,
                'value': decode_content(mid, frame.content) if frame else 'sem resposta',
                'ok': bool(frame),
            })
    return out


def api_set(command, value, onu, confirm, timeout=None):
    if confirm is not True:
        raise ValueError('confirmação obrigatória (confirm=true)')
    key = resolve_set_key(str(command))
    mid, parser, hint, needs_onu = SET_SPECS[key]
    if needs_onu and onu == 0xFF:
        raise ValueError('este comando exige um índice de ONU')
    content = parser(str(value) if value is not None else None)
    with API_LOCK:
        frame = CLIENT.set(mid, content, onu & 0xFF, timeout)
    log_event('tx' if frame else 'warn',
              f'Set {key} onu=0x{onu & 0xFF:02x} content={content.hex() or "vazio"}')
    return {
        'command': key, 'msg_id': f'0x{mid:04x}', 'onuid': f'0x{onu & 0xFF:02x}',
        'content_hex': content.hex(), 'response': frame_json(frame),
        'ack': bool(frame and frame.content and frame.content[0]),
    }


def api_flash_read(addr, timeout=None):
    addr = int(addr, 0)
    with API_LOCK:
        frame = CLIENT.flash_read(addr, timeout)
    if not frame:
        return None
    lines = []
    c = frame.content
    for off in range(0, len(c), 16):
        chunk = c[off:off+16]
        txt = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'{off:04X}: {chunk.hex(" "):<47s} {txt}')
    return {'addr': f'0x{addr:06X}', 'bytes': len(c), 'lines': lines,
            'hex': c.hex()}


def dump_worker(path, start, end, timeout, verify):
    try:
        start = max(0, start)
        end = min(end, FLASH_SIZE)
        blocks = (end - start + FLASH_READ_DATA - 1) // FLASH_READ_DATA
        missing = 0
        t0 = time.perf_counter()
        with DUMP_LOCK:
            DUMP.update(running=True, done=0, total=blocks, missing=0,
                        file=path, sha256=None, error=None, started=t0)
        with open(path, 'wb') as fh:
            for i in range(blocks):
                addr = start + i * FLASH_READ_DATA
                take = min(FLASH_READ_DATA, end - addr)
                with API_LOCK:
                    frame = CLIENT.flash_read(addr, timeout)
                if frame and len(frame.content) == FLASH_BLOCK:
                    fh.write(frame.content[FLASH_READ_HDR:FLASH_READ_HDR + take])
                else:
                    fh.write(b'\xff' * take)
                    missing += 1
                with DUMP_LOCK:
                    DUMP['done'] = i + 1
                    DUMP['missing'] = missing
        with open(path, 'rb') as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        manifest = {
            'device': CLIENT.olt_mac, 'start': start, 'end': end,
            'block': FLASH_READ_DATA, 'hdr_skipped': FLASH_READ_HDR,
            'bytes': os.path.getsize(path),
            'blocks': blocks, 'missing': missing, 'sha256': digest,
            'seconds': round(time.perf_counter() - t0, 2),
        }
        with open(path + '.json', 'w', encoding='utf-8') as fh:
            json.dump(manifest, fh, indent=2, ensure_ascii=False)
        with DUMP_LOCK:
            DUMP.update(running=False, sha256=digest,
                        error=f'{missing} blocos sem resposta' if missing else None)
        log_event('ok', f'Dump concluído: {os.path.getsize(path)} bytes, sha={digest[:16]}')
        if verify:
            with open(path, 'rb') as fh:
                bad = 0
                sample = [start + k * FLASH_READ_DATA for k in
                          range(0, blocks, max(1, blocks // 16))][:16]
                for addr in sample:
                    take = min(FLASH_READ_DATA, end - addr)
                    fh.seek(addr - start)
                    expected = fh.read(take)
                    with API_LOCK:
                        frame = CLIENT.flash_read(addr, timeout)
                    if not frame or len(frame.content) < FLASH_READ_HDR + take or \
                            frame.content[FLASH_READ_HDR:FLASH_READ_HDR + take] != expected:
                        bad += 1
                log_event('ok' if not bad else 'warn',
                          f'Verificação: {len(sample)-bad}/{len(sample)} OK')
    except Exception as exc:
        with DUMP_LOCK:
            DUMP.update(running=False, error=str(exc))
        log_event('err', f'Dump falhou: {exc}')


HTML = r'''<!doctype html>
<html lang="pt-br">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OLT SFP Controller</title>
<style>
:root{
  --bg:#0b0f17;--bg2:#111827;--card:#151c28;--card-hi:#1b2434;--line:#263144;
  --fg:#e6edf6;--mut:#8b9bb4;--ok:#22c55e;--ok-bg:rgba(34,197,94,.12);
  --warn:#f59e0b;--warn-bg:rgba(245,158,11,.12);
  --err:#ef4444;--err-bg:rgba(239,68,68,.12);
  --accent:#3b82f6;--accent-hi:#60a5fa;--accent-bg:rgba(59,130,246,.14);
  --radius:12px;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
header{
  position:sticky;top:0;z-index:20;
  background:rgba(11,15,23,.88);backdrop-filter:blur(10px);
  border-bottom:1px solid var(--line);padding:12px 24px;
  display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;
}
.brand{display:flex;align-items:center;gap:12px}
.logo{
  width:34px;height:34px;border-radius:9px;
  background:linear-gradient(135deg,#2563eb,#06b6d4);
  display:grid;place-items:center;font-weight:800;font-size:13px;color:#fff;letter-spacing:.03em;
  box-shadow:0 4px 14px rgba(37,99,235,.35);
}
h1{font-size:17px;margin:0;font-weight:700;letter-spacing:-.01em}
.sub{font-size:12px;color:var(--mut);font-family:var(--mono)}
.hdr-right{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.pill{
  display:inline-flex;align-items:center;gap:7px;
  font:12px var(--mono);padding:4px 10px;border-radius:999px;
  border:1px solid var(--line);background:var(--card);color:var(--mut);
}
.pill.ok{color:var(--ok);border-color:rgba(34,197,94,.35);background:var(--ok-bg)}
.pill.warn{color:var(--warn);border-color:rgba(245,158,11,.35);background:var(--warn-bg)}
.pill.err{color:var(--err);border-color:rgba(239,68,68,.35);background:var(--err-bg)}
.dot{width:7px;height:7px;border-radius:50%;background:currentColor}
.pill.ok .dot{box-shadow:0 0 8px var(--ok)}

.wrap{max-width:1280px;margin:20px auto;padding:0 20px 40px}

.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}
@media(max-width:900px){.kpis{grid-template-columns:repeat(2,1fr)}}
@media(max-width:540px){.kpis{grid-template-columns:1fr}}
.kpi{
  background:var(--card);border:1px solid var(--line);border-radius:var(--radius);
  padding:14px 16px;display:flex;flex-direction:column;gap:4px;
}
.kpi .k-lbl{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--mut);font-weight:600}
.kpi .k-val{font:700 20px/1.25 var(--mono);color:var(--fg)}
.kpi .k-sub{font-size:12px;color:var(--mut);font-family:var(--mono)}

.tabs{display:flex;gap:6px;border-bottom:1px solid var(--line);margin-bottom:18px;overflow-x:auto;padding-bottom:1px}
.tab{
  background:transparent;border:0;border-bottom:2px solid transparent;border-radius:6px 6px 0 0;
  color:var(--mut);padding:10px 14px;font-weight:600;font-size:13px;cursor:pointer;white-space:nowrap;
  transition:color .15s,background .15s,border-color .15s;
}
.tab:hover{color:var(--fg);background:rgba(255,255,255,.03)}
.tab.active{color:var(--accent-hi);border-bottom-color:var(--accent);background:var(--accent-bg)}
.panel{display:none}
.panel.active{display:block}

.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:920px){.grid{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:18px}
.card.full{grid-column:1/-1}
.card-hdr{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px;flex-wrap:wrap}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--mut);margin:0;font-weight:700}

table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
th{color:var(--mut);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.06em}
tbody tr:hover{background:rgba(255,255,255,.02)}
td.val{font-family:var(--mono);font-size:12.5px}
.ok{color:var(--ok)} .warn{color:var(--warn)} .err{color:var(--err)} .mut{color:var(--mut)}

.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
select,input{
  background:var(--bg);color:var(--fg);border:1px solid var(--line);
  border-radius:8px;padding:8px 11px;font:inherit;outline:none;transition:border-color .15s;
}
select:focus,input:focus{border-color:var(--accent)}
button{
  background:var(--card-hi);color:var(--fg);border:1px solid var(--line);
  border-radius:8px;padding:8px 13px;font:600 13px/1.2 inherit;cursor:pointer;
  transition:border-color .15s,background .15s,transform .05s;
}
button:hover{border-color:var(--accent-hi);background:#222d40}
button:active{transform:translateY(1px)}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.primary:hover{background:#2563eb;border-color:#2563eb}
button.danger{background:#991b1b;border-color:#dc2626;color:#fff}
button.danger:hover{background:#b91c1c}
button.sm{padding:4px 9px;font-size:12px;border-radius:6px}

pre{
  background:var(--bg);border:1px solid var(--line);border-radius:8px;
  padding:12px;overflow:auto;max-height:280px;font:12px/1.5 var(--mono);margin:10px 0 0;color:#cbd5e1;
}
.progress{height:10px;background:var(--bg);border:1px solid var(--line);border-radius:999px;overflow:hidden;margin:12px 0}
.progress>div{height:100%;background:linear-gradient(90deg,var(--accent),#06b6d4);width:0;transition:width .25s}

#log{height:300px;overflow:auto;font:12px/1.55 var(--mono);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px}
#log div{border-bottom:1px solid rgba(38,49,68,.55);padding:3px 0;display:flex;gap:10px}
#log .t{color:var(--mut);flex-shrink:0}

.note{
  font-size:12.5px;color:var(--mut);background:var(--bg2);border:1px solid var(--line);
  border-left:3px solid var(--accent);border-radius:8px;padding:10px 12px;margin-top:10px;
}
.modal-bg{
  position:fixed;inset:0;background:rgba(0,0,0,.65);backdrop-filter:blur(3px);
  display:none;place-items:center;z-index:50;padding:16px;
}
.modal-bg.open{display:grid}
.modal{
  background:var(--card);border:1px solid var(--line);border-radius:14px;
  max-width:440px;width:100%;padding:20px;box-shadow:0 20px 50px rgba(0,0,0,.5);
}
.modal h3{margin:0 0 8px;font-size:16px}
.modal pre{margin:10px 0 16px;max-height:160px}
.modal-actions{display:flex;justify-content:flex-end;gap:8px}

.toast{
  position:fixed;right:20px;bottom:20px;z-index:60;background:var(--card-hi);
  border:1px solid var(--line);border-radius:10px;padding:10px 14px;font-size:13px;
  box-shadow:0 10px 30px rgba(0,0,0,.45);display:none;
}
.toast.show{display:block}
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">OLT</div>
    <div>
      <h1>OLT SFP Controller</h1>
      <div class="sub">L2 EtherType 0x88B6 · <span id="device">48:E6:63:17:48:89</span></div>
    </div>
  </div>
  <div class="hdr-right">
    <span class="pill" id="conn"><span class="dot"></span><span>conectando…</span></span>
    <label class="pill" style="cursor:pointer"><input type="checkbox" id="auto" checked style="margin:0"> Auto 5s</label>
    <button onclick="doDiscover()">Buscar OLT</button>
    <button class="primary" onclick="refreshAll()">Atualizar tudo</button>
  </div>
</header>

<div class="wrap">
  <div class="kpis">
    <div class="kpi"><span class="k-lbl">Versão Firmware</span><span class="k-val" id="kpi-ver">—</span><span class="k-sub" id="kpi-dna">DNA —</span></div>
    <div class="kpi"><span class="k-lbl">ONUs Online</span><span class="k-val" id="kpi-onu">—</span><span class="k-sub" id="kpi-max">Máx. —</span></div>
    <div class="kpi"><span class="k-lbl">Temperatura OLT</span><span class="k-val" id="kpi-temp">—</span><span class="k-sub" id="kpi-tmax">Máx. —</span></div>
    <div class="kpi"><span class="k-lbl">Modo OMCI / Uptime</span><span class="k-val" id="kpi-omci">—</span><span class="k-sub" id="kpi-up">—</span></div>
  </div>

  <nav class="tabs">
    <button class="tab active" onclick="switchTab('overview',this)">Visão Geral &amp; ONUs</button>
    <button class="tab" onclick="switchTab('optical',this)">Óptica &amp; Contadores</button>
    <button class="tab" onclick="switchTab('rw',this)">Leitura &amp; Escrita</button>
    <button class="tab" onclick="switchTab('flash',this)">Flash &amp; Dump</button>
    <button class="tab" onclick="switchTab('diag',this)">Descoberta &amp; Log</button>
  </nav>

  <section id="tab-overview" class="panel active">
    <div class="grid">
      <div class="card">
        <div class="card-hdr"><h2>Telemetria da OLT</h2><button class="sm" onclick="refreshAll()">Ler status</button></div>
        <table id="status"><tbody><tr><td class="mut">carregando…</td></tr></tbody></table>
      </div>
      <div class="card">
        <div class="card-hdr">
          <h2>ONUs Registradas</h2>
          <div class="row">
            <input id="onufilter" placeholder="Filtrar SN ou ID…" style="width:150px;padding:5px 9px;font-size:12px" oninput="renderOnus()">
            <label style="font-size:12px;color:var(--mut);display:flex;align-items:center;gap:4px;cursor:pointer">
              <input type="checkbox" id="hideunused" checked onchange="renderOnus()"> Ocultar Unused
            </label>
            <button class="sm" onclick="loadOnus(true)" title="Envia OnuOpticalInfoUpdate (0x0210) para ONUs Online">Atualizar óptica</button>
            <button class="sm primary" onclick="loadOnus(false)">Consultar ONUs</button>
          </div>
        </div>
        <div style="overflow:auto;max-height:420px">
          <table id="onus"><tbody><tr><td class="mut">—</td></tr></tbody></table>
        </div>
      </div>
    </div>
  </section>

  <section id="tab-optical" class="panel">
    <div class="card">
      <div class="card-hdr"><h2>Módulo Óptico SFP &amp; Contadores PON</h2><button class="primary sm" onclick="loadOptical()">Atualizar óptica</button></div>
      <table id="optical"><tbody><tr><td class="mut">Clique em "Atualizar óptica" para consultar os registradores.</td></tr></tbody></table>
    </div>
  </section>

  <section id="tab-rw" class="panel">
    <div class="grid">
      <div class="card">
        <div class="card-hdr"><h2>Leitura avulsa (Get)</h2></div>
        <div class="row" style="margin-bottom:10px">
          <input id="getfilter" placeholder="Filtrar comando…" style="width:160px" oninput="filterSelect('getcmd','getfilter',meta.get);updateGetHint()">
          <select id="getcmd" style="flex:1" onchange="updateGetHint()"></select>
          <input id="getonu" value="255" style="width:82px" title="onuid (255 = OLT)">
          <button class="primary" onclick="doGet()">Ler</button>
        </div>
        <div class="note" id="gethint">Selecione um registrador para ver para que ele serve.</div>
        <pre id="getout">—</pre>
      </div>

      <div class="card">
        <div class="card-hdr"><h2>Escrita (Set com confirmação)</h2></div>
        <div class="row" style="margin-bottom:10px">
          <select id="setcmd" style="flex:1" onchange="updateSetHint()"></select>
          <input id="setval" placeholder="valor" style="width:130px">
          <input id="setonu" value="255" style="width:80px" title="onuid (255 = OLT)">
          <button class="danger" onclick="doSet()">Escrever…</button>
        </div>
        <div class="note" id="sethint">Selecione um comando para ver o formato esperado e sua função.</div>
        <pre id="setout">—</pre>
      </div>
    </div>
  </section>

  <section id="tab-flash" class="panel">
    <div class="grid">
      <div class="card">
        <div class="card-hdr"><h2>Leitura direta da SPI Flash (256 bytes)</h2></div>
        <div class="row" style="margin-bottom:10px">
          <input id="flashaddr" value="0x7F1000" style="flex:1;font-family:var(--mono)">
          <button onclick="stepFlash(-256)">−256</button>
          <button onclick="stepFlash(256)">+256</button>
          <button class="primary" onclick="flashRead()">Ler bloco</button>
        </div>
        <div class="row" style="margin-bottom:6px">
          <button class="sm" onclick="jumpFlash('0x000000')">0x000000 (FPGA)</button>
          <button class="sm" onclick="jumpFlash('0x1849C0')">0x1849C0 (Header)</button>
          <button class="sm" onclick="jumpFlash('0x7F0000')">0x7F0000 (Calib.)</button>
          <button class="sm" onclick="jumpFlash('0x7F1000')">0x7F1000 (Config)</button>
        </div>
        <div class="note">Nota de hardware: respostas <code>FlashRead</code> trazem 6 bytes <code>0x00</code> no início + 250 bytes úteis da SPI Flash.</div>
        <pre id="flashout">—</pre>
      </div>

      <div class="card">
        <div class="card-hdr"><h2>Dump completo (8 MiB)</h2></div>
        <div class="row">
          <button class="primary" onclick="startDump()">Iniciar dump 8 MiB</button>
          <button onclick="pollDump()">Atualizar</button>
        </div>
        <div class="progress"><div id="bar"></div></div>
        <div class="row" style="justify-content:space-between">
          <span id="dumpinfo" class="pill">parado</span>
          <span id="download"></span>
        </div>
      </div>
    </div>
  </section>

  <section id="tab-diag" class="panel">
    <div class="grid">
      <div class="card">
        <div class="card-hdr"><h2>Varredura de registradores (Scan)</h2><button class="primary sm" onclick="doScan()">Executar scan</button></div>
        <div style="overflow:auto;max-height:320px">
          <table id="scantbl"><tbody><tr><td class="mut">Clique em "Executar scan" para testar os 22 registradores de descoberta.</td></tr></tbody></table>
        </div>
      </div>
      <div class="card">
        <div class="card-hdr"><h2>Log de eventos L2</h2></div>
        <div id="log"></div>
      </div>
    </div>
  </section>
</div>

<div class="modal-bg" id="modal">
  <div class="modal">
    <h3 id="modal-title">Confirmar ação</h3>
    <p id="modal-desc" style="margin:0;color:var(--mut);font-size:13px"></p>
    <pre id="modal-detail"></pre>
    <div class="modal-actions">
      <button onclick="closeModal(false)">Cancelar</button>
      <button class="danger" id="modal-ok" onclick="closeModal(true)">Confirmar</button>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>

<script>
const $ = id => document.getElementById(id);
let meta = {get:[], set:[]};
let onuCache = {max:0, rows:[]};
let modalResolve = null;

function cell(v){return String(v).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}
function toast(msg){
  const t=$('toast'); t.textContent=msg; t.classList.add('show');
  clearTimeout(t._tm); t._tm=setTimeout(()=>t.classList.remove('show'),2800);
}
function askConfirm(title, desc, detail){
  $('modal-title').textContent=title;
  $('modal-desc').textContent=desc;
  $('modal-detail').textContent=detail||'';
  $('modal-detail').style.display=detail?'block':'none';
  $('modal').classList.add('open');
  return new Promise(res=>{modalResolve=res;});
}
function closeModal(ok){
  $('modal').classList.remove('open');
  if(modalResolve){const r=modalResolve;modalResolve=null;r(ok);}
}
function switchTab(name, btn){
  document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));
  btn.classList.add('active');
  $('tab-'+name).classList.add('active');
}
async function j(url, opts){
  const r = await fetch(url, opts);
  const data = await r.json().catch(()=>({error:'resposta inválida'}));
  if(!r.ok || data.error) throw new Error(data.error || r.status);
  return data;
}
function statusBadge(st){
  const s=String(st||'');
  let cls='pill';
  if(s.includes('Online')) cls='pill ok';
  else if(s.includes('Offline')||s.includes('Fail')||s.includes('DyingGasp')||s.includes('Disabled')) cls='pill err';
  else if(s.includes('Ranging')||s.includes('Omci')) cls='pill warn';
  return `<span class="${cls}"><span class="dot"></span><span>${cell(s)}</span></span>`;
}
function filterSelect(selId, inpId, list){
  const q=$(inpId).value.trim().toLowerCase();
  const filtered=list.filter(x=>x.name.toLowerCase().includes(q));
  $(selId).innerHTML=filtered.map(n=>`<option value="${cell(n.name)}">${cell(n.name)}</option>`).join('');
}
function updateGetHint(){
  const name=$('getcmd').value;
  const item=(meta.get||[]).find(x=>x.name===name);
  $('gethint').innerHTML=item
    ? `<strong>${cell(item.name)}</strong> (${cell(item.id)}): ${cell(item.desc || 'Sem descrição cadastrada.')}`
    : 'Selecione um registrador para ver para que ele serve.';
}
function updateSetHint(){
  const name=$('setcmd').value;
  const item=(meta.set||[]).find(x=>x.name===name);
  $('sethint').innerHTML=item
    ? `<strong>${cell(item.name)}</strong> · formato: <code>${cell(item.hint)}</code><br>${cell(item.desc || '')}`
    : 'Selecione um comando.';
}
async function init(){
  try{
    meta = await j('/api/meta');
    $('device').textContent = meta.device;
    $('conn').innerHTML = '<span class="dot"></span><span>online</span>';
    $('conn').className='pill ok';
    for(const [id,list] of [['getcmd',meta.get],['setcmd',meta.set]]){
      $(id).innerHTML = list.map(n=>`<option value="${cell(n.name)}">${cell(n.name)}</option>`).join('');
    }
    updateGetHint();
    updateSetHint();
    await refreshAll(); loadOnus(); pollDump(); loadLog();
  }catch(e){
    $('conn').innerHTML='<span class="dot"></span><span>offline: '+cell(e.message)+'</span>';
    $('conn').className='pill err';
  }
}
async function doDiscover(){
  toast('Procurando OLT em todas as interfaces…');
  try{
    const r = await j('/api/discover',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    if(r.found && r.found.length){
      const hit = r.found[0];
      $('device').textContent = hit.olt_mac.toUpperCase();
      toast(`OLT encontrada: ${hit.olt_mac} (${hit.version}) em ${hit.iface_name}`);
      await refreshAll(); loadOnus(); loadLog();
    }else{
      toast('Nenhuma OLT respondeu ao broadcast 0x88B6.');
    }
  }catch(e){toast('Erro na descoberta: '+e.message);}
}
async function refreshAll(){
  try{
    const s = await j('/api/status');
    const rows = s.rows || s;
    const byName = Object.fromEntries(rows.map(x=>[x.name,x]));
    $('kpi-ver').textContent = byName.OltVersion?.value || '—';
    $('kpi-dna').textContent = 'DNA ' + (byName.FpgaDna?.value || '—');
    $('kpi-onu').textContent = byName.OnuOnlineNumber?.value ?? '—';
    $('kpi-max').textContent = 'Máx. ' + (byName.MaxONU?.value ?? '—');
    $('kpi-temp').textContent = (byName.OltTemperature?.value || '—').split('  ')[0];
    $('kpi-tmax').textContent = 'Máx. ' + ((byName.OltTemperatureMax?.value || '—').split('  ')[0]);
    $('kpi-omci').textContent = byName.OmciMode?.value ?? '—';
    $('kpi-up').textContent = byName.OltUpTime?.value || '—';
    $('status').innerHTML = '<thead><tr><th>Parâmetro</th><th>Valor</th></tr></thead><tbody>'+
      rows.map(x=>`<tr><td>${cell(x.label)} <span class="mut">(${cell(x.name)})</span></td><td class="val ${x.ok?'ok':'warn'}">${cell(x.value)}</td></tr>`).join('')+'</tbody>';
  }catch(e){}
}
async function loadOnus(refreshOpt=false){
  try{
    onuCache = await j('/api/onus' + (refreshOpt ? '?refresh_opt=1' : ''));
    renderOnus();
    if(refreshOpt) toast('Óptica das ONUs atualizada');
  }catch(e){toast('Erro ao consultar ONUs: '+e.message);}
}
function renderOnus(){
  const q=$('onufilter').value.trim().toLowerCase();
  const hide=$('hideunused').checked;
  const rows=(onuCache.rows||[]).filter(r=>{
    if(hide && (String(r.status).includes('Não usada')||String(r.status).includes('Unused'))) return false;
    if(q && !String(r.onu).includes(q) && !String(r.serial).toLowerCase().includes(q) && !String(r.status).toLowerCase().includes(q)) return false;
    return true;
  });
  if(!rows.length){
    $('onus').innerHTML='<tbody><tr><td class="mut">Nenhuma ONU visível com os filtros atuais.</td></tr></tbody>';
    return;
  }
  $('onus').innerHTML='<thead><tr><th>ID</th><th>Status</th><th>Serial GPON</th><th>Uptime</th><th>Sinal RX</th><th>Óptica ONU (DDMI)</th><th>Ações</th></tr></thead><tbody>'+
    rows.map(r=>`<tr>
      <td class="val">${r.onu}</td>
      <td>${statusBadge(r.status)}</td>
      <td class="val">${cell(r.serial)}</td>
      <td class="val">${cell(r.uptime)}</td>
      <td class="val">${cell(r.rx||'-')}</td>
      <td class="val">${cell(r.optical||'-')}</td>
      <td class="row">
        <button class="sm" onclick="quickOnu('activate-onu',${r.onu})">Ativar</button>
        <button class="sm danger" onclick="quickOnu('deactivate-onu',${r.onu})">Desativar</button>
      </td>
    </tr>`).join('')+'</tbody>';
}
async function quickOnu(cmd, onu){
  const ok = await askConfirm('Confirmar ação na ONU', `Enviar ${cmd} para ONU #${onu}?`, `Comando: ${cmd}\nONU: ${onu}`);
  if(!ok) return;
  try{
    const r = await j('/api/set',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({command:cmd,value:'',onu,confirm:true})});
    toast(`${cmd} ONU #${onu}: ${r.ack?'ACK OK':'sem ACK'}`);
    loadOnus(); loadLog();
  }catch(e){toast('ERRO: '+e.message);}
}
async function loadOptical(){
  try{
    const d=await j('/api/optical');
    $('optical').innerHTML='<thead><tr><th>Métrica</th><th>Registrador</th><th>Valor</th></tr></thead><tbody>'+
      d.rows.map(x=>`<tr><td>${cell(x.label)}</td><td class="val mut">${cell(x.name)}</td><td class="val ${x.ok?'ok':'warn'}">${cell(x.value)}</td></tr>`).join('')+'</tbody>';
  }catch(e){toast('Erro óptica: '+e.message);}
}
async function doGet(){
  const name=$('getcmd').value, onu=parseInt($('getonu').value)||255;
  try{const r=await j('/api/get/'+encodeURIComponent(name)+'?onu='+onu);
    $('getout').textContent = r && r.msg_id ? JSON.stringify(r,null,2) : 'sem resposta';
  }catch(e){$('getout').textContent='ERRO: '+e.message;} loadLog();
}
async function doSet(){
  const command=$('setcmd').value, value=$('setval').value, onu=parseInt($('setonu').value)||255;
  const ok = await askConfirm('Confirmar escrita (Set)', 'Esta operação envia um frame L2 de escrita para a OLT.',
    `Comando: ${command}\nValor: ${value || '(vazio)'}\nONU: ${onu}`);
  if(!ok) return;
  try{
    const r=await j('/api/set',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({command,value,onu,confirm:true})});
    $('setout').textContent=JSON.stringify(r,null,2);
    toast(`Set ${command}: ${r.ack?'ACK OK':'sem ACK'}`);
  }catch(e){$('setout').textContent='ERRO: '+e.message;} refreshAll(); loadLog();
}
async function flashRead(){
  try{const r=await j('/api/flash/read?addr='+encodeURIComponent($('flashaddr').value));
    $('flashout').textContent = r && r.lines ? `[${r.addr} · ${r.bytes} bytes]\n` + r.lines.join('\n') : 'sem resposta';
  }catch(e){$('flashout').textContent='ERRO: '+e.message;} loadLog();
}
function jumpFlash(addr){$('flashaddr').value=addr; flashRead();}
function stepFlash(delta){
  const cur=parseInt($('flashaddr').value,0)||0;
  const nxt=Math.max(0,cur+delta);
  $('flashaddr').value='0x'+nxt.toString(16).toUpperCase().padStart(6,'0');
  flashRead();
}
async function startDump(){
  const ok = await askConfirm('Dump completo da Flash', 'Ler toda a flash (8 MiB, 32.768 blocos)? Operação somente de leitura.', 'Intervalo: 0x000000 .. 0x800000\nVerificação: ativada');
  if(!ok) return;
  try{await j('/api/dump',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({start:0,end:0x800000,verify:true})});pollDump();toast('Dump iniciado');}
  catch(e){$('dumpinfo').textContent='ERRO: '+e.message;}
}
async function pollDump(){
  try{
    const d=await j('/api/dump/status');
    const pct=d.total?100*d.done/d.total:0;
    $('bar').style.width=pct.toFixed(1)+'%';
    $('dumpinfo').textContent=`${d.running?'dumpando':'parado'} · ${d.done}/${d.total} blocos (${pct.toFixed(1)}%) · faltas=${d.missing}`;
    $('download').innerHTML = d.sha256 ? `<a href="/api/dump/download" download style="color:var(--accent-hi)">Baixar flash_backup.bin</a> <span class="mut">· sha ${d.sha256.slice(0,12)}…</span>` : '';
  }catch(e){}
}
async function doScan(){
  try{
    const d=await j('/api/scan');
    $('scantbl').innerHTML='<thead><tr><th>Registrador</th><th>Status</th><th>Valor</th></tr></thead><tbody>'+
      d.rows.map(r=>`<tr><td class="val">${cell(r.name)}</td><td class="${r.ok?'ok':'mut'}">${r.ok?'OK':'—'}</td><td class="val">${cell(r.value||'-')}</td></tr>`).join('')+'</tbody>';
  }catch(e){toast('Erro scan: '+e.message);}
}
async function loadLog(){
  try{const d=await j('/api/log');
    $('log').innerHTML=d.slice().reverse().map(x=>`<div><span class="t">${x.t}</span><span class="${x.kind}">${cell(x.text)}</span></div>`).join('');
  }catch(e){}
}
setInterval(()=>{if($('auto').checked) refreshAll();},5000);
setInterval(()=>{pollDump();loadLog();},1500);
init();
</script>
</body>
</html>
'''


class QuietServer(ThreadingHTTPServer):
    """Evita tracebacks de conexões keep-alive fechadas pelo navegador."""

    def handle_error(self, request, client_address):
        import sys
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)) \
                or getattr(exc, 'winerror', None) in (10054, 10053):
            return
        super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False), 'application/json; charset=utf-8')

    def send_html(self):
        self._send(200, HTML, 'text/html; charset=utf-8')

    def _body(self):
        n = int(self.headers.get('Content-Length', '0'))
        raw = self.rfile.read(n) if n else b'{}'
        return json.loads(raw or b'{}')

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        q = parse_qs(u.query)
        try:
            if path in ('/', '/index.html'):
                return self.send_html()
            if path == '/api/meta':
                return self.send_json({
                    'device': CLIENT.olt_mac,
                    'iface': CLIENT.iface,
                    'get': [{'name': n, 'id': f'0x{mid:04X}', 'desc': REG_DOCS.get(n, '')}
                            for n, mid in MSG_IDS.items()],
                    'set': [{'name': k, 'hint': v[2],
                             'desc': REG_DOCS.get(MSG_ID_NAMES.get(v[0], ''), '')}
                            for k, v in SET_SPECS.items()],
                    'flash_size': FLASH_SIZE,
                })
            if path == '/api/status':
                return self.send_json({'rows': api_status(CONFIG.get('timeout'))})
            if path == '/api/optical':
                return self.send_json({'rows': api_optical(CONFIG.get('timeout'))})
            if path == '/api/onus':
                ref = q.get('refresh_opt', ['0'])[0] in ('1', 'true', 'yes')
                return self.send_json(api_onus(CONFIG.get('timeout'), refresh_opt=ref))
            if path == '/api/scan':
                return self.send_json({'rows': api_scan(CONFIG.get('timeout'))})
            if path.startswith('/api/get/'):
                name = unquote(path[len('/api/get/'):])
                onu = int(q.get('onu', ['255'])[0], 0)
                with API_LOCK:
                    r = api_get(name, onu, CONFIG.get('timeout'))
                return self.send_json(r or {})
            if path == '/api/flash/read':
                addr = q.get('addr', ['0'])[0]
                return self.send_json(api_flash_read(addr, CONFIG.get('timeout')) or {})
            if path == '/api/dump/status':
                with DUMP_LOCK:
                    d = dict(DUMP)
                d.pop('started', None)
                return self.send_json(d)
            if path == '/api/dump/download':
                p = DUMP.get('file') or CONFIG['dump_file']
                if not p or not os.path.exists(p):
                    return self.send_json({'error': 'arquivo ainda não disponível'}, 404)
                with open(p, 'rb') as fh:
                    data = fh.read()
                self.send_response(200)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Disposition',
                                 'attachment; filename="flash_backup.bin"')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if path == '/api/log':
                return self.send_json(list(EVENTS))
            return self.send_json({'error': 'rota não encontrada'}, 404)
        except Exception as exc:
            return self.send_json({'error': str(exc)}, 400)

    def do_POST(self):
        u = urlparse(self.path)
        try:
            data = self._body()
            if u.path == '/api/discover':
                hits = discover_olts(timeout=max(0.6, CONFIG.get('timeout', 0.3)))
                if hits:
                    hit = hits[0]
                    with API_LOCK:
                        CLIENT.rebind(hit['iface'], hit['host_mac'], hit['olt_mac'])
                    log_event('ok', f"OLT descoberta: {hit['olt_mac']} ({hit['version']}) em {hit['iface_name']}")
                else:
                    log_event('warn', 'Nenhuma OLT respondeu ao broadcast de descoberta')
                return self.send_json({
                    'found': hits,
                    'active': {'iface': CLIENT.iface, 'host_mac': CLIENT.host_mac, 'olt_mac': CLIENT.olt_mac},
                })
            if u.path == '/api/set':
                return self.send_json(api_set(
                    data.get('command'), data.get('value'),
                    as_int(data.get('onu'), 255),
                    data.get('confirm') is True, CONFIG.get('timeout')))
            if u.path == '/api/dump':
                with DUMP_LOCK:
                    if DUMP['running']:
                        return self.send_json({'error': 'dump já em andamento'}, 409)
                start = as_int(data.get('start'), 0)
                end = as_int(data.get('end'), FLASH_SIZE)
                verify = bool(data.get('verify', False))
                path = CONFIG['dump_file']
                threading.Thread(target=dump_worker,
                                 args=(path, start, end, CONFIG.get('timeout'), verify),
                                 daemon=True).start()
                log_event('tx', f'Dump iniciado: 0x{start:X}..0x{end:X}')
                return self.send_json({'started': True, 'file': path})
            return self.send_json({'error': 'rota não encontrada'}, 404)
        except Exception as exc:
            return self.send_json({'error': str(exc)}, 400)


def main():
    ap = argparse.ArgumentParser(description='Interface web para OLT SFP Stick')
    ap.add_argument('--bind', default='127.0.0.1', help='endereço de escuta')
    ap.add_argument('--port', type=int, default=8080)
    ap.add_argument('--iface', help='id Npcap da interface')
    ap.add_argument('--olt', default='auto', help='MAC da OLT (padrão auto = descoberta L2)')
    ap.add_argument('--host-mac', default='auto', help='MAC de origem (padrão auto)')
    ap.add_argument('--timeout', type=float, default=0.3)
    ap.add_argument('--dump-file', default='web_flash_backup.bin')
    ap.add_argument('--open', action='store_true', help='abre o navegador')
    args = ap.parse_args()

    global CLIENT, CONFIG
    CONFIG.update(timeout=args.timeout, dump_file=args.dump_file)
    CLIENT = OltClient(iface=args.iface, olt_mac=args.olt,
                       host_mac=args.host_mac, timeout=args.timeout)
    url = f'http://{args.bind}:{args.port}/'
    print(f'OLT Controller: {url}')
    print(f'Interface: {CLIENT.iface}')
    print('Pressione Ctrl+C para encerrar.')
    if args.open:
        threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
    try:
        QuietServer((args.bind, args.port), Handler).serve_forever()
    except KeyboardInterrupt:
        print('\nEncerrando...')
    finally:
        CLIENT.close()


if __name__ == '__main__':
    main()
