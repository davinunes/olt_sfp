#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
oltctl.py — CLI para a OLT SFP Stick (Layer 2, EtherType 0x88B6).

Exemplos:
    python oltctl.py scan
    python oltctl.py status
    python oltctl.py get OltVersion
    python oltctl.py get OnuStatus --onu 0
    python oltctl.py set P2PSwitch 1 --yes
    python oltctl.py set P2PSwitch 1 --dry-run
    python oltctl.py onu-list
    python oltctl.py monitor --interval 2 --count 5
    python oltctl.py flash read 0x7F1000
    python oltctl.py flash erase 0x7F1000 --danger
    python oltctl.py flash write 0x7F1000 firmware.bin --danger

Escritas pedem confirmação interativa, a menos que --yes seja informado.
Operações destrutivas de flash exigem --danger E a frase "EU CONFIRMO".

Requer: pip install scapy (e Npcap no Windows).
"""

import argparse
import hashlib
import json
import os
import signal
import sys
import time
from typing import Callable, Optional, Tuple

from olt_protocol import (
    BROADCAST, DISCOVERY_IDS, FLASH_BLOCK, FLASH_READ_DATA, FLASH_READ_HDR,
    FLASH_SIZE, HOST_MAC, MSG_IDS, MSG_ID_NAMES, MSG_TYPES, OLT_MAC,
    ONU_STATUS, TYPE_GET, TYPE_SET, OltClient, build_payload, decode_content,
    discover_olts, find_interface, list_interfaces,
)

# ---------------------------------------------------------------------------
# Registro de comandos
# ---------------------------------------------------------------------------

def parse_int(s: str) -> bytes:
    v = int(s, 0)
    if not 0 <= v <= 255:
        raise ValueError('valor deve estar entre 0 e 255')
    return bytes([v])


def parse_bool(s: str) -> bytes:
    v = s.strip().lower()
    if v in ('1', 'on', 'true', 'sim', 'yes', 'enable', 'enabled'):
        return b'\x01'
    if v in ('0', 'off', 'false', 'nao', 'no', 'disable', 'disabled'):
        return b'\x00'
    raise ValueError('use 0/1, on/off ou true/false')


def parse_none(s: Optional[str]) -> bytes:
    if s:
        raise ValueError('este comando não aceita valor')
    return b''


def parse_password8(s: str) -> bytes:
    raw = s.encode('utf-8')[:8]
    return raw + b'\x00' * (8 - len(raw))


# nome -> (msg_id, parser de valor, descrição, exige_onu)
SET_SPECS = {
    'led-switch': (MSG_IDS['LedSwitch'], parse_int, 'byte 0..255', False),
    'reset-led-enable': (MSG_IDS['ResetLedEnable'], parse_int, 'byte 0..255', False),
    'p2p-switch': (MSG_IDS['P2PSwitch'], parse_bool, '0/1', False),
    'eth-an-switch': (MSG_IDS['EthAnSwitch'], parse_bool, '0/1', False),
    'cover-offline': (MSG_IDS['CoverOffline'], parse_bool, '0/1', False),
    'activate-onu': (MSG_IDS['ActivateOnu'], parse_none, 'sem valor', True),
    'deactivate-onu': (MSG_IDS['DeactivateOnu'], parse_none, 'sem valor', True),
    'flash-protect': (MSG_IDS['FlashProtect'], parse_password8, 'senha (até 8 bytes)', False),
    'reboot': (MSG_IDS['Reboot'], parse_none, 'sem valor', False),
}

# apelidos amigáveis -> nome canônico (também aceitamos os nomes da enum)
SET_ALIASES = {
    'led': 'led-switch', 'ledswitch': 'led-switch',
    'resetled': 'reset-led-enable', 'reset-led': 'reset-led-enable',
    'p2p': 'p2p-switch', 'p2pswitch': 'p2p-switch',
    'ethan': 'eth-an-switch', 'ethanswitch': 'eth-an-switch',
    'cover': 'cover-offline',
    'activate': 'activate-onu', 'deactivate': 'deactivate-onu',
    'password': 'flash-protect', 'protect': 'flash-protect',
}


def resolve_name(text: str) -> int:
    """Aceita nome da enum, apelido, hexadecimal ou decimal."""
    key = text.strip()
    if key in MSG_IDS:
        return MSG_IDS[key]
    low = key.lower()
    for name, mid in MSG_IDS.items():
        if name.lower() == low:
            return mid
    try:
        return int(key, 0) & 0xFFFF
    except ValueError:
        raise ValueError(f'comando desconhecido: {text}') from None


def resolve_set_key(text: str) -> str:
    low = text.strip().lower()
    if low in SET_SPECS:
        return low
    if low in SET_ALIASES:
        return SET_ALIASES[low]
    for name in SET_SPECS:
        if name.lower() == low:
            return name
    # tenta nome da enum (P2PSwitch -> p2p-switch etc.)
    try:
        msgid = resolve_name(text)
    except ValueError:
        raise ValueError(f'set desconhecido: {text}') from None
    for key, spec in SET_SPECS.items():
        if spec[0] == msgid:
            return key
    raise ValueError(f'set não suportado: {text}')


def fmt(frame, decoder: Optional[Callable] = None) -> str:
    if frame is None:
        return 'sem resposta (timeout)'
    decoded = decoder(frame.msg_id, frame.content) if decoder else decode_content(frame.msg_id, frame.content)
    return (f'tsx={frame.tsx:5d} type={frame.type_name:12s} '
            f'{frame.msg_name:20s} onu=0x{frame.onuid:02x}  {decoded}')


def confirm(msg: str, danger: bool = False, assume_yes: bool = False) -> bool:
    if assume_yes and not danger:
        return True
    print(msg)
    if danger:
        print('  *** OPERAÇÃO DESTRUTIVA ***')
        resp = input('  Digite EU CONFIRMO para continuar: ')
        return resp.strip().upper() == 'EU CONFIRMO'
    resp = input('  Confirmar? [y/N]: ')
    return resp.strip().lower() in ('y', 'yes', 's', 'sim')


# ---------------------------------------------------------------------------
# Subcomandos
# ---------------------------------------------------------------------------

def cmd_scan(args, cli: OltClient) -> int:
    print(f'Varredura de descoberta ({len(DISCOVERY_IDS)} comandos, '
          f'timeout {args.timeout}s por comando)\n')
    ok = 0
    for name in DISCOVERY_IDS:
        mid = MSG_IDS[name]
        frame = cli.get(mid, 0xFF, args.timeout)
        if frame:
            ok += 1
            print(f'  OK  {name:24s} {decode_content(mid, frame.content)}')
        else:
            print(f'  --  {name:24s} sem resposta')
        time.sleep(args.delay)
    print(f'\n{ok}/{len(DISCOVERY_IDS)} responderam')
    return 0 if ok else 1


def cmd_get(args, cli: OltClient) -> int:
    mid = resolve_name(args.command)
    frame = cli.get(mid, args.onu & 0xFF, args.timeout)
    print(fmt(frame))
    return 0 if frame else 1


def cmd_set(args, cli: OltClient) -> int:
    key = resolve_set_key(args.command)
    mid, parser, hint, needs_onu = SET_SPECS[key]
    onuid = args.onu & 0xFF
    if needs_onu and args.onu == 0xFF:
        raise ValueError(f'{key} exige --onu (0..N)')
    try:
        content = parser(args.value)
    except ValueError as exc:
        raise ValueError(f'valor inválido ({hint}): {exc}') from None

    payload = build_payload(cli._tsx, TYPE_SET, mid, onuid, content)
    print(f'Comando : {key}  (0x{mid:04X})')
    print(f'ONU     : 0x{onuid:02X}' + (' (broadcast)' if onuid == 0xFF else ''))
    print(f'Conteúdo: {content.hex() or "(vazio)"}')
    print(f'Frame   : {payload.hex()}')
    if args.dry_run:
        print('\n[dry-run] nada foi enviado.')
        return 0

    if not confirm('\nIsso vai alterar o estado da OLT.', assume_yes=args.yes):
        print('Cancelado.')
        return 2
    frame = cli.set(mid, content, onuid, args.timeout)
    print(fmt(frame))
    if frame and frame.content:
        print('ACK recebido.' if frame.content[0] else 'OLT respondeu falha.')
    return 0 if frame else 1


def cmd_status(args, cli: OltClient) -> int:
    fields = [
        ('Versão', 'OltVersion'), ('DNA', 'FpgaDna'),
        ('Uptime', 'OltUpTime'), ('Temperatura', 'OltTemperature'),
        ('Temp. máx.', 'OltTemperatureMax'),
        ('V. interna', 'OltIntVoltage'), ('V. auxiliar', 'OltAuxVoltage'),
        ('Máx. ONUs', 'MaxONU'), ('Modo OMCI', 'OmciMode'),
        ('ONUs online', 'OnuOnlineNumber'),
    ]
    print('=== Status da OLT ===')
    good = 0
    for label, name in fields:
        mid = MSG_IDS[name]
        frame = cli.get(mid, 0xFF, args.timeout)
        value = decode_content(mid, frame.content) if frame else 'sem resposta'
        print(f'  {label:14s}: {value}')
        good += bool(frame)
        time.sleep(args.delay)
    return 0 if good else 1


def cmd_onu_list(args, cli: OltClient) -> int:
    m = cli.get(MSG_IDS['MaxONU'], 0xFF, args.timeout)
    total = m.content[0] if m and m.content else 32
    print(f'=== ONUs (máximo reportado: {total}) ===')
    print(f'  {"ID":>3s}  {"Status":12s} {"Uptime":16s} {"GPON SN":20s}')
    found = 0
    for onuid in range(total):
        st = cli.get(MSG_IDS['OnuStatus'], onuid, args.timeout)
        up = cli.get(MSG_IDS['OnuUpTime'], onuid, args.timeout)
        sn = cli.get(MSG_IDS['OnuGponSn'], onuid, args.timeout)
        status = decode_content(0x0201, st.content) if st else 'sem resposta'
        uptime = decode_content(0x0202, up.content) if up else '-'
        serial = decode_content(0x0206, sn.content) if sn else '-'
        serial = serial if len(serial) < 24 else serial[:24]
        print(f'  {onuid:3d}  {status:12s} {uptime:16s} {serial:20s}')
        found += bool(st)
        time.sleep(args.delay)
    return 0 if found else 1


def cmd_monitor(args, cli: OltClient) -> int:
    count = 0
    stop = False

    def handler(signum, frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, handler)
    try:
        while not stop and (args.count == 0 or count < args.count):
            count += 1
            print(f'\n--- leitura {count} ---')
            cmd_status(args, cli)
            if not stop and (args.count == 0 or count < args.count):
                time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    return 0


def do_dump(cli: OltClient, out: str, start: int, end: int, resume: bool,
            strict: bool, verify: bool, quiet: bool, progress_every: int,
            timeout: Optional[float]) -> int:
    """Extrai a flash inteira (ou um intervalo) via FlashRead em loop (passo de 250 bytes úteis)."""
    if end > FLASH_SIZE:
        print(f'AVISO: end 0x{end:X} excede 0x{FLASH_SIZE:X}; limitado a 0x{FLASH_SIZE:X}.')
        end = FLASH_SIZE
    if start >= end:
        raise ValueError('intervalo inválido (start >= end)')

    base_start = start
    if resume and os.path.exists(out):
        done = os.path.getsize(out)
        print(f'Retomando: {done} bytes já salvos.')
        start += done
        if start >= end:
            print('Arquivo já completo.')
            return 0

    total = end - start
    blocks = (total + FLASH_READ_DATA - 1) // FLASH_READ_DATA
    missing = []
    t0 = time.perf_counter()
    print(f'Dump 0x{start:06X}..0x{end:06X}  ({blocks} blocos de {FLASH_READ_DATA} B, {total/1024/1024:.2f} MiB)')
    print(f'Arquivo: {out}\n')

    mode = 'ab' if resume and os.path.exists(out) else 'wb'
    with open(out, mode) as fh:
        for i in range(blocks):
            addr = start + i * FLASH_READ_DATA
            take = min(FLASH_READ_DATA, end - addr)
            frame = cli.flash_read(addr, timeout)
            if frame and len(frame.content) == FLASH_BLOCK:
                fh.write(frame.content[FLASH_READ_HDR:FLASH_READ_HDR + take])
            else:
                missing.append(addr)
                fh.write(b'\xff' * take)
                if strict:
                    raise RuntimeError(f'falha em 0x{addr:06X}; abortando (--strict)')
            if progress_every and not quiet and ((i + 1) % progress_every == 0 or i + 1 == blocks):
                pct = 100.0 * (i + 1) / blocks
                dt = time.perf_counter() - t0
                print(f'  {i+1:6d}/{blocks}  {pct:6.2f}%  '
                      f'{addr/1048576:5.2f} MiB  {dt:5.1f}s', flush=True)

    dt = time.perf_counter() - t0
    size = os.path.getsize(out)
    with open(out, 'rb') as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    manifest = {
        'device': cli.olt_mac,
        'protocol': 'EtherType 0x88B6 / FlashRead (0x0009)',
        'start': base_start, 'end': end, 'block': FLASH_READ_DATA,
        'hdr_skipped': FLASH_READ_HDR,
        'bytes': size, 'blocks': blocks,
        'missing': [f'0x{a:06X}' for a in missing],
        'sha256': digest,
        'seconds': round(dt, 2),
    }
    with open(out + '.json', 'w', encoding='utf-8') as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)

    print(f'\nConcluído: {size} bytes em {dt:.1f}s ({size/dt/1024:.1f} KiB/s)')
    print(f'SHA-256 : {digest}')
    print(f'Faltas  : {len(missing)}' + (f'  ex.: {[hex(a) for a in missing[:5]]}' if missing else ''))
    print(f'Manifesto: {out}.json')

    if verify:
        sample = [start + k * FLASH_READ_DATA for k in
                  range(0, blocks, max(1, blocks // 16))][:16]
        bad = []
        with open(out, 'rb') as fh:
            for addr in sample:
                take = min(FLASH_READ_DATA, end - addr)
                fh.seek(addr - start)
                expected = fh.read(take)
                frame = cli.flash_read(addr, timeout)
                if not frame or len(frame.content) < FLASH_READ_HDR + take or \
                        frame.content[FLASH_READ_HDR:FLASH_READ_HDR + take] != expected:
                    bad.append(addr)
        print(f'Verificação: {len(sample)-len(bad)}/{len(sample)} blocos OK')
        if bad:
            print('  divergências:', [hex(a) for a in bad])
            return 1
    return 0


def cmd_flash(args, cli: OltClient) -> int:
    action = args.action
    if action == 'dump':
        out = args.dump_out or args.addr
        if not out:
            raise ValueError('flash dump exige um arquivo de saída')
        return do_dump(cli, out, args.start, args.end, args.resume,
                       args.strict, args.verify, args.quiet,
                       args.progress_every, args.timeout)
    addr_bytes = b''
    if action in ('read', 'erase', 'write'):
        if args.addr is None:
            raise ValueError(f'flash {action} exige um endereço')
        addr = int(args.addr, 0)
        if not 0 <= addr < (1 << 24):
            raise ValueError('endereço deve caber em 3 bytes (0..0xFFFFFF)')
        addr_bytes = addr.to_bytes(3, 'big')
    else:
        addr = 0

    if action == 'read':
        frame = cli.get(MSG_IDS['FlashRead'], 0xFF, args.timeout)
        if not frame:
            print('sem resposta')
            return 1
        content = frame.content
        print(f'Endereço  : 0x{addr:06X}')
        print(f'Bytes     : {len(content)}')
        for off in range(0, len(content), 16):
            chunk = content[off:off+16]
            txt = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            print(f'  {off:04X}: {chunk.hex(" "):<47s} {txt}')
        return 0

    if action == 'protect':
        if not args.password:
            raise ValueError('flash protect exige --password')
        content = parse_password8(args.password)
        if not confirm(f'Gravar senha de proteção de flash: {content.hex()}',
                       danger=True, assume_yes=args.yes):
            print('Cancelado.')
            return 2
        frame = cli.set(MSG_IDS['FlashProtect'], content, 0xFF, args.timeout)
        print(fmt(frame))
        return 0 if frame else 1

    if action == 'erase':
        if not args.danger:
            raise ValueError('flash erase exige --danger')
        if not confirm(f'Apagar flash a partir de 0x{addr:06X}?', danger=True,
                       assume_yes=args.yes):
            print('Cancelado.')
            return 2
        frame = cli.set(MSG_IDS['FlashErase'], addr_bytes, 0xFF, args.timeout)
        print(fmt(frame))
        return 0 if frame else 1

    if action == 'write':
        if not args.danger:
            raise ValueError('flash write exige --danger')
        with open(args.file, 'rb') as fh:
            data = fh.read()
        if not data:
            raise ValueError('arquivo vazio')
        if len(addr_bytes) + len(data) + 12 > 50:
            # frames maiores são possíveis, mas o firmware original usa até ~35 bytes
            print('AVISO: conteúdo maior que o padrão observado; a OLT pode aceitar mesmo assim.')
        content = addr_bytes + data
        if not confirm(f'Gravar {len(data)} bytes em 0x{addr:06X} a partir de {args.file}?',
                       danger=True, assume_yes=args.yes):
            print('Cancelado.')
            return 2
        frame = cli.set(MSG_IDS['FlashWrite'], content, 0xFF, args.timeout)
        print(fmt(frame))
        return 0 if frame else 1

    raise ValueError(f'ação de flash desconhecida: {action}')


def cmd_ifaces(args, cli: OltClient) -> int:
    print('Interfaces disponíveis:')
    for name, mac, npf in list_interfaces():
        mark = ' <== detectada' if npf == cli.iface else ''
        print(f'  {name:45s} {mac:17s} {npf}{mark}')
    return 0


# ---------------------------------------------------------------------------
# argparse
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='oltctl',
        description='Cliente L2 para OLT SFP Stick (EtherType 0x88B6).',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument('--iface', help='id Npcap da interface (ex.: \\Device\\NPF_{...})')
    p.add_argument('--olt', default='auto', help='MAC da OLT (padrão auto = descoberta L2)')
    p.add_argument('--host', default='auto', help='MAC de origem (padrão auto = MAC da interface)')
    p.add_argument('--timeout', type=float, default=2.0, help='timeout por resposta (s)')
    p.add_argument('-v', '--verbose', action='store_true', help='mostra TX/RX brutos')
    p.add_argument('--yes', action='store_true', help='confirma escritas não-destrutivas')

    # opções globais também aceitas depois do subcomando
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--iface', default=argparse.SUPPRESS)
    common.add_argument('--olt', default=argparse.SUPPRESS)
    common.add_argument('--host', default=argparse.SUPPRESS)
    common.add_argument('--timeout', type=float, default=argparse.SUPPRESS)
    common.add_argument('-v', '--verbose', action='store_true', default=argparse.SUPPRESS)
    common.add_argument('--yes', action='store_true', default=argparse.SUPPRESS)

    sub = p.add_subparsers(dest='cmd', required=True)

    sp = sub.add_parser('ifaces', help='lista interfaces de rede', parents=[common])
    sp.set_defaults(func=cmd_ifaces)

    sp = sub.add_parser('scan', help='varredura de descoberta (somente leitura)', parents=[common])
    sp.add_argument('--delay', type=float, default=0.01)
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser('get', help='lê um registrador', parents=[common])
    sp.add_argument('command', help='nome da enum ou hex/decimal (ex.: OltVersion, 0x0118)')
    sp.add_argument('--onu', type=lambda x: int(x, 0), default=0xFF, help='índice da ONU')
    sp.set_defaults(func=cmd_get)

    sp = sub.add_parser('set', help='escreve um registrador (com confirmação)', parents=[common])
    sp.add_argument('command', help='ex.: P2PSwitch, LedSwitch, ActivateOnu')
    sp.add_argument('value', nargs='?', help='valor (use 0/1, decimal ou 0x...)')
    sp.add_argument('--onu', type=lambda x: int(x, 0), default=0xFF)
    sp.add_argument('--dry-run', action='store_true', help='monta o frame e não envia')
    sp.set_defaults(func=cmd_set)

    sp = sub.add_parser('status', help='painel de status da OLT', parents=[common])
    sp.add_argument('--delay', type=float, default=0.01)
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser('onu-list', help='lista ONUs e estados', parents=[common])
    sp.add_argument('--delay', type=float, default=0.01)
    sp.set_defaults(func=cmd_onu_list)

    sp = sub.add_parser('monitor', help='repete status periodicamente', parents=[common])
    sp.add_argument('--interval', type=float, default=2.0)
    sp.add_argument('--count', type=int, default=0, help='0 = infinito')
    sp.add_argument('--delay', type=float, default=0.01)
    sp.set_defaults(func=cmd_monitor)

    sp = sub.add_parser('flash', help='operações de flash', parents=[common])
    sp.add_argument('action', choices=('read', 'erase', 'write', 'protect', 'dump'))
    sp.add_argument('addr', nargs='?', help='endereço hex/decimal, ou arquivo de saída para dump')
    sp.add_argument('file', nargs='?', help='arquivo para write')
    sp.add_argument('--password', help='senha para protect')
    sp.add_argument('--danger', action='store_true', help='habilita erase/write')
    sp.add_argument('--dump-out', help='arquivo de saída (alternativa ao posicional)')
    sp.add_argument('--start', type=lambda x: int(x, 0), default=0)
    sp.add_argument('--end', type=lambda x: int(x, 0), default=FLASH_SIZE)
    sp.add_argument('--resume', action='store_true', help='continua arquivo existente')
    sp.add_argument('--strict', action='store_true', help='aborta na primeira falha')
    sp.add_argument('--verify', action='store_true', help='re-lê amostras ao final')
    sp.add_argument('--quiet', action='store_true', help='sem progresso')
    sp.add_argument('--progress-every', type=int, default=1024)
    sp.set_defaults(func=cmd_flash)

    sp = sub.add_parser('dump', help='dump completo da flash (atalho para flash dump)',
                        parents=[common])
    sp.add_argument('dump_out', help='arquivo de saída (ex.: flash_backup.bin)')
    sp.add_argument('--start', type=lambda x: int(x, 0), default=0)
    sp.add_argument('--end', type=lambda x: int(x, 0), default=FLASH_SIZE)
    sp.add_argument('--resume', action='store_true')
    sp.add_argument('--strict', action='store_true')
    sp.add_argument('--verify', action='store_true')
    sp.add_argument('--quiet', action='store_true')
    sp.add_argument('--progress-every', type=int, default=1024)
    sp.set_defaults(func=lambda args, cli: do_dump(
        cli, args.dump_out, args.start, args.end, args.resume, args.strict,
        args.verify, args.quiet, args.progress_every, args.timeout))
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cli = OltClient(iface=args.iface, olt_mac=args.olt, host_mac=args.host,
                        timeout=args.timeout, verbose=args.verbose)
    except Exception as exc:
        print(f'ERRO ao abrir a interface: {exc}', file=sys.stderr)
        return 1
    try:
        return args.func(args, cli)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f'ERRO: {exc}', file=sys.stderr)
        return 1
    finally:
        cli.close()


if __name__ == '__main__':
    sys.exit(main())
