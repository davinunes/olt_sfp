#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
olt_protocol.py — biblioteca L2 da OLT SFP Stick (EtherType 0x88B6).

Implementa o protocolo mapeado em protocol_spec.md:
  magic(4) | tsx_id(2) | len(2) | msg_type(1) | msg_id(2) | onuid(1) | content

Uso típico:
    from olt_protocol import OltClient, MSG_IDS
    cli = OltClient()
    frame = cli.get(MSG_IDS['OltVersion'])
    cli.close()

Requer: pip install scapy  (e Npcap no Windows para envio L2).
"""

import threading
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from scapy.all import Ether, Raw, get_if_list, sendp, sniff

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

ETHERTYPE = 0x88B6
MAGIC = 0xB958D63A
FLASH_SIZE = 0x800000      # 8 MiB (EnumImageAddress.SecondAddr_8M)
FLASH_BLOCK = 0x100        # FlashRead devolve 256 bytes por vez
FLASH_READ_HDR = 6         # 6 bytes 0x00 no início de cada resposta FlashRead
FLASH_READ_DATA = 250      # 250 bytes úteis da SPI Flash por resposta (256 - 6)
OLT_MAC = '48:e6:63:17:48:89'
HOST_MAC = '00:e0:4c:ad:05:2e'
BROADCAST = 'ff:ff:ff:ff:ff:ff'

TYPE_INIT = -1
TYPE_GET = 0
TYPE_GET_RESPONSE = 1
TYPE_SET = 2
TYPE_SET_RESPONSE = 3
TYPE_NOTIFY = 4
TYPE_OMCI = 5

MSG_TYPES: Dict[int, str] = {
    TYPE_INIT: 'Init', TYPE_GET: 'Get', TYPE_GET_RESPONSE: 'GetResponse',
    TYPE_SET: 'Set', TYPE_SET_RESPONSE: 'SetResponse',
    TYPE_NOTIFY: 'Notify', TYPE_OMCI: 'OMCI',
}

# com_def.EnumMessageId (extraído do UPG V6.5.exe)
MSG_IDS: Dict[str, int] = {
    'OltVersion': 0x0000, 'OltUpTime': 0x0001, 'LedSwitch': 0x0002,
    'OltTemperature': 0x0003, 'OltTemperatureMax': 0x0004,
    'OltIntVoltage': 0x0005, 'OltAuxVoltage': 0x0006,
    'ResetLedEnable': 0x0007, 'FpgaDna': 0x0008, 'FlashRead': 0x0009,
    'FlashErase': 0x000A, 'FlashWrite': 0x000B, 'FlashErase64K': 0x000C,
    'FlashProtect': 0x000D, 'FlashWrite1K': 0x000E, 'UplinkSpeed': 0x000F,
    'LoginStat': 0x0010, 'OltPassword': 0x0011, 'OltLogout': 0x0012,
    'ChangePassword': 0x0013, 'ChangePasswordRet': 0x0014,
    'ResetPassword': 0x0015, 'Reboot': 0xF123,
    'OpticalTxEnable': 0x0100, 'OpticalVoltage': 0x0101,
    'OpticalCurrent': 0x0102, 'OpticalPower': 0x0103,
    'OpticalTemperature': 0x0104, 'BroadcastTxCnt': 0x0105,
    'BroadcastRxCnt': 0x0106, 'MulticastTxCnt': 0x0107,
    'MulticastRxCnt': 0x0108, 'UnicastTxCnt': 0x0109,
    'UnicastRxCnt': 0x010A, 'LoidAuthSwitch': 0x010B, 'AuthLoid': 0x010C,
    'AuthPassword': 0x010D, 'RogueOnuDetectSwitch': 0x010E,
    'DiscoverOnuSwitch': 0x010F, 'OpticalModuleIIC': 0x0110,
    'PeriodicalOptical': 0x0111, 'PeriodicalOpticalOnPeriod': 0x0112,
    'PeriodicalOpticalOffPeriod': 0x0113, 'Prbs23Enable': 0x0114,
    'Prbs23ErrorCnt': 0x0115, 'OpticalSD': 0x0116, 'Ux3326Reset': 0x0117,
    'MaxONU': 0x0118, 'OmciMode': 0x0119, 'P2PSwitch': 0x011A,
    'EthAnSwitch': 0x011B, 'CoverOffline': 0x011C,
    'OnuOnlineNumber': 0x0200, 'OnuStatus': 0x0201, 'OnuUpTime': 0x0202,
    'OnuDownTime': 0x0203, 'OnuTxPower': 0x0204, 'OnuRxPower': 0x0205,
    'OnuGponSn': 0x0206, 'OnuRangeTime': 0x0207, 'OnuLoid': 0x0208,
    'DeactivateOnu': 0x0209, 'OnuPassword': 0x020A, 'DisableSN': 0x020B,
    'OnuResponseTime': 0x020C, 'OnuLastOfflineReason': 0x020D,
    'ActivateOnu': 0x020E, 'OnuOpticalInfo': 0x020F,
    'OnuOpticalInfoUpdate': 0x0210,
    'OnuStatusChange': 0x0300, 'RogueOnuDetected': 0x0301,
    'DiscoverOnuGponSn': 0x0302,
    'OmciErrorCnt': 0x0900, 'ResetPonRx': 0x0901, 'BWmapLoopMax': 0x0902,
    'BurstResetOffset': 0x0903, 'FanPwnWidth': 0x0905, 'BipErrorCnt': 0x0906,
    'MacTabelAddCnt': 0x0907, 'MacTabelAgingCnt': 0x0908, 'PwmCnt': 0x0909,
    'PwmWidth': 0x090A, 'OmciPackage': 0x1000,
}
MSG_ID_NAMES: Dict[int, str] = {v: k for k, v in MSG_IDS.items()}

# Descrição em PT-BR de cada registrador (usada na interface web e documentação)
REG_DOCS: Dict[str, str] = {
    'OltVersion': 'Versão do firmware da FPGA/OLT (ex.: B.8.8). Útil para confirmar o build em execução.',
    'OltUpTime': 'Tempo contínuo que a OLT está ligada desde o último boot (em milissegundos, convertido para dias/horas).',
    'LedSwitch': 'Controla ou consulta o estado dos LEDs indicadores do módulo SFP.',
    'OltTemperature': 'Temperatura interna atual do chip FPGA da OLT em °C.',
    'OltTemperatureMax': 'Temperatura máxima registrada pela OLT desde que foi ligada.',
    'OltIntVoltage': 'Tensão interna de alimentação do núcleo da FPGA (nem todos os firmwares respondem).',
    'OltAuxVoltage': 'Tensão auxiliar da FPGA (nem todos os firmwares respondem).',
    'ResetLedEnable': 'Habilita ou desabilita indicação de reset no LED.',
    'FpgaDna': 'Identificador único de fábrica gravado no silício da FPGA (64 bits). Serve como serial do hardware.',
    'FlashRead': 'Lê 256 bytes da SPI Flash (6 bytes 0x00 iniciais + 250 bytes úteis). Operação somente de leitura.',
    'FlashErase': 'Apaga um setor da SPI Flash. Uso avançado/perigoso (firmware/configuração).',
    'FlashWrite': 'Grava dados na SPI Flash. Uso avançado/perigoso.',
    'FlashErase64K': 'Apaga um bloco de 64 KiB na SPI Flash.',
    'FlashProtect': 'Envia senha de proteção/desbloqueio da SPI Flash antes de gravações.',
    'FlashWrite1K': 'Grava bloco de 1 KiB na SPI Flash.',
    'UplinkSpeed': 'Velocidade negociada na interface Ethernet/SFP de uplink.',
    'LoginStat': 'Estado de autenticação/login do software na OLT.',
    'OltPassword': 'Envia/verifica a senha de acesso administrativo da OLT.',
    'OltLogout': 'Encerra a sessão autenticada na OLT.',
    'ChangePassword': 'Altera a senha administrativa da OLT.',
    'ChangePasswordRet': 'Retorno/status da tentativa de alteração de senha.',
    'ResetPassword': 'Restaura a senha padrão da OLT.',
    'Reboot': 'Reinicia imediatamente a OLT SFP (derruba todas as ONUs temporariamente).',
    'OpticalTxEnable': 'Habilita ou desabilita o transmissor laser PON da OLT.',
    'OpticalVoltage': 'Tensão de alimentação do transceptor óptico (DDMI).',
    'OpticalCurrent': 'Corrente de polarização (bias) do laser óptico em mA.',
    'OpticalPower': 'Potência óptica de saída do laser PON.',
    'OpticalTemperature': 'Temperatura do módulo óptico SFP.',
    'BroadcastTxCnt': 'Contador de quadros Broadcast transmitidos.',
    'BroadcastRxCnt': 'Contador de quadros Broadcast recebidos.',
    'MulticastTxCnt': 'Contador de quadros Multicast transmitidos.',
    'MulticastRxCnt': 'Contador de quadros Multicast recebidos.',
    'UnicastTxCnt': 'Contador de quadros Unicast transmitidos.',
    'UnicastRxCnt': 'Contador de quadros Unicast recebidos.',
    'LoidAuthSwitch': 'Ativa (1) ou desativa (0) a exigência de autenticação por LOID para ONUs.',
    'AuthLoid': 'LOID configurado para autenticação.',
    'AuthPassword': 'Senha configurada para autenticação de ONU.',
    'RogueOnuDetectSwitch': 'Ativa (1) ou desativa (0) a detecção de ONU invasora (Rogue ONU transmitindo fora de janela).',
    'DiscoverOnuSwitch': 'Ativa (1) ou desativa (0) a descoberta automática de novas ONUs na fibra.',
    'OpticalModuleIIC': 'Acesso direto ao barramento I2C do transceptor óptico.',
    'PeriodicalOptical': 'Ativa modo de transmissão óptica periódica (teste).',
    'PeriodicalOpticalOnPeriod': 'Duração ligada no modo óptico periódico.',
    'PeriodicalOpticalOffPeriod': 'Duração desligada no modo óptico periódico.',
    'Prbs23Enable': 'Ativa gerador/verificador PRBS-23 para teste de BER na fibra.',
    'Prbs23ErrorCnt': 'Contador de erros do teste PRBS-23.',
    'OpticalSD': 'Signal Detect (SD): indica se há sinal óptico sendo recebido na fibra PON (1 = detectado).',
    'Ux3326Reset': 'Reinicia o controlador óptico/laser UX3326.',
    'MaxONU': 'Quantidade máxima de slots de ONUs suportados pela OLT (neste hardware: 32).',
    'OmciMode': 'Modo de operação OMCI da OLT (ex.: 3 = modo padrão automático da FPGA).',
    'P2PSwitch': 'Controla o tráfego P2P (comunicação direta entre ONUs na mesma OLT). 1 = ativado, 0 = isoladas.',
    'EthAnSwitch': 'Ativa (1) ou desativa (0) a autonegociação Ethernet no uplink SFP.',
    'CoverOffline': 'Quando 1 (ativado), permite que uma nova ONU sobrescreva o slot de uma ONU offline se faltarem vagas.',
    'OnuOnlineNumber': 'Quantidade atual de ONUs com status Online na OLT.',
    'OnuStatus': 'Estado atual da ONU informada em onuid (Online, Offline, Não usada, Ranging, etc.).',
    'OnuUpTime': 'Tempo em que a ONU específica está conectada sem cair (em ms, exibido como dias/horas).',
    'OnuDownTime': 'Tempo em que a ONU permaneceu offline.',
    'OnuTxPower': 'Potência de transmissão óptica informada pela ONU.',
    'OnuRxPower': 'Nível de sinal óptico recebido pela ONU (em dBm). Valores saudáveis ficam entre -15 e -27 dBm.',
    'OnuGponSn': 'Número de série GPON (8 bytes, ex.: HWTC...) que identifica unicamente a ONU.',
    'OnuRangeTime': 'Tempo de equalização (Ranging/EqD) medido para compensar a distância da ONU na fibra.',
    'OnuLoid': 'Logical ONU ID (LOID) configurado na ONU.',
    'DeactivateOnu': 'Desativa/desconecta a ONU informada em onuid (exige onuid específico).',
    'OnuPassword': 'Senha GPON configurada na ONU.',
    'DisableSN': 'Bloqueia permanentemente uma ONU pelo Serial GPON.',
    'OnuResponseTime': 'Tempo de resposta medido da ONU.',
    'OnuLastOfflineReason': 'Último motivo de queda da ONU (ex.: LOS = falta de sinal, DyingGasp = falta de energia, Desativada).',
    'ActivateOnu': 'Ativa/autoriza a ONU informada em onuid (exige onuid específico).',
    'OnuOpticalInfo': 'Telemetria óptica da ONU (temperatura interna, tensão 3,3V e parâmetros brutos DDMI).',
    'OnuOpticalInfoUpdate': 'Solicita atualização da telemetria óptica da ONU.',
    'OnuStatusChange': 'Notificação assíncrona enviada pela OLT quando uma ONU muda de estado.',
    'RogueOnuDetected': 'Notificação enviada quando uma ONU Rogue é detectada.',
    'DiscoverOnuGponSn': 'Notificação enviada ao descobrir o Serial GPON de uma nova ONU.',
    'OmciErrorCnt': 'Contador de erros em pacotes OMCI.',
    'ResetPonRx': 'Reinicia o receptor PON da OLT (debug).',
    'BWmapLoopMax': 'Parâmetro de debug do alocador de banda (BWmap).',
    'BurstResetOffset': 'Parâmetro de ajuste de reset do receptor burst PON.',
    'FanPwnWidth': 'Largura PWM de controle de ventoinha (se aplicável).',
    'BipErrorCnt': 'Contador de erros BIP (Bit Interleaved Parity) na camada física GPON.',
    'MacTabelAddCnt': 'Contador de entradas adicionadas à tabela MAC da OLT.',
    'MacTabelAgingCnt': 'Contador de entradas expiradas (aging) na tabela MAC.',
    'PwmCnt': 'Contador PWM (debug/hardware).',
    'PwmWidth': 'Largura de pulso PWM (debug/hardware).',
    'OmciPackage': 'Canal para envio/recebimento de quadros OMCI (ITU-T G.988) para provisionar ONUs.',
}

ONU_STATUS = {
    0: 'Não usada', 1: 'Online', 2: 'DyingGasp', 3: 'Offline', 4: 'Ranging',
    5: 'Falha Range', 6: 'Desabilitada', 7: 'OMCI', 8: 'Falha OMCI',
}
OFFLINE_REASON = {
    0: 'N/A', 1: 'DyingGasp (energia)', 2: 'LOS (sem sinal)', 3: 'LOF',
    4: 'LOAM', 5: 'Falha Auth', 6: 'Desativada', 7: 'Falha OMCI',
    8: 'Falha Range',
}

# IDs usados na varredura de descoberta do software original
DISCOVERY_IDS = [
    'OltVersion', 'OltUpTime', 'LedSwitch', 'OltTemperature',
    'OltTemperatureMax', 'OltIntVoltage', 'OltAuxVoltage', 'ResetLedEnable',
    'FpgaDna', 'FlashErase64K', 'UplinkSpeed', 'LoginStat',
    'OpticalTxEnable', 'OpticalVoltage', 'OpticalCurrent', 'OpticalTemperature',
    'MaxONU', 'OmciMode', 'OnuOnlineNumber', 'OnuStatus', 'DeactivateOnu',
    'OmciErrorCnt',
]


# ---------------------------------------------------------------------------
# Frame
# ---------------------------------------------------------------------------

@dataclass
class OltFrame:
    tsx: int
    len: int
    msg_type: int
    msg_id: int
    onuid: int
    content: bytes
    src: str = ''
    dst: str = ''

    @property
    def type_name(self) -> str:
        return MSG_TYPES.get(self.msg_type, f'0x{self.msg_type:02x}')

    @property
    def msg_name(self) -> str:
        return MSG_ID_NAMES.get(self.msg_id, f'0x{self.msg_id:04x}')


def _be(data: bytes) -> int:
    return int.from_bytes(data, 'big')


def build_payload(tsx: int, msg_type: int, msg_id: int, onuid: int = 0xFF,
                  content: bytes = b'', size: int = 50) -> bytes:
    """Monta o payload Ethernet (preenchido com zeros até `size` bytes)."""
    ln = 12 + len(content)
    pl = (MAGIC.to_bytes(4, 'big') + (tsx & 0xFFFF).to_bytes(2, 'big') +
          ln.to_bytes(2, 'big') + bytes([msg_type & 0xFF]) +
          (msg_id & 0xFFFF).to_bytes(2, 'big') + bytes([onuid & 0xFF]) + content)
    if len(pl) > size:
        raise ValueError(f' conteúdo grande demais: {len(pl)} > {size} bytes')
    return pl + b'\x00' * (size - len(pl))


def parse_payload(pl: bytes) -> OltFrame:
    if len(pl) < 12:
        raise ValueError(' payload curto demais')
    magic = _be(pl[0:4])
    if magic != MAGIC:
        raise ValueError(f' magic inválido: 0x{magic:08X}')
    ln = _be(pl[6:8])
    content = pl[12:12 + max(0, ln - 12)]
    return OltFrame(tsx=_be(pl[4:6]), len=ln, msg_type=pl[8],
                    msg_id=_be(pl[9:11]), onuid=pl[11], content=content)


def _fmt_ms(ms: int) -> str:
    if ms <= 0:
        return '0s'
    s, rem = divmod(ms, 1000)
    m, s = divmod(s, 60)
    h, m = divmod(m, 60)
    d, h = divmod(h, 24)
    if d:
        return f'{d}d {h:02d}:{m:02d}:{s:02d}'
    return f'{h:02d}:{m:02d}:{s:02d}'


def decode_content(msg_id: int, content: bytes) -> str:
    """Converte o conteúdo útil em texto legível em PT-BR."""
    if not content:
        return '-'
    name = MSG_ID_NAMES.get(msg_id, '')
    if msg_id == 0x0000:  # OltVersion
        return content.decode('ascii', 'replace').strip('\x00')
    if msg_id == 0x0008:  # FpgaDna (little-endian na rede)
        return '0x' + content[::-1].hex().upper()
    if msg_id in (0x0003, 0x0004):  # temperaturas em centésimos
        return f'{_be(content[:2]) / 100.0:.2f} °C  (raw 0x{_be(content[:2]):04X})'
    if msg_id in (0x0005, 0x0006, 0x0101, 0x0102, 0x0104):
        return f'{_be(content[:2])}  (raw 0x{_be(content[:2]):04X})'
    if msg_id in (0x0001, 0x0202, 0x0203):  # uptime/downtime em milissegundos
        ms = _be(content[:6])
        return f'{_fmt_ms(ms)}  ({ms} ms)'
    if msg_id == 0x0116 and content:  # OpticalSD
        return 'Sinal detectado (1)' if content[0] else 'Sem sinal (0)'
    if msg_id in (0x0100, 0x010B, 0x010E, 0x010F, 0x011A, 0x011B, 0x011C) and content:
        return f'Ativado ({content[0]})' if content[0] else 'Desativado (0)'
    if msg_id in (0x0118, 0x0200, 0x0119):  # contadores / modos de 1 byte
        return str(_be(content[:1]))
    if msg_id == 0x0201 and content:  # OnuStatus
        st = content[0]
        return f'{ONU_STATUS.get(st, "?")}  (0x{st:02X})'
    if msg_id == 0x020D and content:
        rs = content[0]
        return f'{OFFLINE_REASON.get(rs, "?")}  (0x{rs:02X})'
    if msg_id == 0x0205 and len(content) >= 2:  # OnuRxPower (signed 16-bit)
        raw = int.from_bytes(content[:2], 'big', signed=True)
        if raw == 0:
            return 'N/A (0x0000)'
        return f'{raw / 256.0:.2f} dBm  (raw {raw} / 0x{content[:2].hex().upper()})'
    if msg_id in (0x0207, 0x020C):  # OnuRangeTime / OnuResponseTime
        v = _be(content[:4])
        return f'{v}  (0x{v:08X})'
    if msg_id == 0x020F and len(content) >= 6:  # OnuOpticalInfo (10 bytes)
        if not any(content):
            return 'N/A'
        temp_c = int.from_bytes(content[0:2], 'big', signed=True) / 256.0
        volt_v = _be(content[4:6]) * 0.02
        return f'Temp {temp_c:.1f} °C · {volt_v:.2f} V  (raw {content.hex()})'
    if msg_id == 0x0206:  # GPON SN (8 bytes, normalmente ASCII)
        if not any(content):
            return '-'
        txt = ''.join(chr(b) if 32 <= b < 127 else '.' for b in content)
        return f'{content.hex().upper()}  [{txt}]'
    if msg_id == 0x0009:  # FlashRead
        nff = sum(1 for b in content if b != 0xFF)
        return (f'{len(content)} bytes, {nff} não-FF, '
                f'início={content[:16].hex()} fim={content[-16:].hex()}')
    if msg_id in (0x000B, 0x000D, 0x000A):
        return f'content={content.hex()}'
    if name.startswith(('Broadcast', 'Multicast', 'Unicast', 'OmciError',
                        'Prbs23', 'MacTabel', 'Pwm', 'BipError')):
        return str(_be(content[:4]))
    if len(content) <= 8:
        return f'0x{_be(content):0{len(content)*2}X}  ({content.hex()})'
    txt = ''.join(chr(b) if 32 <= b < 127 else '.' for b in content[:32])
    return f'{len(content)} bytes: {content[:32].hex()}...  [{txt}]'


# ---------------------------------------------------------------------------
# Descoberta de interface
# ---------------------------------------------------------------------------

def find_interface(host_mac: str = HOST_MAC) -> str:
    """Encontra a interface Npcap cujo MAC é o do host da captura."""
    target = host_mac.lower().replace('-', ':')
    try:
        from scapy.arch.windows import get_windows_if_list
        available = get_if_list()
        for info in get_windows_if_list():
            mac = (info.get('mac') or '').lower().replace('-', ':')
            guid = info.get('guid')
            if mac == target and guid:
                cand = r'\Device\NPF_' + guid
                if cand in available:
                    return cand
    except Exception:
        pass
    from scapy.all import conf
    return str(conf.iface)


def list_interfaces() -> List[Tuple[str, str, str]]:
    """Retorna (nome amigável, MAC, id) para escolha manual ou descoberta."""
    out = []
    try:
        from scapy.arch.windows import get_windows_if_list
        available = set(get_if_list())
        for i in get_windows_if_list():
            guid = i.get('guid') or ''
            cand = r'\Device\NPF_' + guid if guid else ''
            if cand and cand in available:
                out.append((i.get('name', ''), (i.get('mac') or '').lower().replace('-', ':'), cand))
        if out:
            return out
    except Exception:
        pass
    try:
        from scapy.all import get_if_hwaddr
        for name in get_if_list():
            if name == 'lo':
                continue
            try:
                mac = (get_if_hwaddr(name) or '').lower().replace('-', ':')
            except Exception:
                mac = ''
            out.append((name, mac, name))
    except Exception:
        pass
    return out


def discover_olts(timeout: float = 0.6, verbose: bool = False) -> List[Dict[str, str]]:
    """Envia Get OltVersion em broadcast em todas as interfaces e retorna as OLTs que responderem."""
    found: List[Dict[str, str]] = []
    lock = threading.Lock()
    seen = set()

    def probe(iface_name: str, host_mac: str, iface_id: str) -> None:
        if not host_mac or host_mac in ('00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff'):
            return
        tsx = 0xD001
        payload = build_payload(tsx, TYPE_GET, MSG_IDS['OltVersion'], 0xFF, b'')
        pkt = Ether(src=host_mac, dst=BROADCAST, type=ETHERTYPE) / Raw(payload)
        stop_ev = threading.Event()

        def on_pkt(rx) -> None:
            if Ether not in rx:
                return
            eth = rx[Ether]
            if eth.type != ETHERTYPE:
                return
            try:
                frame = parse_payload(bytes(eth.payload))
            except ValueError:
                return
            if frame.msg_type == TYPE_GET_RESPONSE and frame.msg_id == MSG_IDS['OltVersion']:
                olt_mac = eth.src.lower()
                ver = decode_content(0x0000, frame.content)
                key = (iface_id, olt_mac)
                with lock:
                    if key not in seen:
                        seen.add(key)
                        found.append({
                            'iface': iface_id,
                            'iface_name': iface_name,
                            'host_mac': host_mac,
                            'olt_mac': olt_mac,
                            'version': ver,
                        })
                if verbose:
                    print(f'[DISCOVER] OLT {olt_mac} (v={ver}) em {iface_name} [{host_mac}]')
                stop_ev.set()

        def sender() -> None:
            threading.Event().wait(0.05)
            try:
                sendp(pkt, iface=iface_id, verbose=False)
            except Exception:
                pass

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        try:
            sniff(iface=iface_id, store=False, timeout=timeout, prn=on_pkt,
                  stop_filter=lambda _: stop_ev.is_set())
        except Exception:
            pass

    threads = []
    for iface_name, host_mac, iface_id in list_interfaces():
        if not iface_id:
            continue
        th = threading.Thread(target=probe, args=(iface_name, host_mac, iface_id), daemon=True)
        th.start()
        threads.append(th)
    for th in threads:
        th.join(timeout + 0.5)
    return found


# ---------------------------------------------------------------------------
# Cliente
# ---------------------------------------------------------------------------

class OltClient:
    """Cliente L2 com casamento de respostas por tsx-id."""

    def __init__(self, iface: Optional[str] = None, olt_mac: Optional[str] = 'auto',
                 host_mac: Optional[str] = 'auto', timeout: float = 2.0,
                 verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        auto_olt = olt_mac in (None, '', 'auto')
        auto_host = host_mac in (None, '', 'auto')

        if iface is None and (auto_olt or auto_host):
            hits = discover_olts(timeout=0.6, verbose=verbose)
            if hits:
                hit = hits[0]
                iface = hit['iface']
                if auto_host:
                    host_mac = hit['host_mac']
                if auto_olt:
                    olt_mac = hit['olt_mac']

        if iface is None:
            iface = find_interface(HOST_MAC if auto_host else str(host_mac))
        if auto_host:
            try:
                from scapy.all import get_if_hwaddr
                hw = (get_if_hwaddr(iface) or '').lower().replace('-', ':')
                host_mac = hw if hw and hw != '00:00:00:00:00:00' else HOST_MAC
            except Exception:
                host_mac = HOST_MAC
        if auto_olt:
            olt_mac = OLT_MAC

        self.iface = iface
        self.olt_mac = str(olt_mac).lower()
        self.host_mac = str(host_mac).lower()
        self._tsx = 1
        self._lock = threading.Lock()
        self._waiters: Dict[int, Tuple[threading.Event, List[OltFrame]]] = {}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()

    def rebind(self, iface: str, host_mac: str, olt_mac: str) -> None:
        """Troca a interface/MAC alvo sem reiniciar o processo."""
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self.iface = iface
        self.host_mac = host_mac.lower()
        self.olt_mac = olt_mac.lower()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()

    # -- receptor ----------------------------------------------------------
    def _sniff_loop(self) -> None:
        try:
            sniff(iface=self.iface, store=False, prn=self._on_packet,
                  stop_filter=lambda pkt: self._stop.is_set())
        except Exception as exc:
            if not self._stop.is_set():
                print(f'[olt_protocol] erro no sniffer: {exc}')

    def _on_packet(self, pkt) -> None:
        if Ether not in pkt:
            return
        eth = pkt[Ether]
        if eth.type != ETHERTYPE or eth.src.lower() != self.olt_mac:
            return
        try:
            frame = parse_payload(bytes(eth.payload))
        except ValueError:
            return
        frame.src, frame.dst = eth.src, eth.dst
        with self._lock:
            waiter = self._waiters.get(frame.tsx)
        if waiter:
            event, box = waiter
            box.append(frame)
            event.set()
        if self.verbose:
            print(f'[RX] tsx={frame.tsx} {frame.type_name} '
                  f'{frame.msg_name} {frame.content.hex()}')

    # -- envio -------------------------------------------------------------
    def request(self, msg_type: int, msg_id: int, onuid: int = 0xFF,
                content: bytes = b'', timeout: Optional[float] = None,
                expect_type: Optional[int] = None) -> Optional[OltFrame]:
        with self._lock:
            tsx = self._tsx
            self._tsx = (tsx + 1) & 0xFFFF
            if self._tsx == 0:
                self._tsx = 1
            event = threading.Event()
            box: List[OltFrame] = []
            self._waiters[tsx] = (event, box)

        payload = build_payload(tsx, msg_type, msg_id, onuid, content)
        dst = BROADCAST if msg_type == TYPE_GET else self.olt_mac
        pkt = Ether(src=self.host_mac, dst=dst, type=ETHERTYPE) / Raw(payload)
        if self.verbose:
            print(f'[TX] tsx={tsx} {MSG_TYPES.get(msg_type)} '
                  f'{MSG_ID_NAMES.get(msg_id, hex(msg_id))} onu=0x{onuid:02x} '
                  f'-> {dst}')
        try:
            sendp(pkt, iface=self.iface, verbose=False)
        except Exception as exc:
            with self._lock:
                self._waiters.pop(tsx, None)
            raise RuntimeError(f'falha ao enviar frame L2: {exc}') from exc

        limit = self.timeout if timeout is None else timeout
        if not event.wait(limit):
            with self._lock:
                self._waiters.pop(tsx, None)
            return None
        with self._lock:
            self._waiters.pop(tsx, None)
        frame = box[0] if box else None
        if frame and expect_type is not None and frame.msg_type != expect_type:
            if self.verbose:
                print(f'[AVISO] esperava {MSG_TYPES.get(expect_type)} e recebi '
                      f'{frame.type_name}')
        return frame

    # -- atalhos -----------------------------------------------------------
    def get(self, msg_id: int, onuid: int = 0xFF,
            timeout: Optional[float] = None) -> Optional[OltFrame]:
        return self.request(TYPE_GET, msg_id, onuid, b'', timeout,
                            expect_type=TYPE_GET_RESPONSE)

    def set(self, msg_id: int, content: bytes = b'', onuid: int = 0xFF,
            timeout: Optional[float] = None) -> Optional[OltFrame]:
        return self.request(TYPE_SET, msg_id, onuid, content, timeout,
                            expect_type=TYPE_SET_RESPONSE)

    def flash_read(self, addr: int, timeout: Optional[float] = None) -> Optional[OltFrame]:
        """Lê um bloco de 256 bytes da flash. O endereço é de 24 bits e faz wrap em 0x800000."""
        return self.request(TYPE_GET, MSG_IDS['FlashRead'], 0xFF,
                            (addr & 0xFFFFFF).to_bytes(3, 'big'), timeout,
                            expect_type=TYPE_GET_RESPONSE)

    def close(self) -> None:
        self._stop.set()
