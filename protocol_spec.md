# Especificação do Protocolo L2 proprietário — OLT SFP Stick

**Alvo:** OLT SFP gerenciada somente por frames Ethernet raw (sem IP).
**MAC da OLT:** `48:E6:63:17:48:89`
**Host de gerenciamento na captura:** `00:E0:4C:AD:05:2E`
**Captura analisada:** `captura.pcapng` (24.944 frames, ~180 s)
**Software analisado:** `UPG V6.5.exe` (PyInstaller onefile, Python 3.9, PyQt5, Scapy, módulos ofuscados com PyArmor)
**Log:** `log/log_2026-12-03.log` — `... latest request tsx-id: 0, response tsx id: 5872, response msg id: FlashRead`

---

## 1. Reconhecimento do workspace

| Arquivo | Tipo / papel |
|---|---|
| `captura.pcapng` | Captura Wireshark com todo o tráfego de descoberta/configuração |
| `UPG V6.5.exe` | PE64 (GitHub: PyInstaller onefile → Python 3.9.25 + PyQt5 + Scapy + PyArmor), 42,3 MB |
| `log/log_2026-12-03.log` | Log do software, confirma os nomes `tsx-id` e `msg id` |

O executável é um bootloader PyInstaller (`MEI\014\013\012\013\016`, `PYZ-00.pyz`, `python39.dll`).
Dentro do `PYZ` estão os módulos de interesse: `olt_socket`, `com_def`, `gdt`, `gdt_form`, `OltInfoWidget`, `OnuInfoWidget`, `OmciMsgWidget` etc., todos protegidos por PyArmor (`PYARMOR\0...`). A descriptografia foi feita em memória com o `pytransform.pyd` incluído no próprio executável, permitindo ler as enums `com_def` e as funções `oltSocketThread.buildPkt` / `OltListenThread.handlePacket`.

---

## 2. Camada 2

- **EtherType:** `0x88B6` (proprietário). Todos os 14.043 frames relevantes usam esse EtherType.
- **VLAN:** nenhuma tag 802.1Q nos frames do protocolo.
- **Endereçamento:**
  - Descoberta/leitura inicial: `00:E0:4C:AD:05:2E → FF:FF:FF:FF:FF:FF` (133 frames broadcast).
  - Após a descoberta: `00:E0:4C:AD:05:2E → 48:E6:63:17:48:89` (7.192 frames).
  - Respostas: `48:E6:63:17:48:89 → 00:E0:4C:AD:05:2E` (6.718 frames).
- **Tamanho fixo do payload Ethernet:** 50 bytes para requisições, 66 bytes para respostas (inclui preenchimento com zeros). Uma única exceção: resposta de `FlashRead` com 274 bytes.

---

## 3. Estrutura do frame

Todos os campos são **big-endian**, exceto o conteúdo de `FpgaDna` (little-endian).

| Offset | Tamanho | Campo | Descrição |
|---:|---:|---|---|
| `0x00` | 4 | `magic` | `B9 58 D6 3A` = `0xB958D63A` = `EnumMagicCode.Comm` (3109606970). Constante em todos os frames. |
| `0x04` | 2 | `tsx-id` / `tid` | Contador de transação, incrementado pelo host. É o mesmo na requisição e na resposta. Ex.: `0x16F0` = 5872 (confirmado pelo log). |
| `0x06` | 2 | `_len` | `12 + tamanho do conteúdo útil`. Request típico: `0x000C` (12 + 0). Response de versão: `0x0011` (12 + 5). `FlashRead`: `0x010C` (12 + 256). |
| `0x08` | 1 | `message_type` | `EnumMessageType` (tabela abaixo). `0x00`=Get, `0x01`=GetResponse, `0x02`=Set, `0x03`=SetResponse. |
| `0x09` | 2 | `message_id` | `EnumMessageId` (tabela abaixo). Identifica a operação/registro. |
| `0x0B` | 1 | `onuid` | `0xFF` = broadcast / OLT (sem ONU específico); `0x00..0xNN` = índice da ONU. |
| `0x0C` | variável | `content` | Dados úteis (`_len - 12` bytes), seguidos de padding zero até 50/66 bytes. |

Layout em C-like:

```c
struct OltL2Frame {
    uint32_t magic;      // 0xB958D63A
    uint16_t tsx_id;     // big-endian
    uint16_t len;        // 12 + strlen(content)
    uint8_t  msg_type;   // 0=Get,1=GetResponse,2=Set,3=SetResponse,4=Notify,5=OMCI
    uint16_t msg_id;     // EnumMessageId
    uint8_t  onuid;      // 0xFF = broadcast
    uint8_t  content[...]; // preenchido com zeros até 50 (req) / 66 (resp) bytes
};
```

### Tipos de mensagem (`EnumMessageType`, extraído de `com_def`)

| Valor | Nome | Direção típica |
|---:|---|---|
| `-1` (0xFF) | `Init` | — |
| `0x00` | `Get` | Host → OLT (leitura) |
| `0x01` | `GetResponse` | OLT → Host |
| `0x02` | `Set` | Host → OLT (escrita/configuração) |
| `0x03` | `SetResponse` | OLT → Host (ACK, conteúdo `0x01`) |
| `0x04` | `Notify` | OLT → Host |
| `0x05` | `OMCI` | bidirecional |

### Onde aparece o identificador `228982EAEE911380`

Na resposta a `Get / FpgaDna` (`message_id = 0x0008`), no **offset 12** do payload, em **little-endian**:

```
80 13 91 EE EA 82 89 22   →  0x228982EAEE911380 (big-endian)
```

Exemplo (frame 4866, `tsx-id=0x0005`):

```
b958d63a 0005 0014 01 0008 ff 801391eeea828922 0000...
```

---

## 4. Tabela de `message_id` (`EnumMessageId` de `com_def`)

Valores observados na captura marcados com ●. O `opcode` efetivo na rede é a tupla (`message_type`, `message_id`); o campo `0x06` é apenas o tamanho lógico.

### Sistema / OLT

| Hex | Nome | Observado |
|---:|---|---|
| `0x0000` | `OltVersion` | ● request + response (`"B.8.8"` em ASCII) |
| `0x0001` | `OltUpTime` | ● |
| `0x0002` | `LedSwitch` | ● |
| `0x0003` | `OltTemperature` | ● (2 bytes BE, ex. `0x0ADC` = 27,96 °C) |
| `0x0004` | `OltTemperatureMax` | ● |
| `0x0005` | `OltIntVoltage` | ● |
| `0x0006` | `OltAuxVoltage` | ● |
| `0x0007` | `ResetLedEnable` | ● |
| `0x0008` | `FpgaDna` | ● (magic `228982EAEE911380`) |
| `0x0009` | `FlashRead` | ● (resposta de 256 bytes, `0xFF` = flash apagada) |
| `0x000A` | `FlashErase` | ● (Set/SetResponse) |
| `0x000B` | `FlashWrite` | ● (Set/SetResponse) |
| `0x000C` | `FlashErase64K` | ● (apenas requests, sem resposta na captura) |
| `0x000D` | `FlashProtect` | ● (Set com senha de 8 bytes; SetResponse `0x01`) |
| `0x000E` | `FlashWrite1K` | ● |
| `0x000F` | `UplinkSpeed` | ● |
| `0x0010` | `LoginStat` | ● |
| `0x0011` | `OltPassword` | ● |
| `0x0012` | `OltLogout` | ● |
| `0x0013` | `ChangePassword` | — |
| `0x0014` | `ChangePasswordRet` | — |
| `0x0015` | `ResetPassword` | — |
| `0xF123` | `Reboot` | — (valor 61731, fora do intervalo de 16 bits "normal") |

### Óptica / PON / configurações globais (`0x0100`–`0x011F`)

`OpticalTxEnable` `0x0100` ●, `OpticalVoltage` `0x0101` ●, `OpticalCurrent` `0x0102` ●, `OpticalPower` `0x0103`, `OpticalTemperature` `0x0104` ●, `BroadcastTxCnt` `0x0105` ●, `BroadcastRxCnt` `0x0106` ●, `MulticastTxCnt` `0x0107` ●, `MulticastRxCnt` `0x0108` ●, `UnicastTxCnt` `0x0109` ●, `UnicastRxCnt` `0x010A` ●, `LoidAuthSwitch` `0x010B` ●, `AuthLoid` `0x010C` ●, `AuthPassword` `0x010D` ●, `RogueOnuDetectSwitch` `0x010E` ●, `DiscoverOnuSwitch` `0x010F` ●, `OpticalModuleIIC` `0x0110`, `PeriodicalOptical` `0x0111` ●, `PeriodicalOpticalOnPeriod` `0x0112` ●, `PeriodicalOpticalOffPeriod` `0x0113` ●, `Prbs23Enable` `0x0114` ●, `Prbs23ErrorCnt` `0x0115` ●, `OpticalSD` `0x0116` ●, `Ux3326Reset` `0x0117` ●, `MaxONU` `0x0118` ● (resposta `0x20` = 32 ONUs), `OmciMode` `0x0119` ●, `P2PSwitch` `0x011A` ● (Set/SetResponse), `EthAnSwitch` `0x011B` ● (Set/SetResponse), `CoverOffline` `0x011C` ● (Set/SetResponse).

### ONU (`0x0200`–`0x0210`)

`OnuOnlineNumber` `0x0200` ●, `OnuStatus` `0x0201` ●, `OnuUpTime` `0x0202` ●, `OnuDownTime` `0x0203` ●, `OnuTxPower` `0x0204`, `OnuRxPower` `0x0205` ●, `OnuGponSn` `0x0206` ●, `OnuRangeTime` `0x0207` ●, `OnuLoid` `0x0208` ●, `DeactivateOnu` `0x0209` ● (Get e Set), `OnuPassword` `0x020A` ●, `DisableSN` `0x020B`, `OnuResponseTime` `0x020C` ●, `OnuLastOfflineReason` `0x020D` ●, `ActivateOnu` `0x020E` ● (Set/SetResponse), `OnuOpticalInfo` `0x020F` ●, `OnuOpticalInfoUpdate` `0x0210` ●.

### Notificações / OMCI / debug

`OnuStatusChange` `0x0300`, `RogueOnuDetected` `0x0301`, `DiscoverOnuGponSn` `0x0302`, `OmciErrorCnt` `0x0900` ●, `ResetPonRx` `0x0901`, `BWmapLoopMax` `0x0902`, `BurstResetOffset` `0x0903`, `FanPwnWidth` `0x0905`, `BipErrorCnt` `0x0906`, `MacTabelAddCnt` `0x0907`, `MacTabelAgingCnt` `0x0908`, `PwmCnt` `0x0909`, `PwmWidth` `0x090A`, `OmciPackage` `0x1000`.

---

## 5. Fluxo de comunicação observado

### 5.1 Descoberta / varredura de capacidades

1. O host envia uma rajada de frames **broadcast** (`dst = FF:FF:FF:FF:FF:FF`, `onuid = 0xFF`) com `message_type = Get` e `message_id` percorrendo uma lista fixa: `OltVersion(0x0000)`, `OltUpTime(0x0001)`, `LedSwitch(0x0002)`, `OltTemperature(0x0003)`, `OltTemperatureMax(0x0004)`, `OltIntVoltage(0x0005)`, `OltAuxVoltage(0x0006)`, `ResetLedEnable(0x0007)`, `FpgaDna(0x0008)`, `FlashErase64K(0x000C)`, `UplinkSpeed(0x000F)`, `LoginStat(0x0010)`, `OpticalTxEnable(0x0100)`, `MaxONU(0x0118)`, `OmciMode(0x0119)`, `OnuStatus(0x0201)`, `DeactivateOnu(0x0209)`, `OmciErrorCnt(0x0900)` etc.
2. A OLT responde **unicast** ao MAC do host com `message_type = GetResponse`, mesmo `tsx-id` e mesmo `message_id`.
3. Alguns registrados não respondem (ex.: `FlashErase64K`, `UplinkSpeed`, `LoginStat`), por isso o software registra "Un-match response" quando uma resposta chega com `tsx-id` diferente do último pedido.

Exemplo real (início da captura):

| # | Direção | tsx | type | msg_id | conteúdo |
|---:|---|---:|---|---|---|
| 4858 | H→broadcast | 1 | Get | `0x0000` OltVersion | — |
| 4859 | O→H | 1 | GetResponse | `0x0000` OltVersion | `42 2E 38 2E 38` = `B.8.8` |
| 4865 | H→broadcast | 5 | Get | `0x0008` FpgaDna | — |
| 4866 | O→H | 5 | GetResponse | `0x0008` FpgaDna | `80 13 91 EE EA 82 89 22` = `228982EAEE911380` |
| 4861 | H→broadcast | 3 | Get | `0x0118` MaxONU | — |
| 4862 | O→H | 3 | GetResponse | `0x0118` MaxONU | `20` = 32 ONUs |

Não há handshake/autenticação criptográfica na captura; a autenticação é via registradores `OltPassword` / `OltLogout` / `ChangePassword` e proteção de flash (`FlashProtect`).

### 5.2 Leitura recorrente de status

Após a descoberta, o host passa a consultar unicast, em ciclo, `OnuStatus` (`0x0201`) e `DeactivateOnu` (`0x0209`) para cada `onuid` (0, 1, 2…), além de `OltVersion`, `MaxONU` e contadores. São 2.864 requisições/respostas de `OnuStatus` e 2.864 de `DeactivateOnu` na captura. O `onuid` é o byte em `0x0B` (`0xFF` para OLT, `0x00`–`0x02` para ONUs).

### 5.3 Escrita / configuração (`Set` → `SetResponse`)

Padrão: host envia `message_type = 0x02` com conteúdo; OLT responde `message_type = 0x03` com 1 byte `0x01` (ACK).

Exemplos:

| tsx | Set (msg_id) | Conteúdo | Resposta |
|---:|---|---|---|
| `0x131C` | `0x020E` ActivateOnu (`onuid=0`) | vazio | `0x01` |
| `0x16AC` | `0x011B` EthAnSwitch | `0x01` | `0x01` |
| `0x1698` | `0x011A` P2PSwitch | `0x01` | `0x01` |
| `0x16ED` | `0x000D` FlashProtect | `27 48 A6 6A 61 96 55 55` (senha) | `0x01` |
| `0x16EE` | `0x000A` FlashErase | `7F 10 00` (endereço) | `0x01` |
| `0x16EF` | `0x000B` FlashWrite | `7F 10 00 FF FF FF ...` (35 bytes) | `0x01` |

### 5.4 Leitura de flash (caso do log)

```
Host:  b958d63a 16f0 000f 00 0009 ff 7f100000...   (Get, tsx=5872, FlashRead, endereço 0x7F100000)
OLT:   b958d63a 16f0 010c 01 0009 ff 00000000...   (GetResponse, _len=268, 256 bytes de flash)
```

O log do software diz exatamente: `response tsx id: 5872, response msg id: FlashRead` — `5872 = 0x16F0`, confirmando que o campo `0x04` é o `tsx-id` e o campo `0x09` é o `message_id`.

### 5.5 Notificações e OMCI

`EnumMessageType.Notify (0x04)` e `OMCI (0x05)` existem no software, mas nenhum frame com esses tipos aparece nesta captura. `OmciPackage` (`0x1000`) também não foi observado.

---

## 6. Notas sobre o software (mapeamento reverso)

| Símbolo (módulo descriptografado) | Papel |
|---|---|
| `com_def.EnumMagicCode.Comm` | Constante `0xB958D63A` usada no cabeçalho |
| `com_def.EnumMessageType` | Tipos Get/GetResponse/Set/SetResponse/Notify/OMCI |
| `com_def.EnumMessageId` | Todos os registradores/comandos da tabela acima |
| `com_def.EnumFlashOpt` | `Idle/Read/Erase/Write/Erase64K` (fluxo de upgrade) |
| `com_def.EnumUpgradeProcess`, `EnumUpgradeResult` | Estado do upgrade de firmware |
| `olt_socket.oltSocketThread.buildPkt(message_type, message_id, onuid, _len, content, dstmac)` | Monta o frame L2 |
| `olt_socket.oltSocketThread.sendPkt / sendPkts` | Envio via Scapy (`Ether(...)/Raw(...)`) |
| `olt_socket.OltListenThread.handlePacket` | Decodifica respostas e casa por `tsx-id` (origem da mensagem de log) |
| `gdt / gdt_form / *Widget` | Interface PyQt5 (abas OnuInfo, Notify, BoB, OMCI, Upgrade, Config, Debug, About) |

O transporte usa Scapy em modo raw (sem pilha IP); os imports de `scapy`, `scapy.layers.l2` e `sendp` aparecem no módulo `olt_socket`.

---

## 7. Como usar o parser

```powershell
pip install scapy
python parse_olt_pcap.py captura.pcapng
```

O script imprime, para cada frame `0x88B6`: índice, timestamp, direção, `tsx-id`, `_len`, tipo, nome do `message_id`, `onuid` e o conteúdo decodificado; ao final agrupa requisição→resposta pelo `tsx-id`.

---

## 8. Ferramenta derivada: `oltctl`

A especificação acima alimentou a implementação de um cliente Python/L2 completo:

- `olt_protocol.py` — `build_payload` / `parse_payload` / `decode_content` e a classe
  `OltClient`, que casa requisições e respostas pelo `tsx-id` usando um sniffer em
  thread (Npcap/Scapy).
- `oltctl.py` — CLI com `scan`, `get`, `set`, `status`, `onu-list`, `monitor` e `flash`.
- `dist/oltctl.exe` — binário onefile gerado com PyInstaller.
- `oltweb.py` / `dist/oltweb.exe` — interface web local (HTML/JS + API JSON) sobre a mesma biblioteca.
- `README.md` — instruções, exemplos e modelo de confirmação para escrita.

Validação ao vivo (sem alterar estado): `OltVersion = B.8.8`, `FpgaDna =
0x228982EAEE911380`, `MaxONU = 32`, temperatura ≈ 27,8 °C, ONU 1 `Online` com
GPON SN `48575443E79680EF`. O caminho de escrita foi validado com um `Set` do
mesmo valor já configurado (`P2PSwitch = 1`), que retornou `SetResponse` com ACK
`0x01`. Escritas destrutivas de flash exigem `--danger` e a frase `EU CONFIRMO`.

### Dump da flash por `FlashRead`

- Request: `Get (type=0x00)`, `msg_id=0x0009`, `onuid=0xFF`, `content = endereço de 3 bytes big-endian`, `_len = 15`.
- Response: `GetResponse (type=0x01)`, `msg_id=0x0009`, `_len=268`, `content = 256 bytes` de dados.
- O endereço é de 24 bits e faz wrap em **`0x800000`** (8 MiB): ler `0x800000` devolve o mesmo que `0x000000`; `0xFFFFFF` equivale a `0x7FFFFF`. Isso corresponde a `EnumImageAddress.SecondAddr_8M` do software.
- Varrendo `0x000000 → 0x7FFFFF` em passos de `0x100` (32.768 leituras) obtém-se o dump integral em ~36 s, sem falhas. Comando: `python oltctl.py dump flash_backup.bin --verify`.
- O dump obtido tem SHA-256 `b381e66650976e782712de69dc08419c89efc5ea3bd87d4b8b2fb2f37e7fe005`.
- Layout observado: firmware de `0x000000` a ~`0x1849FF`; cabeçalho de imagem em `0x1849C0` com magic ASCII `B958D63A`, build `20250618`, versão `B.8.8` e tag `NA5`; região apagada (`0xFF`) de ~`0x190000` a `0x7EFFFF`; configuração em `0x7F0000` e área de escrita usada pelo software em `0x7F1000`.
