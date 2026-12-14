# Manual Completo — OLT SFP Controller (`oltctl` e `oltweb`)

Guia de uso da CLI ([oltctl.py](file:///e:/olt-sfp/oltctl.py)), da interface web ([oltweb.py](file:///e:/olt-sfp/oltweb.py)) e referência completa de todos os registradores L2 (`EtherType 0x88B6`) suportados pela OLT SFP Stick.

---

## 1. Requisitos e Execução

- **Windows:** requer **Npcap** instalado (com suporte a captura/envio raw L2).
- **Rodando do código-fonte:**
  ```powershell
  pip install scapy
  python oltctl.py status
  python oltweb.py --open
  ```
- **Reconstruindo os executáveis (`dist\oltctl.exe` e `dist\oltweb.exe`):**
  ```powershell
  python -m PyInstaller --onefile --console --name oltctl --clean --collect-all scapy oltctl.py
  python -m PyInstaller --onefile --console --name oltweb --clean --collect-all scapy oltweb.py
  ```

---

## 2. Manual da CLI (`oltctl.py`)

### Opções Globais
Podem ser passadas **antes ou depois** do subcomando:

| Flag | Padrão | Descrição |
|---|---|---|
| `--iface ID` | Auto (pelo MAC) | ID Npcap da placa de rede (use `ifaces` para listar) |
| `--olt MAC` | `48:e6:63:17:48:89` | MAC de destino da OLT SFP |
| `--host MAC` | `00:e0:4c:ad:05:2e` | MAC de origem usado no frame Ethernet |
| `--timeout SEG` | `2.0` | Tempo máximo de espera por resposta (segundos) |
| `-v`, `--verbose` | desligado | Exibe frames TX/RX em tempo real |
| `--yes` | desligado | Confirma automaticamente comandos `set` (não vale para `erase`/`write`) |

### Comandos de Leitura e Monitoramento

| Comando | O que faz | Exemplo |
|---|---|---|
| `ifaces` | Lista todas as interfaces Npcap disponíveis e marca a detectada | `python oltctl.py ifaces` |
| `scan` | Varre os 22 registradores de descoberta em broadcast | `python oltctl.py scan` |
| `status` | Painel rápido: versão, DNA, uptime, temperaturas, tensões, máx. ONUs, OMCI, ONUs online | `python oltctl.py status` |
| `onu-list` | Consulta `MaxONU` e lista ID, status, uptime e Serial GPON de cada ONU | `python oltctl.py onu-list` |
| `monitor` | Repete `status` periodicamente | `python oltctl.py monitor --interval 2 --count 10` |
| `get NOME` | Lê qualquer registrador por nome (`OltUpTime`) ou hex (`0x0001`) | `python oltctl.py get OnuRxPower --onu 0` |

### Comandos de Escrita (`set`)

Todo `set` exibe o frame montado e pede confirmação interativa (use `--dry-run` para apenas visualizar sem transmitir, ou `--yes` para automatizar):

```powershell
python oltctl.py set P2PSwitch 1 --dry-run
python oltctl.py set CoverOffline 0 --yes
python oltctl.py set ActivateOnu --onu 0 --yes
python oltctl.py set DeactivateOnu --onu 1
```

Comandos `set` disponíveis:
- `led-switch` (`led`): `0..255`
- `reset-led-enable` (`resetled`): `0..255`
- `p2p-switch` (`p2p`): `0` ou `1`
- `eth-an-switch` (`ethan`): `0` ou `1`
- `cover-offline` (`cover`): `0` ou `1`
- `activate-onu` (`activate`): exige `--onu N`
- `deactivate-onu` (`deactivate`): exige `--onu N`
- `flash-protect` (`protect` / `password`): senha de até 8 bytes
- `reboot`: reinicia a OLT

### Comandos de Flash (`flash`)

- `flash read <addr>`: lê 256 bytes da SPI Flash (somente leitura; primeiros 6 bytes são `0x00` + 250 bytes úteis).
- `flash dump <arquivo> [--start X] [--end Y] [--verify] [--resume] [--strict]`: extrai a flash em passos de **250 bytes úteis** (gerando `<arquivo>.json` com SHA-256).
- `flash protect --password <senha>`: envia desbloqueio de escrita da flash.
- `flash erase <addr> --danger` / `flash write <addr> <arquivo> --danger`: **operações destrutivas**, exigem `--danger` e digitação literal de `EU CONFIRMO`.

---

## 3. Guia Completo dos Registradores (`EnumMessageId`)

A coluna **Live (B.8.8)** indica se o firmware `B.8.8 NA5` testado ao vivo respondeu ao `Get`: **Sim** = respondeu; **—** = não implementado/silencioso neste build.

### 3.1 Sistema e OLT (`0x0000` – `0x0015`, `0xF123`)

| Hex | Nome | Live | Para que serve |
|---:|---|:---:|---|
| `0x0000` | `OltVersion` | Sim | Versão do firmware da FPGA/OLT em ASCII (ex.: `B.8.8`). |
| `0x0001` | `OltUpTime` | Sim | Tempo ligado desde o boot em **milissegundos** (exibido em dias/horas). |
| `0x0002` | `LedSwitch` | — | Estado/controle dos LEDs do módulo SFP. |
| `0x0003` | `OltTemperature` | Sim | Temperatura atual do silício da FPGA em °C (centésimos de grau). |
| `0x0004` | `OltTemperatureMax` | Sim | Temperatura máxima registrada desde o boot em °C. |
| `0x0005` | `OltIntVoltage` | — | Tensão interna do núcleo da FPGA. |
| `0x0006` | `OltAuxVoltage` | — | Tensão auxiliar da FPGA. |
| `0x0007` | `ResetLedEnable` | — | Habilita indicação visual de reset no LED. |
| `0x0008` | `FpgaDna` | Sim | Identificador único de fábrica da FPGA (64 bits, *little-endian* no frame). |
| `0x0009` | `FlashRead` | Sim | Lê 256 bytes da SPI Flash (`6B 0x00` + `250B` úteis) a partir de endereço 24 bits. |
| `0x000A` | `FlashErase` | Set | Apaga setor da SPI Flash (uso exclusivo de upgrade/config). |
| `0x000B` | `FlashWrite` | Set | Grava dados na SPI Flash. |
| `0x000C` | `FlashErase64K` | — | Apaga bloco de 64 KiB da SPI Flash. |
| `0x000D` | `FlashProtect` | Set | Envia senha de 8 bytes para destravar gravação na Flash. |
| `0x000E` | `FlashWrite1K` | Set | Grava bloco de 1 KiB na SPI Flash. |
| `0x000F` | `UplinkSpeed` | — | Velocidade negociada no link SFP/Ethernet. |
| `0x0010` | `LoginStat` | — | Estado de autenticação administrativa. |
| `0x0011` | `OltPassword` | — | Envia/verifica senha administrativa. |
| `0x0012` | `OltLogout` | — | Encerra sessão autenticada. |
| `0x0013` | `ChangePassword` | — | Altera a senha administrativa. |
| `0x0014` | `ChangePasswordRet` | — | Status da alteração de senha. |
| `0x0015` | `ResetPassword` | — | Reseta a senha para o padrão de fábrica. |
| `0xF123` | `Reboot` | Set | Reinicia a OLT imediatamente. |

### 3.2 Óptica, PON e Configurações Globais (`0x0100` – `0x011C`)

| Hex | Nome | Live | Para que serve |
|---:|---|:---:|---|
| `0x0100` | `OpticalTxEnable` | — | Liga/desliga o transmissor laser PON da OLT. |
| `0x0101` | `OpticalVoltage` | — | Tensão do transceptor óptico (DDMI). |
| `0x0102` | `OpticalCurrent` | — | Corrente de polarização (*bias*) do laser. |
| `0x0103` | `OpticalPower` | — | Potência óptica de transmissão PON. |
| `0x0104` | `OpticalTemperature` | — | Temperatura do conjunto óptico. |
| `0x0105`–`0x010A` | `Broadcast/Multicast/Unicast Tx/RxCnt` | — | Contadores de pacotes por tipo de tráfego. |
| `0x010B` | `LoidAuthSwitch` | — | Exige (1) ou dispensa (0) autenticação por LOID. |
| `0x010C` | `AuthLoid` | — | LOID configurado para autenticação. |
| `0x010D` | `AuthPassword` | — | Senha configurada para autenticação. |
| `0x010E` | `RogueOnuDetectSwitch` | — | Ativa detecção de ONU invasora (*Rogue ONU*). |
| `0x010F` | `DiscoverOnuSwitch` | — | Ativa/desativa descoberta automática de ONUs na fibra. |
| `0x0110` | `OpticalModuleIIC` | — | Leitura/escrita direta no barramento I2C do óptico. |
| `0x0111`–`0x0113` | `PeriodicalOptical*` | — | Controle e períodos de emissão óptica periódica (teste). |
| `0x0114`–`0x0115` | `Prbs23Enable / ErrorCnt` | — | Teste de taxa de erro (BER) com padrão PRBS-23. |
| `0x0116` | `OpticalSD` | Sim | *Signal Detect*: `1` indica sinal óptico presente na fibra PON. |
| `0x0117` | `Ux3326Reset` | — | Reset do driver óptico UX3326. |
| `0x0118` | `MaxONU` | Sim | Número máximo de ONUs suportadas (`32`). |
| `0x0119` | `OmciMode` | Sim | Modo OMCI da OLT (ex.: `3` = automático na FPGA). |
| `0x011A` | `P2PSwitch` | Sim | Comunicação direta entre ONUs (`1` = liberado, `0` = isolado). |
| `0x011B` | `EthAnSwitch` | Sim | Autonegociação Ethernet no uplink SFP (`1` = ativa). |
| `0x011C` | `CoverOffline` | Sim | Permite (`1`) ou impede (`0`) que novas ONUs sobrescrevam slots de ONUs offline. |

### 3.3 Gerenciamento de ONUs (`0x0200` – `0x0210`)

Consultas de `0x0201` a `0x0210` usam `--onu N` (índice `0` até `MaxONU - 1`).

| Hex | Nome | Live | Para que serve |
|---:|---|:---:|---|
| `0x0200` | `OnuOnlineNumber` | Sim | Total de ONUs atualmente Online. |
| `0x0201` | `OnuStatus` | Sim | Estado da ONU (`Não usada`, `Online`, `Offline`, `DyingGasp`, `Ranging`, etc.). |
| `0x0202` | `OnuUpTime` | Sim | Tempo contínuo Online da ONU em **milissegundos**. |
| `0x0203` | `OnuDownTime` | — | Tempo que a ONU ficou Offline. |
| `0x0204` | `OnuTxPower` | — | Potência de transmissão óptica da ONU. |
| `0x0205` | `OnuRxPower` | Sim | Sinal óptico recebido pela ONU (em dBm, ex.: `-23.09 dBm`). |
| `0x0206` | `OnuGponSn` | Sim | Serial GPON de 8 bytes da ONU (ex.: `HWTC...`). |
| `0x0207` | `OnuRangeTime` | Sim | Tempo de equalização (*Ranging / EqD*) proporcional à distância na fibra. |
| `0x0208` | `OnuLoid` | — | LOID informado pela ONU. |
| `0x0209` | `DeactivateOnu` | Set | Desativa/derruba a ONU informada em `--onu`. |
| `0x020A` | `OnuPassword` | — | Senha GPON da ONU. |
| `0x020B` | `DisableSN` | — | Bloqueia permanentemente a ONU pelo Serial GPON. |
| `0x020C` | `OnuResponseTime` | Sim | Tempo de resposta medido da ONU. |
| `0x020D` | `OnuLastOfflineReason` | Sim | Motivo da última queda (`LOS`, `DyingGasp`, `Desativada`, etc.). |
| `0x020E` | `ActivateOnu` | Set | Ativa/autoriza a ONU informada em `--onu`. |
| `0x020F` | `OnuOpticalInfo` | Sim | Telemetria óptica DDMI da ONU (temperatura, tensão 3,3 V e raw). |
| `0x0210` | `OnuOpticalInfoUpdate` | — | Solicita atualização imediata do `OnuOpticalInfo`. |

### 3.4 Notificações, OMCI e Debug (`0x0300` – `0x1000`)

| Hex | Nome | Para que serve |
|---:|---|---|
| `0x0300` | `OnuStatusChange` | Notificação enviada pela OLT quando uma ONU muda de estado. |
| `0x0301` | `RogueOnuDetected` | Alerta de ONU invasora detectada. |
| `0x0302` | `DiscoverOnuGponSn` | Notificação com o Serial GPON de uma nova ONU descoberta. |
| `0x0900` | `OmciErrorCnt` | Contador de erros OMCI. |
| `0x0901` | `ResetPonRx` | Reinicia o receptor PON (debug). |
| `0x0902`–`0x090A` | `BWmapLoopMax`, `BurstResetOffset`, `FanPwnWidth`, `BipErrorCnt`, `MacTabel*`, `Pwm*` | Registradores de diagnóstico de hardware, erros BIP e tabela MAC. |
| `0x1000` | `OmciPackage` | Canal de encapsulamento de quadros OMCI (ITU-T G.988) para provisionamento de ONUs. |
