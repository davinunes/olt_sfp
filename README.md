# oltctl — cliente L2 para OLT SFP Stick

Ferramenta de gerenciamento **mais limpa e intuitiva** para a OLT cujo protocolo foi
reconstruído em `protocol_spec.md`. Em vez da interface PyQt5 densa e ofuscada do
software original, aqui há um CLI parametrizável (e um `.exe`) construído sobre uma
biblioteca de protocolo pequena e reutilizável.

## Arquivos

| Arquivo | Papel |
|---|---|
| `olt_protocol.py` | Núcleo: montagem/parsing de frames, decodificação, `OltClient` com casa por `tsx-id` |
| `oltctl.py` | CLI com subcomandos (`scan`, `get`, `set`, `status`, `onu-list`, `monitor`, `flash`, `ifaces`) |
| `dist/oltctl.exe` | Binário onefile do CLI (PyInstaller), pronto para uso |
| `oltweb.py` | Interface web local (HTML/JS + API JSON) sobre a mesma biblioteca |
| `dist/oltweb.exe` | Binário onefile da interface web |
| `parse_olt_pcap.py` | Parser offline da captura (agora usa o mesmo `olt_protocol.py`) |
| `flash_backup.bin` | Dump completo da flash (8 MiB) extraído ao vivo via `FlashRead` |
| `flash_backup.bin.json` | Manifesto do dump: intervalo, blocos, falhas, SHA-256, tempo |
| `protocol_spec.md` | Especificação completa do protocolo L2 |
| `captura.pcapng`, `UPG V6.5.exe`, `log/` | Artefatos originais analisados |

## Requisitos

- **Windows:** Npcap instalado (o envio de frames raw depende dele). O `.exe` já
  embuta Python + Scapy, mas **não** embute o driver Npcap.
- Para rodar do fonte: `pip install scapy` (e `pip install pyinstaller` se quiser
  reconstruir o binário).
- A interface é detectada automaticamente pelo MAC `00:E0:4C:AD:05:2E` (o mesmo
  da captura). Use `oltctl ifaces` para ver todas e `--iface` para forçar outra.

## Uso rápido

```powershell
# binário
.\dist\oltctl.exe status
.\dist\oltctl.exe get OltVersion
.\dist\oltctl.exe get FpgaDna
.\dist\oltctl.exe get OnuStatus --onu 1
.\dist\oltctl.exe onu-list
.\dist\oltctl.exe monitor --interval 2 --count 5
.\dist\oltctl.exe scan

# do fonte
python oltctl.py status
```

Opções globais (`--iface`, `--olt`, `--host`, `--timeout`, `-v`, `--yes`) podem vir
**antes ou depois** do subcomando.

### Leitura

| Comando | O que faz |
|---|---|
| `ifaces` | Lista interfaces Npcap e marca a detectada |
| `scan` | Varredura de descoberta: testa 22 registradores em broadcast |
| `get NOME` | Lê um registrador por nome (`OltVersion`) ou hex (`0x0118`) |
| `status` | Painel: versão, DNA, uptime, temperaturas, tensões, máx. ONUs, OMCI |
| `onu-list` | Consulta `MaxONU` e lista status/uptime/SN de cada ONU |
| `monitor` | Repete `status` a cada `--interval` segundos |

### Escrita (com confirmação)

```powershell
python oltctl.py set P2PSwitch 1 --dry-run     # só mostra o frame
python oltctl.py set P2PSwitch 1               # pede confirmação interativa
python oltctl.py set P2PSwitch 1 --yes         # confirma automaticamente
python oltctl.py set ActivateOnu --onu 1 --yes
```

Comandos `set` disponíveis: `LedSwitch`, `ResetLedEnable`, `P2PSwitch`,
`EthAnSwitch`, `CoverOffline`, `ActivateOnu`, `DeactivateOnu`, `FlashProtect`,
`Reboot` (aceitam apelidos como `p2p`, `led`, `activate`).

### Flash

```powershell
python oltctl.py flash read 0x7F1000                     # leitura, segura
python oltctl.py flash protect --password "senha"        # confirmação reforçada
python oltctl.py flash erase 0x7F1000 --danger           # exige frase "EU CONFIRMO"
python oltctl.py flash write 0x7F1000 fw.bin --danger    # idem
```

### Dump completo da flash

`FlashRead` aceita um endereço de **3 bytes big-endian** e devolve **256 bytes** por
chamada. O espaço é de **8 MiB (`0x800000`)** e faz wrap (`0x800000` volta a
`0x000000`, `0xFFFFFF` equivale a `0x7FFFFF`) — confirma com
`EnumImageAddress.SecondAddr_8M` do software original.

```powershell
# dump integral (32768 blocos, ~36 s) + verificação por amostragem
python oltctl.py dump flash_backup.bin --verify --timeout 0.5

# intervalo específico, retomada e progresso a cada 1 MiB
python oltctl.py flash dump cfg.bin --start 0x7F0000 --end 0x7F1000 \
    --progress-every 4096 --resume

# aborta no primeiro bloco sem resposta
python oltctl.py dump flash.bin --strict
```

O dump gera `ARQUIVO.json` com intervalo, quantidade de blocos, endereços com
falha (preenchidos com `0xFF`), SHA-256 e tempo total. É uma operação **somente
de leitura**.

Modelo de segurança:

- Todo `set` mostra o frame montado e pede confirmação, a menos que `--yes`.
- `--dry-run` nunca transmite nada.
- `erase`/`write` exigem `--danger` **e** a digitação literal de `EU CONFIRMO`;
  `--yes` sozinho não basta.

## Validação ao vivo (realizada neste workspace)

Operações **somente de leitura**, seguidas de um `Set` idempotente (escrever o
mesmo valor já configurado) para validar o caminho de escrita:

| Comando | Resultado |
|---|---|
| `Get OltVersion` | `B.8.8` |
| `Get FpgaDna` | `0x228982EAEE911380` (idêntico ao da captura) |
| `Get MaxONU` | `32` |
| `Get OltTemperature` | ~27,8 °C |
| `Get OnuStatus --onu 1` | `Online` |
| `Get OnuGponSn --onu 1` | `48575443E79680EF` (`HWTC...`) |
| `Set P2PSwitch 1` | `SetResponse` com ACK `0x01` (valor inalterado) |
| `dump flash_backup.bin` | 8.388.608 bytes, 32.768 blocos, 0 falhas, SHA-256 `b381e666…fe005`, verificação 16/16 |

O dump permitiu localizar o cabeçalho de imagem em `0x1849C0`: contém o magic em
ASCII `B958D63A`, a data de build `20250618`, a versão `B.8.8` e a tag `NA5`.
A região `0x000000–0x17FFFF` é a imagem de firmware (alta entropia);
`0x190000–0x7EFFFF` está apagada (`0xFF`); `0x7F0000` guarda a configuração.

## Reconstruir o binário

```powershell
python -m PyInstaller --onefile --console --name oltctl --clean --collect-all scapy oltctl.py
# saída: dist\oltctl.exe
```

## Interface web

O núcleo está desacoplado em `olt_protocol.py`; a interface web é só uma camada
sobre ele — nenhuma lógica de protocolo foi duplicada.

```powershell
# do fonte
python oltweb.py                      # http://127.0.0.1:8080
python oltweb.py --port 18080 --open  # abre o navegador automaticamente

# binário
.\dist\oltweb.exe --port 18080 --open
```

Opções: `--bind` (padrão `127.0.0.1`; use `0.0.0.0` só em rede confiável),
`--port`, `--iface`, `--olt`, `--host-mac`, `--timeout`, `--dump-file`, `--open`.

A página traz: status com auto-refresh, leitura avulsa por comando/ONU, tabela de
ONUs, escrita com diálogo de confirmação, leitura de flash, dump com barra de
progresso/download e log de eventos.

API JSON (mesma origem):

| Rota | Uso |
|---|---|
| `GET /api/meta` | comandos disponíveis, MAC e interface |
| `GET /api/status` | status da OLT |
| `GET /api/onus` | lista de ONUs |
| `GET /api/get/{comando}?onu=255` | leitura genérica |
| `POST /api/set` | `{"command","value","onu","confirm":true}` |
| `GET /api/flash/read?addr=0x7F1000` | 256 bytes da flash |
| `POST /api/dump` | `{"start","end","verify"}` inicia dump em background |
| `GET /api/dump/status` | progresso do dump |
| `GET /api/dump/download` | baixa o `.bin` |
| `GET /api/log` | eventos recentes |

Segurança: o servidor escuta apenas em loopback por padrão; `/api/set` exige
`confirm: true`; escritas destrutivas de flash continuam só no CLI (`--danger` +
`EU CONFIRMO`).

Validação ao vivo: `/api/meta`, `/api/status`, `/api/onus`, `/api/get/FpgaDna`,
`/api/flash/read`, `/api/set` idempotente (`P2PSwitch=1`, ACK `0x01`) e dump de
teste via `/api/dump` com download — todos funcionando.
