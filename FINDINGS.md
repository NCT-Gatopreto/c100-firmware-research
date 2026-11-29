# Canon EOS C100 Mark II — Pesquisa de firmware

Projeto pessoal de engenharia reversa do firmware oficial da Canon EOS C100
Mark II (Cinema EOS, processador DIGIC DV 4, RTOS DryOS), com o objetivo de
entender seu funcionamento e, eventualmente, habilitar recursos de software
já presentes no hardware mas bloqueados pela Canon (ex: bitrate maior em
10 bits 4:2:2 gravado no cartão SD secundário, hoje só disponível via HDMI).

É uma câmera de minha propriedade. Projeto de pesquisa pessoal, no espírito
do projeto Magic Lantern (Canon DSLR) e de projetos recentes documentados
publicamente em câmeras Sony (ex: "Arcane Lantern" na FX3, `sony-fx3-fx6-lab`
no GitHub).

## Status: criptografia quebrada + endereço-base resolvido + struct de bitrate mapeada — EM ANDAMENTO

## Linha do tempo de achados

### 1. Arquivo de firmware

- Nome: `VKI7.FIM`, baixado do site oficial de suporte da Canon.
- Tamanho: 42.532.896 bytes (~40,6 MB).
- Cabeçalho: magic bytes `VKIX`, seguido de campos de versão
  (`01 00 05 01 00 00 00 00`), depois 16 bytes que parecem ser IV/hash.
- `binwalk` não reconhece nenhuma assinatura de arquivo conhecida.

### 2. Análise de entropia

- Entropia entre 7.93–7.99 bits/byte em quase todo o arquivo (máximo
  teórico = 8.0) — assinatura clássica de dado criptografado.
- Último bloco de 64 KB cai para ~4.26 (provável rodapé/CRC).

### 3. Descoberta do esquema de criptografia

Pesquisa no fórum do Magic Lantern encontrou um post (2012, usuário Chucho)
descrevendo que os camcorders Canon da geração DIGIC DV II/III (HV30, HF100,
HFS21, XF305, XF105 e o **C300 original**) usam criptografia simples: XOR
com uma chave repetida de **0x1040 bytes (4160 bytes)**.

Testei a hipótese de que a C100 Mark II (geração DIGIC DV 4, mais nova)
usa o mesmo esquema:

**Teste estatístico:** se `ciphertext[i] = plaintext[i] XOR key[i mod P]`,
então `ciphertext[i] XOR ciphertext[i+P]` deveria ter uma taxa de bytes
zero muito acima do normal nas regiões onde o plaintext original é
preenchimento com zero (porque os valores de `key` se cancelam).

| Período testado | Taxa de bytes zero no XOR-diff |
|---|---|
| 16, 256, 1000, 1024, 2048, 4096 (controle) | 0.33%–0.73% (próximo do esperado aleatório, ~0.39%) |
| **0x1040 (4160)** | **11.90%** |
| 0x2080 (2x 4160, esperado se o período real for 4160) | 10.95% |

Confirmado: a C100 Mark II usa o **mesmo esquema XOR de 4160 bytes**
documentado para a geração anterior de camcorders.

### 4. Recuperação da chave e descriptografia

Técnica: ataque de texto-claro conhecido. Como grandes trechos do firmware
original são preenchimento com zero, `0 XOR chave = chave` — então, para
cada uma das 4160 posições possíveis, o byte cifrado mais frequente
naquela posição é o byte da chave.

- Confiança média da chave recuperada (frequência do byte mais comum por
  posição): **28.5%**, muito acima do esperado por acaso (~0.4% se fosse
  aleatório) — confirma que a chave está correta.
- Script: [`scripts/recover_key_and_decrypt.py`](scripts/recover_key_and_decrypt.py)
- Saída: `firmware/VKI7_recovered_xor_key_0x1040bytes.bin` (chave, 4160
  bytes) e `firmware/VKI7_decrypted.bin` (firmware descriptografado,
  mesmo tamanho do original — **não versionado no git**, ver `.gitignore`)

### 5. Confirmação de que a descriptografia funcionou

- Entropia do primeiro MB caiu de ~7.97 para **~6.8** (consistente com
  código real, não dado aleatório).
- Primeiras instruções no arquivo descriptografado formam uma sequência
  ARM clássica de boot:
  - `ADR R0, ...` → `ORR R0, R0, #1` → `BX R0` (troca para modo Thumb)
  - `B .` (0xEAFFFFFE) — loop infinito típico de tabela de vetores de
    interrupção/placeholder.
  - Instruções Thumb-2 (prefixos `F0`–`F9`) consistentes com código
    ARMv7/Cortex-R real logo em seguida.
- Mais de 100 mil strings de debug legíveis do DryOS encontradas, entre
  elas: `task_t`, `_taskCreate() error`, `illegal task ID=%d or
  priority=%d`, `SubMicom CheckSum Error Count[0x%x]`, `usbfa_try_task`,
  `PBEDIT_HDSDTRANSCODE-PBEDIT_HDSDTRANSCODE_COPYRIGHTCHECK`.

**Nota importante:** isso contradiz a observação original do fórum do
Magic Lantern de que o processador DIGIC DV não era ARM — ao que parece,
isso mudou entre a geração DVII/DVIII e a DV4 usada na C100 Mark II
(Canon pode ter convergido a arquitetura com a linha DSLR/EOS nesse meio
tempo), embora o esquema de criptografia do firmware tenha permanecido
o mesmo.

### 6. Análise inicial com Capstone (sem Ghidra)

Ghidra não pôde ser baixado nesta sessão de nuvem (política de rede do
sandbox bloqueia downloads diretos de releases do GitHub). Usei o
desassemblador **Capstone** via Python como alternativa para uma primeira
passada. Script: [`scripts/initial_disasm.py`](scripts/initial_disasm.py).

**Código de boot confirmado (modo ARM → Thumb):**
- `0x0034`: `add r0, pc, #4` / `0x0038`: `orr r0, r0, #1` / `0x003c`: `bx r0`
  — sequência clássica de troca para modo Thumb.
- A partir de `0x0040`: configuração de registradores coprocessador CP15
  (`mrc`/`mcr p15, #0, ..., c9, c1, #1`) — ativação de cache/MMU, típico
  de boot ARMv7 (Cortex-R, não Cortex-A clássico — reforça que não é a
  mesma família de núcleo ARM das DSLR DIGIC 4/5).
- Rotina de cópia de dados de ROM para RAM (`0x62`–`0x86`), seguida de
  outra rotina (`0x94`–`0xa8`) que copia 0x20 bytes de `0xfc000008` para
  o endereço `0x00000000` — **provável relocação da tabela real de
  vetores de exceção** da flash para o endereço baixo de memória.

**Hipótese de endereço-base de carregamento:** os valores de pool
literal decodificados (`0xfc020000`, `0xfc000008`) sugerem fortemente
que a flash/ROM é mapeada em `0xFC000000` (XIP). **Não confirmado ainda**:
testei a hipótese `runtime = 0xFC000000 + offset_do_arquivo` buscando
ponteiros diretos de 4 bytes para as strings de interesse abaixo, e não
encontrei nenhuma ocorrência — provavelmente porque o compilador monta
esses endereços via pares de instruções `MOVW`/`MOVT` (comum em
Thumb-2/ARMv7), não como ponteiro solto em pool literal. Resolver isso
exige rastrear fluxo de dados entre instruções, o que o motor de
auto-análise do Ghidra faz automaticamente — não é viável fazer à mão
com scripts simples de desmontagem linear.

**Achado muito relevante para o objetivo do projeto** — strings de debug
revelando a estrutura interna de controle de gravação por slot, com
campo de bitrate individual por slot:

```
0x000be4fc: RecorderMovieMedia[RECORDER_RECSLOT_MAIN].number     = %d
0x000be538: RecorderMovieMedia[RECORDER_RECSLOT_MAIN].type       = %d
0x000be574: RecorderMovieMedia[RECORDER_RECSLOT_MAIN].relay      = %d
0x000be5b0: RecorderMovieMedia[RECORDER_RECSLOT_MAIN].rec_switch = %d
0x000be5ec: RecorderMovieMedia[RECORDER_RECSLOT_MAIN].bitrate    = %d
0x000be628: RecorderMovieMedia[RECORDER_RECSLOT_SUB].number      = %d
0x000be664: RecorderMovieMedia[RECORDER_RECSLOT_SUB].type        = %d
0x000be6a0: RecorderMovieMedia[RECORDER_RECSLOT_SUB].relay       = %d
0x000be6ef: RecorderMovieMedia[RECORDER_RECSLOT_SUB].rec_switch  = %d
0x000be72b: RecorderMovieMedia[RECORDER_RECSLOT_SUB].bitrate     = %d
```

Isso confirma que o firmware já trata os dois slots (MAIN/SUB) como
entradas paralelas de uma mesma struct, cada uma com seu próprio campo
de bitrate — exatamente a estrutura de dados que precisaria ser
localizada e entendida para avaliar se dá para configurar um bitrate/
formato diferente no slot SUB. Outras strings relevantes encontradas
(lista completa em [`docs/strings_scan.txt`](docs/strings_scan.txt),
837 linhas):
- `VideoBitrate : %08lxH` (print de debug, aparece em dois lugares:
  0x000412fc e 0x0004aa44)
- `GetHdmiOutputFormat=0x%x` / `HdmiConnectStatus=0x%x` (0x000b1314,
  0x000b134c)
- `recdp codec` (0x00093c74)
- `<media>%d:SDCard A` / `<media>%d:SDCard B` (0x00093d18, 0x00094064)
- `CHG SLOT [0x%x] %d[ms]` (0x000380a4)

### 7. Endereço-base RESOLVIDO + mecanismo de referência corrigido + struct de bitrate mapeada (sessão local, Capstone + scripts Python)

Esta etapa rodou numa **sessão local** (Windows, Python 3.13 + Capstone 5.0.7
+ numpy), com o `VKI7_decrypted.bin` em disco. Scripts novos em `scripts/`.

**7.1 — Endereço-base de carregamento CONFIRMADO: `0xFC000000`.**
Em vez de procurar ponteiro solto só para as strings-alvo (que havia falhado),
coletei TODAS as palavras LE de 32 bits 4-alinhadas do binário e testei bases
candidatas, contando quantas caem exatamente no início de uma string ASCII:

| Base candidata | Palavras no range | Caem em início de string |
|---|---|---|
| **0xFC000000** | 217.491 | **22.125** |
| 0x00000000 | 3.266.000 | 8.009 |
| 0xFF000000 | 2.715.143 | 2.460 |
| 0xFC020000 | 209.487 | 1.855 |
| (demais) | — | < 900 |

22.125 ponteiros de pool apontando para início de string com base
`0xFC000000` (vs. ruído de centenas nas outras) resolve de forma definitiva
a hipótese que estava "não confirmada" no item 6. Flash/ROM XIP em
`0xFC000000`. Script: [`scripts/resolve_base.py`](scripts/resolve_base.py).

**7.2 — Correção importante do item 6: o firmware NÃO usa MOVW/MOVT para
montar ponteiros; usa pools literais + ADR.**
Uma varredura no binário inteiro encontrou apenas ~110 pares MOVW/MOVT
adjacentes (pouquíssimo para 40 MB de código ARM). O toolchain da Canon
monta ponteiros de duas formas:
- **Pool literal** (`LDR Rd,[PC,#imm]` carregando uma palavra absoluta de
  32 bits) — 69.173 offsets distintos são alvo de algum ponteiro absoluto.
- **ADR / ADDW / SUBW** (endereço PC-relativo calculado, sem ponteiro
  armazenado) — usado para strings próximas ao código que as referencia.

Era por isso que a busca por "ponteiro direto de 4 bytes" do item 6 não
achava as strings `RECORDER_RECSLOT_*`: elas são referenciadas por **ADR**,
não por ponteiro em pool. (A hipótese MOVW/MOVT do item 6 estava errada.)

**7.3 — XREFS das strings-alvo encontrados (via scan de ADR).**
Script: [`scripts/adr_scan.py`](scripts/adr_scan.py).

| String | file_off | runtime | XREF (ADR) em file_off |
|---|---|---|---|
| `...MAIN].number`  | 0xbe4fc | 0xfc0be4fc | 0xbe3d8 (`adr r0`) |
| `...MAIN].bitrate` | 0xbe5ec | 0xfc0be5ec | 0xbe3fa (`adr r0`) |
| `...SUB].number`   | 0xbe628 | 0xfc0be628 | 0xbe402 (`adr r0`) |
| `...SUB].bitrate`  | 0xbe718 | 0xfc0be718 | 0xbe422 (`adr r0`) |
| `GetHdmiOutputFormat=0x%x` | 0xb1314 | 0xfc0b1314 | 0xb11c8 (`adr r3`) |
| `HdmiConnectStatus=0x%x`   | 0xb134c | 0xfc0b134c | 0xb1218 (`adr r3`) |

Todas as strings `RECORDER_RECSLOT_*` são referenciadas por ADRs agrupados
em `0xbe3d8`–`0xbe422` — ou seja, uma **única rotina de dump** logo antes
do bloco de strings.

**7.4 — LAYOUT DA STRUCT `RecorderMovieMedia` DESCOBERTO (achado-chave p/ o objetivo).**
Desmontando a rotina de dump (`0xbe3c4`–`0xbe424`, Thumb-2), ela imprime
cada campo lendo offsets fixos a partir do ponteiro-base da struct (em `r4`):

```
0xbe3d8: adr r0 -> "...MAIN].number"      ; ldr r1,[r4]        campo @ +0x00
0xbe3e0: ldr r1,[r4,#4]    -> type         @ +0x04
0xbe3e8: ldr r1,[r4,#8]    -> relay         @ +0x08
0xbe3f0: ldr r1,[r4,#0xc]  -> rec_switch    @ +0x0c
0xbe3f8: ldr r1,[r4,#0x10] -> MAIN.bitrate  @ +0x10   <===
0xbe400: ldr r1,[r4,#0x14] -> SUB.number    @ +0x14
0xbe408: ldr r1,[r4,#0x18] -> SUB.type      @ +0x18
0xbe410: ldr r1,[r4,#0x1c] -> SUB.relay     @ +0x1c
0xbe418: ldr r1,[r4,#0x20] -> SUB.rec_switch@ +0x20
0xbe420: ldr r1,[r4,#0x24] -> SUB.bitrate   @ +0x24   <===
```

Cada chamada `bl 0x1f9a14` é a função de log/printf (fmt em r0, valor em r1).

**Layout confirmado:** `RecorderMovieMedia` é um array de 2 entradas
(MAIN, SUB). Cada entrada tem 5 campos de 4 bytes, **stride de 0x14 (20)
bytes** por slot:

```
struct RecorderMovieMediaEntry {   // 0x14 bytes
    s32 number;      // +0x00
    s32 type;        // +0x04
    s32 relay;       // +0x08
    s32 rec_switch;  // +0x0c
    s32 bitrate;     // +0x10
};
RecorderMovieMediaEntry RecorderMovieMedia[2];  // [0]=MAIN, [1]=SUB
// MAIN.bitrate -> base + 0x10 ; SUB.bitrate -> base + 0x24
```

**7.5 — Ponteiro-base da struct e acessores candidatos.**
A struct vive em RAM, referenciada pelo global **`0x008f3464`** (fora da
faixa de flash `0xFC000000`+ → é endereço de RAM/BSS do DryOS, preenchido
em runtime). Esse global é referenciado por pool em **3 locais**:

| pool @file_off | função (início aprox.) | papel |
|---|---|---|
| 0xbe4d0 | ~0xbe3xx | rotina de **dump/log** (analisada acima) |
| 0xbc598 | ~0xbc4d0 | **candidata** a acessor (não confirmada) |
| 0xbdd98 | ~0xbdc3e | **candidata** a acessor (não confirmada) |

As duas funções em `0xbc4d0` e `0xbdc3e` ainda **não foram confirmadas**
como leitoras/escritoras do campo `bitrate` — o sweep linear do Capstone
desalinha em cima dos pools literais interligados, e confirmar isso exige
rastreio de fluxo de dados (decompilador). Ficam como as primeiras pistas
a abrir no Ghidra. Script: [`scripts/find_global_refs.py`](scripts/find_global_refs.py).

### 8. Ghidra instalado + auto-análise + decompilação dos acessores (sessão local)

**8.1 — Toolchain.** Ghidra **12.2** instalado em `C:\Tools\ghidra_12.2_PUBLIC`
(exige JDK 25+, não 21 — instalado Microsoft OpenJDK 25 e registrado via
`LaunchSupport`). Projeto headless em `C:\Projetos-Claude\c100\ghidra_proj`
(fora do repo). Import: `VKI7_decrypted.bin` como `ARM:LE:32:Cortex`, base
`0xFC000000`. **Auto-análise concluída em ~203 s** (import succeeded) — a
disassembly ARM/Thumb coerente em toda a imagem reconfirma a base `0xFC000000`.
Scripts headless: [`scripts/ExtractBitrate.java`](scripts/ExtractBitrate.java),
[`scripts/ExtractBitrate2.java`](scripts/ExtractBitrate2.java).

**8.2 — Struct de dump CONFIRMADA no decompilador** (`FUN_fc0be3c4`):
lê 11 campos de 4 bytes a partir do base em `r4` (`r4-0x88` … `r4-0x64`),
cada um impresso por `FUN_fc1f9a14(fmt, valor)` (a função de log/printf), na
ordem exata number/type/relay/rec_switch/bitrate × {MAIN, SUB}. Confirma o
layout do item 7.4. O base é `_DAT_fc0be4d0` = **0x008f3464**; logo acima da
struct há ainda `RecorderMountFirstTimeFlag` (`[-2]`) e `MediaFunc_DebugFlag`
(`[-1]`).

**8.3 — As "candidatas" do item 7.5 são as rotinas de MONTAGEM de mídia.**
- `FUN_fc0bc4d0` (`0xFC0BC4D0`) → `media_func_mount...` (strings `FAT_MOUNT_CMD`,
  `media_func_mount_*`, `DCF Quick Scan`, `Set Hidden Area`).
- `FUN_fc0bbf7a` (`0xFC0BBF7A`, chamada por `FUN_fc0bc4d0`) → ininit/`h2v`.

Ambas são indexadas por **slot/mídia = `*(param_2+4)`**, e o firmware aceita
**slots 0, 1 e 2** (`if (2 < *(param_2+4)) erro "illegal param"`) — ou seja, a
estrutura interna prevê **até 3 mídias**, não só MAIN/SUB. Elas escrevem, por
slot, um valor de **16 bits** no array `DAT_fc0bc598` (=0x008f3464):
`*(base + slot*2 + 4) = uVar2`.

**8.4 — O GATE de capacidade por tipo de mídia (achado central).**
O valor de 16 bits vem com uma trava:
```c
flags = FUN_fc0d4456(media);          // tabela de flags por tipo de midia
if (flags << 0x15 < 0)                 // testa bit 10 das flags
    uVar2 = 0xffff;                    // -> valor "invalido/sem limite"
else
    uVar2 = FUN_fc14ac06(media);       // -> valor real (16 bits)
```
- `FUN_fc0d4456(m)` = `return *(DAT_fc0d4578 + 0x28 + m*4)` para `m < 10`:
  uma **tabela de capacidades de 10 entradas** (uma por tipo de mídia),
  cada entrada um word de flags. Vários ramos testam bits dela
  (`<<0x15`=bit10, `<<0x1b`=bit4, `<<0x17`=bit8, `<<0x1d`=bit2…).
- `FUN_fc14ac06(m)` = gated por outra tabela por mídia (`DAT_fc14aebc[m]`,
  checagem de sinal), computa via `FUN_fc14c24e`+`FUN_fc1473ca` e retorna
  um valor de 16 bits (`& 0xffff`), senão `0xffff`.

**Interpretação (com cautela):** o valor de 16 bits por slot computado aqui
tem forte cara de **classe/velocidade da mídia** (capacidade do cartão lida na
montagem), **não** necessariamente o bitrate de gravação em si — que é o campo
`bitrate` de 4 bytes da struct RecorderMovieMedia. Os dois são relacionados
(a capacidade da mídia provavelmente limita o bitrate permitido por slot),
mas **ainda não confirmei** o ponto exato onde o bitrate de gravação é
escolhido/validado. O fato relevante para o objetivo é que **a decisão é
gated por tabelas indexadas por tipo de mídia** (`DAT_fc0d4578+0x28` e
`DAT_fc14aebc`), não por um valor fixo por modelo de câmera — isso aponta
para onde uma eventual mudança teria efeito.

**8.5 — Globais resolvidos** (valores dos ponteiros nos pools):

| global (pool) | valor | provável papel |
|---|---|---|
| `DAT_fc0bc598` | 0x008f3464 | base da struct/array por slot (RecorderMovieMedia) |
| `DAT_fc0bc590` | 0x009b32f4 | array de controle de mídia (indexado slot*0xc) |
| `DAT_fc0bcb8c` | 0x009b31f4 | array de flags de erro por slot |
| `DAT_fc0bcbdc` | 0x008f3458 | base-0xc (mesma região da struct) |
| `DAT_fc0bc694` | 0x00989680 | constante = 10.000.000 (timeout/clock) |
| `DAT_fc0bcbbc` | 0x0004b400 | constante = 308.224 |

## Próximos passos

1. **Fechar a cadeia do bitrate de gravação** (no Ghidra GUI, projeto já
   pronto): seguir os xrefs do campo `.bitrate` (4 bytes, struct +0x10/+0x24)
   e das strings `VideoBitrate` (0x412fc/0x4aa44) e `recdp codec` (0x93c74)
   até a função que **define/valida** o bitrate por slot, e ver como ela usa
   as tabelas de capacidade do item 8.4.
2. **Mapear as tabelas de capacidade por tipo de mídia** `DAT_fc0d4578+0x28`
   (flags, 10 entradas) e `DAT_fc14aebc` — descobrir o significado dos bits
   (especialmente o bit 10 testado por `<<0x15`, que decide valor real vs
   0xffff) e se há diferença de tratamento entre SD slot A/B.
3. Investigar `GetHdmiOutputFormat`/`HdmiConnectStatus` (xrefs ADR em
   `0xFC0B11C8`/`0xFC0B1218`) para confirmar os formatos da saída HDMI.
4. Só então avaliar (ainda **sem** tocar na câmera) se há um ponto de
   patch viável e de baixo risco.

**Nota prática:** a base, o layout da struct e o subsistema de capacidade de
mídia já estão mapeados; daqui para frente o trabalho é interativo no Ghidra
GUI (`C:\Tools\ghidra_12.2_PUBLIC\ghidraRun.bat`, projeto `c100`). Os scripts
em `scripts/` reproduzem tudo de forma headless.

### 9. Tabela de modos de gravação e caminho de cor — 4K e 4:2:2 interno NÃO existem no firmware

Investigação específica da pergunta "4K / 4:2:2 interno?". Scripts:
[`scripts/search_formats.py`](scripts/search_formats.py) (busca de vocabulário
de formato) e [`scripts/ExtractFormats.java`](scripts/ExtractFormats.java)
(decompilação do seletor de bitrate/codec).

**9.1 — Tabela de modos de gravação: só 1080/720.** As strings de nome de modo
(`M<Mbps>_<LxA>`) em `0xfc1cd9cc`+ são: `M28_1920_1080(_LP)`, `M24_1920_1080`,
`M17_1920_1080`, `M35_1920_1080`, `M7_1440_1080`, `M4_1280_720`. **Nenhum
modo 3840/2160/4096.** Nenhuma string de modo de gravação 4K existe no binário
(as ocorrências de "4K" são bytes aleatórios / nomes de diretório DCIM).

**9.2 — Seletor de bitrate/codec `FUN_fc16afcc`.** Um `switch(modo)` mapeia o
índice de modo para uma constante de bitrate e monta a struct de config do
codec. As constantes (`DAT_fc16b32c`…`344`) têm o formato `0x0400_XXXX`:

| modo | constante | 16 bits baixos | bitrate |
|---|---|---|---|
| 1 | 0x040005DC | 1500 | 1.5 Mbps |
| 2 | 0x04000BB8 | 3000 | 3 Mbps |
| 3 | 0x04000FA0 | 4000 | 4 Mbps |
| 6 | 0x04002328 | 9000 | 9 Mbps |
| 8 | 0x04004268 | 17000 | 17 Mbps |
| 9 | 0x04005DC0 | 24000 | 24 Mbps |
| 0xb | 0x040088B8 | 35000 | **35 Mbps (máx)** |

Dois fatos decisivos:
- **16 bits baixos = bitrate em kbps** (máximo enumerado = 35 Mbps, o teto
  conhecido do MP4 do C100 II).
- **16 bits altos = `0x0400` em TODOS os modos** → descritor de codec idêntico
  (mesmo perfil/chroma) para todo modo. **Não há variação de chroma/bit-depth
  por modo**; a struct montada tem `codec_type = 2` fixo e nenhum campo de
  chroma alternativo. Ou seja, **não existe um modo 4:2:2 interno escondido**.

**9.3 — O 4:2:2 que existe é do caminho de SAÍDA (HDMI/display), não do codec.**
As strings `YCbCr422`/`RGB444`/`YCbCr444` (`0xfc70d94f`+) e
`vout_disp_vram ... <422(0)/422A(1)/INDEX(2)/ARGB(5)>` pertencem ao pipeline de
display/linha de saída (`DlphLineSetOutputFormat`, `FUN_fc1e7974`), consistente
com o fato de a **saída HDMI já entregar 1080 4:2:2 8-bit**. O encoder de arquivo
(AVCHD/MP4 H.264) opera em 4:2:0.

**Conclusão (agora com base em tabela decompilada, não só hardware):**
- **4K gravado: inexistente no firmware** — a tabela de modos não tem geometria
  acima de 1920×1080. Barreira de hardware (pipeline 1080 do DIGIC DV 4).
- **4:2:2 8-bit interno: inexistente como modo** — todos os modos compartilham
  o mesmo descritor de codec (`0x0400…`, 4:2:0). Não é um flag escondido; o modo
  simplesmente não está na tabela.
- **Espaço real de mod por firmware:** o campo de **bitrate** (16 bits baixos,
  máx. 35 Mbps enumerado) — elevar essa constante é mecanicamente plausível, mas
  continua 1080 4:2:0 H.264 (empurra o mesmo codec mais forte), ainda gated pelas
  checagens de capacidade de mídia (item 8.4) e pelos limites de encoder/cartão.
- **Único caminho real para 4:2:2:** a saída **HDMI 1080 4:2:2 8-bit** para
  gravador externo — já disponível, sem mod.

### 10. Viabilidade do mod de bitrate (análise estática)

Script: [`scripts/ExtractBitrateMod.java`](scripts/ExtractBitrateMod.java).

**10.1 — Cadeia do bitrate.** O seletor `FUN_fc16afcc` é chamado pelo setup de
gravação MP4 `FUN_fc0f3dc0` (e também de `0xfc0d9962`, `0xfc0efeae`):
`FUN_fc16afcc(cfg, modo, ...)`. O `modo` (`uVar6`) vem da config escolhida pelo
usuário (`*(param_2+8)` / `*(DAT_fc0f4174+0x30)`), e o `switch(modo)` mapeia para
a constante de bitrate fixa (item 9.2). O campo de bitrate da struct (`cfg[3]`)
segue direto para o encoder — depois impresso como `MP4 bitrate:%x` em
`FUN_fc0f3f4e`.

**10.2 — Não há clamp de software.** Em `FUN_fc16afcc` e em `FUN_fc0f3dc0` não
existe nenhuma comparação `if (bitrate > max) bitrate = max`; a única
"validação" é o `default` do switch (modo inválido → `ERROR Illegal bitrate` e
bitrate 0). Ou seja, o bitrate de cada modo é puramente a constante da tabela —
o firmware não impõe um teto numérico ao valor em si.

**10.3 — O mod em si.** Elevar o bitrate de um modo = alterar os **16 bits
baixos** da sua constante `0x0400_XXXX`. Offsets no arquivo descriptografado
(= rt − 0xFC000000):

| modo (case) | file_off | atual | kbps |
|---|---|---|---|
| 1 | 0x16b32c | 0x040005DC | 1500 |
| 2 | 0x16b330 | 0x04000BB8 | 3000 |
| 3 | 0x16b334 | 0x04000FA0 | 4000 |
| 6 | 0x16b338 | 0x04002328 | 9000 |
| 8 | 0x16b33c | 0x04004268 | 17000 |
| 9 | 0x16b340 | 0x04005DC0 | 24000 |
| 0xb | 0x16b344 | 0x040088B8 | 35000 (máx) |

Ex.: `0x040088B8` → `0x0400C350` elevaria o modo máximo de 35 para 50 Mbps.
Manter os 16 bits altos em `0x0400` (descritor de codec).

**10.4 — Onde está o teto real (NÃO determinável só por estática).** Como não há
clamp de firmware, o limite prático é físico:
- **Encoder H.264** do DIGIC DV 4 a 1080: banda máxima sustentável desconhecida
  por análise estática (a família chega a 50 Mbps 4:2:2 no C300, o que sugere
  folga, mas a config/clock do C100 II pode diferir).
- **Velocidade sustentada do cartão SD**: o subsistema de capacidade de mídia
  (item 8.4) mede/classifica o cartão; bitrate alto exige cartão rápido ou a
  gravação pode engasgar/abortar.
- **Buffers/muxer** do pipeline de gravação.
- Continua **1080 4:2:0 H.264** — ganho é só menos artefato de compressão, não
  4K nem 4:2:2.

**10.5 — Risco.** Aplicar o patch exige recriptografar a `.FIM` (chave conhecida)
e **regravar o firmware na câmera** — a etapa de brick-risk, sujeita à regra do
projeto (nenhuma gravação sem aprovação explícita, passo a passo). A análise
estática identifica o ponto de patch; validar o teto real exigiria teste
controlado (fora de escopo até aprovação).

### 11. Bloco do encoder: `CWR_TRIC_ENC_INIT_PARAM_T` (análise estática)

Script: [`scripts/ExtractEncoder.java`](scripts/ExtractEncoder.java). O encoder é
um engine de HW ("TRIC_ENC"), inicializado por uma struct de parâmetros
`CWR_TRIC_ENC_INIT_PARAM_T`. O dumper de debug `FUN_fc25c932` revela o layout
completo (índice em words de 4 bytes):

| idx | campo | idx | campo |
|---|---|---|---|
| 0 | MuxBuffAddr | 0x17 | ConFormat |
| 1 | MuxBuffSize | **0x18** | **ConBitRate** |
| 2 | VesBuffAddr | 0x19 | VesCompatible |
| **3** | **VesBuffSize** (VBV) | **0x1a** | **VesHsize** (largura cod.) |
| 6/7 | WorkAddr/Size | **0x1b** | **VesVsize** (altura cod.) |
| 8/9 | FrameMemAddr/Size | 0x1c | VesFrameRate |
| 0xc | VinPath | 0x1d | VesCbrVbr |
| **0xd** | **VinHsize** (entrada) | **0x1e** | **VesAveBitRate** |
| **0xe** | **VinVsize** (entrada) | **0x1f** | **VesMaxBitRate** |
| 0xf | VinSyncRate | 0x20 | VesMinBitRate |
| 0x10 | VinIPFormat | 0x21/0x22 | VesGopStruct/Length |
| 0x15/0x16 | AinCh/AinDelay | **0x24** | **VesProfile** |
| | | 0x25/0x26 | VesLevel / EntropyCodingMode |

**11.1 — Não há cap de silício no código.** Bitrate, resolução, perfil, GOP,
modo de entropia são todos **campos de parâmetro** da struct — não constantes
fixas. Logo não existe um "trava de 35 Mbps" embutida; o bitrate é simplesmente
o que o firmware escreve em `ConBitRate`/`VesAveBitRate`/`VesMaxBitRate`,
alimentado pela tabela modo→constante (item 9/10).

**11.2 — Raising bitrate é multi-campo + buffer.** Subir de verdade exige
elevar de forma coerente `ConBitRate` (0x18), `VesAveBitRate` (0x1e) e
`VesMaxBitRate` (0x1f), e dimensionar `VesBuffSize` (0x3 = o buffer VBV).
Mexer só na constante de um modo (item 10.3) pode ser limitado pelo
`VesMaxBitRate`/`VesBuffSize` configurados.

**11.3 — Por que 4K continua bloqueado (reforço).** `VesHsize/VesVsize` são
parâmetros, mas o **lado de entrada** `VinHsize/VinVsize` (0xd/0xe) é alimentado
pelo pipeline de sensor/resize, que entrega 1080. Pôr `VesVsize=2160` não
adianta sem uma fonte VIN 4K — que o hardware do C100 II não produz. O gargalo
é a captura/resize, não o campo do encoder.

**11.4 — Nuance do 4:2:2.** `VesProfile` (0x24) e `VinIPFormat` (0x10) são
parâmetros. Em tese, um perfil 4:2:2 + formato de entrada 4:2:2 produziriam
4:2:2 — MAS: (a) exige que o engine TRIC_ENC do C100 II suporte um perfil
4:2:2 (não confirmado, não determinável por estática), (b) exige que a cadeia
de entrada (VinIPFormat, frame buffer) carregue 4:2:2, enquanto o builder de
cfg (item 9.2) fixa um descritor 4:2:0 igual para todo modo. Seria uma mudança
de cadeia inteira, não um patch de uma constante, e com suporte de HW incerto.

**11.5 — Onde está o teto real (continua não-determinável por estática).**
Capacidade de encode sustentada do TRIC_ENC (clock/throughput do HW) +
velocidade do cartão SD + dimensionamento de `VesBuffSize`. Nada disso é um
número no código que dê para "ler" — só teste controlado confirmaria, o que
está sujeito à regra de brick-risk (regravação do firmware, só com aprovação).

### 12. Builder do encoder `FUN_fc25d780` — teto estrutural de ~65 Mbps

Script: [`scripts/ExtractEncBuilder.java`](scripts/ExtractEncBuilder.java). O
dumper `FUN_fc25c932` é chamado por **`FUN_fc25d780`**, que é quem **preenche** o
`CWR_TRIC_ENC_INIT_PARAM_T` (base = `DAT_fc25d9e0 + 0xac`) antes de inicializar o
engine. Mapeando os writes contra os índices da struct (item 11):

- **VesBuffSize** (idx 3, +0x0c) = `FUN_fc25c1da(0x30000)` → **buffer VBV de
  tamanho fixo (0x30000), independente do bitrate.** Não é auto-dimensionado.
- **VesAveBitRate** (idx 0x1e) = `*(u16*)(DAT_fc25de58 + 0x3c)`
- **VesMaxBitRate** (idx 0x1f) = `*(u16*)(DAT_fc25de58 + 0x40)`
- **VesMinBitRate** (idx 0x20) = `*(u16*)(DAT_fc25de58 + 0x3e)`
- VesCbrVbr (idx 0x1d) = `*(u16*)(DAT_fc25de58 + 0x3a) & 1`
- ConFormat (0x17)=2, VesProfile (0x24)=2 fixos; VesLevel/GopLength de uma tabela
  (`DAT_fc25da18 + slot*0x14`).

**12.1 — Resposta direta à pergunta.** `VesAveBitRate`/`VesMaxBitRate`/
`VesMinBitRate` são **três campos independentes de 16 bits** lidos de uma struct
de configuração em `DAT_fc25de58` (+0x3c/+0x40/+0x3e) — **não** derivados de um
único `ConBitRate` por fórmula no init. E `VesBuffSize` é **fixo** (0x30000), não
escala com o bitrate. Ou seja, um mod de bitrate precisa setar Ave **e** Max de
forma coerente na struct de settings (que por sua vez vem da tabela modo→const,
itens 9/10), e o buffer VBV continuará do mesmo tamanho.

**12.2 — TETO ESTRUTURAL ~65 Mbps (achado novo e concreto).** Como os campos de
bitrate do encoder são **`u16` em kbps**, o firmware **não consegue expressar
mais que 65535 kbps ≈ 65 Mbps** por esse caminho, independentemente da constante
de modo. Então o range teoricamente destravável por firmware é ~35→~65 Mbps
(ainda 1080 4:2:0), não ilimitado. Acima disso exigiria mudar o formato do campo
(reengenharia bem maior).

**12.3 — Limites remanescentes (inalterados).** Dentro de ~65 Mbps, o que
realmente sustenta é: capacidade do TRIC_ENC a 1080 (HW; a família faz 50 Mbps no
C300, sugerindo folga, mas não confirmável por estática), o buffer VBV fixo
(0x30000) e a velocidade do cartão SD. Validar exige teste controlado
(brick-risk, só com aprovação).

### 13. Framerate: bitrate e framerate são eixos independentes (teto 59.94P)

Pergunta: subir o bitrate (ex.: 30→50 Mbps) permitiria passar de 59.94P para
algo superior? Scripts: [`scripts/search_fps.py`](scripts/search_fps.py),
[`scripts/ExtractFrameRate.java`](scripts/ExtractFrameRate.java).

**Resposta: NÃO — são parâmetros ortogonais.** Bitrate (`VesAveBitRate`, item 11)
e framerate (`VesFrameRate`, idx 0x1c) são **campos separados** da struct do
encoder. Subir o bitrate só melhora a qualidade no MESMO framerate (até o teto
de ~65 Mbps do item 12); não tem efeito sobre o framerate.

Evidências:
- **Teto de gravação normal = 59.94P**, dito pela própria ajuda embutida da
  Canon no firmware: `AVCHD/MP4 recording up to 59.94P` (0xfce97668),
  `Full HD 60P 35Mbps` / `Full HD 50P 35Mbps`. A tabela de formatos
  (`1080_5994P/5000P/5994I/2997P…`, 0x34d558+) não tem nenhum modo real-time
  acima de 60p.
- O **sensor consegue 120** (`zSensor_FrameRate_120`, 0x2a404), MAS isso é usado
  só para **Slow & Fast Motion (S&F)** — câmera lenta/rápida conformada. Em
  `FUN_fc16ba00` (`mp4_getFrameTime`), cena S&F é quando captura (FR) ≠
  reprodução (SR); se a taxa conformada passa do limite (`DAT_fc16bdbc`), o
  firmware marca **`Pb 120p Over NG`** — 120p é explicitamente rejeitado. O
  arquivo gravado continua ≤60p.

O que trava o framerate (independente do bitrate): a tabela de formatos (sem
modo >60p), a validação de frame-time (120p = "Over NG"), e o pipeline
VIN/sensor para gravação contínua. Destravar 1080p120 real-time seria uma
modificação **bem maior** (nova entrada de formato + aceitar 120p na validação +
VIN sustentar 120fps contínuo + ~2x de dados), não um efeito colateral de subir
bitrate — e o firmware hoje **rejeita** 120p fora do contexto S&F.

### 14. 120p no modo Slow & Fast (S&F) — teto do engine é exatamente 120p

Pergunta: dá para estabelecer 120p em S&F? Scripts:
[`scripts/find_xref.py`](scripts/find_xref.py),
[`scripts/ExtractSF.java`](scripts/ExtractSF.java),
[`scripts/ExtractSF2.java`](scripts/ExtractSF2.java).

**14.1 — O teto do engine S&F é 120p.** Em `FUN_fc16ba00` (`mp4_getFrameTime`),
a checagem é `if (shooting_rate <= DAT_fc16bdbc) {conforma} else {"Pb 120p Over NG"}`,
e **`DAT_fc16bdbc = 0x1d4c0 = 120000`** (= 120.000 fps em mili-fps). Ou seja,
**120p é o máximo aceito** — só acima de 120 é rejeitado. 120 NÃO está "over".

**14.2 — Sensor tem modo 120.** A enum de propriedade inclui
`zSensor_FrameRate_120` (0x2a404), ao lado de 60/59.94/50/30/29.97/25/24/23.976.
O hardware de leitura do sensor tem um modo 120.

**14.3 — Evidência vs. o que NÃO foi confirmado.** Os dois pontos acima são
evidência forte de que o engine + sensor **alcançam** 120 em S&F (é o limite
projetado, não além dele). PORÉM, a função de seleção/validação do S&F
(~`0xfc0f22xx`, strings `before/after S&F_FR`, `S&F illegal setting`) **não foi
auto-definida pela análise e o decompile forçado saiu ruidoso** — então **não
confirmei** por estática se o menu de S&F expõe 120 como taxa de captura
selecionável ou se a validação limita abaixo disso. Fica como ponto aberto
(achar o entry real dessa função).

**14.4 — Nuance essencial: S&F 120 ≠ gravação 120p real-time.** Mesmo com 120 em
S&F, o S&F é **câmera lenta conformada**: captura a 120 e grava num timeline
≤60p (ex.: 120→24p = 5x slow-motion). O ARQUIVO final continua ≤60p; não é um
arquivo 120p em tempo real. Isso é consistente com o item 13 (gravação normal
teto 59.94P).

**Conclusão:** o firmware é construído com 120p como teto exato do S&F e o sensor
tem modo 120 — então 120p em S&F é **plausível e dentro do alcance do hardware**,
possivelmente apenas gated no menu; mas (a) não confirmei estaticamente que é um
valor selecionável, (b) continua sendo slow-motion conformado (saída ≤60p), e
(c) qualquer mudança exige regravar o firmware (brick-risk, só com aprovação).

**14.5 — Tentativa de achar o validador (dado real do menu + rastreio).** Dado do
dono: o menu de S&F oferece record **29.97P** e **23.98P**, e após selecionar
mostra `35 Mbps - 1920x1080 - 29.97p/59.97p` → **captura a 59.94, conforma para
29.97** (SR=59.94 atual). Scripts:
[`scripts/ExtractSF3.java`](scripts/ExtractSF3.java),
[`scripts/ExtractRateTable.java`](scripts/ExtractRateTable.java),
[`scripts/ExtractRateTable2.java`](scripts/ExtractRateTable2.java).

Confirmado: o resolvedor de modo de gravação `FUN_fc0f2200` trata os códigos de
record rate `0x95d`=2397 (23.98), `0xbb5`=2997 (29.97), `5000`=50.00,
`0x176a`=5994 (59.94) — exatamente o conjunto do menu. `FUN_fc26cc48(sistema,
modo)` devolve descritores de modo (tabelas em `DAT_fc26cd60..70`).

NÃO confirmado (limite da estática): **não há um "cap" único e isolável** do
shooting rate do S&F que dê para simplesmente trocar de 59.94 para 120. A função
de setup do S&F é **despachada indiretamente** (sem xref de chamada direta) e
decompila com ruído; os valores de framerate aparecem como **imediatos `MOVW`
espalhados no código** (ex.: `movw r7,#0x176a` = 5994 em 0x33d456), não numa
tabela limpa; e os descritores `DAT_fc26cd60..` não decodificaram com offsets
simples. O SR de 59.94 vem da seleção de taxa do sensor + camada de propriedade/
UI + driver do sensor, distribuído, não de uma constante única.

**Veredito sobre 120p em S&F:** há **folga de hardware** (engine aceita ≤120p,
sensor tem modo 120), mas **não é um patch de uma constante** como o bitrate:
exigiria pedir o modo 120 do sensor, uma entrada de modo/descritor para 120, a
UI/property expor isso, e confirmar que o VIN sustenta 120fps **contínuo** a 1080
(não provável por estática; o S&F de fábrica para em 59.94). E seguiria sendo
slow-motion conformado (arquivo ≤60p), não 120p real-time.

### 15. Sensor/VIN a 120 — maquinaria latente, mas não exposta no C100 II

Scripts: [`scripts/search_sensor.py`](scripts/search_sensor.py),
[`scripts/ExtractSensor.java`](scripts/ExtractSensor.java).

**15.1 — O sensor é "HD CMOS PRO".** Strings `HD CMOS PRO SENSOR` /
`NEW CMOS SENSOR "HD CMOS PRO"` (0xe97334/0xe97434). Super35 com fotossítios
~4K, mas a Canon o opera como **sensor de pipeline HD** (processamento próprio
para 1080). Driver: `Omar_SensorVdProc`/`SensorVdProc` (VD = vertical drive,
timing de leitura por quadro).

**15.2 — Maquinaria de 120 EXISTE no firmware (latente):**
- Enum de propriedade: `zSensor_FrameRate_120` (0x2a404).
- Enum de comando de modo: **`MODE_CMD_MVCAM_120P`** (0x7272d7), ao lado de
  `MODE_CMD_MVCAM_60P` — comandos de modo de câmera 120P e 60P distintos.
- Teto do engine de frame-time = 120p (item 14.1).

**15.3 — MAS não está ligada no caminho exposto do C100 II:**
- Os modos de **scan** enumerados param em 60F: `zPScanMode30F`, `zPScanMode60F`,
  `zPScanMode24F`, `z720PScanMode` — **não há `zPScanMode120F`**. Varredura
  progressiva contínua a 120 não está configurada.
- Tabelas de formato/gravação e menu param em 59.94P (itens 9, 13); S&F captura
  a 59.94 (item 14.5).
- O firmware é **compartilhado entre modelos Cinema EOS**, então
  `MODE_CMD_MVCAM_120P`/`zSensor_FrameRate_120` são muito provavelmente
  artefatos da base comum (modelo irmão / modo de fábrica), presentes no binário
  mas não acionados neste corpo.

**15.4 — Veredito sobre 120p (S&F ou real-time).** Há maquinaria de 120 dormente
no firmware e o engine aceita 120 — mas **não é um patch de constante**: ativá-la
exigiria (a) achar e remover o gate (provável checagem de modelo/config que
seleciona MVCAM_60P e não 120P no C100 II), (b) um modo de scan 120 progressivo
que o firmware deste corpo não enumera, e (c) — o ponto crítico e **não provável
por estática** — o conjunto sensor HD CMOS PRO + VIN sustentar **leitura contínua
a 1080p120**. A ausência de `zPScanMode120F` e o cap de 59.94 em todo o caminho
exposto são fortes indícios de que **a leitura contínua a 120 não é uma
capacidade normal deste corpo** — MVCAM_120P é provavelmente para um irmão de
linha. É uma pista para RE mais profunda, não um caminho confirmado, e a
sustentabilidade física fica em aberto até teste controlado (brick-risk).

### 16. Caça ao "gate" do 120P — não localizável por estática (resultado negativo)

Tentativa de achar a checagem que selecionaria MVCAM_60P e não 120P no C100 II.
Script: [`scripts/find_xref.py`](scripts/find_xref.py) + varreduras de ponteiro.

**16.1 — As strings de modo não ancoram em código.** `MODE_CMD_MVCAM_120P`
(0x7272d7), `MODE_CMD_MVCAM_60P` e todo o bloco `MODE_CMD_*` têm **zero
ponteiros, zero ADR (±16KB) e nenhuma tabela de ponteiros** apontando para eles.

**16.2 — Mas isso NÃO prova que 120P é morto.** As strings de framerate do sensor
`zSensor_FrameRate_*` — inclusive **60 e 59.94, que a câmera comprovadamente
usa** — também têm **zero ponteiros** e sem tabela. Logo essa classe inteira de
nomes ("z…", "MODE_CMD_…") é acessada por **outro mecanismo** (sistema de
propriedades/recursos indexado por ID, ou são símbolos de debug não
dereferenciados em runtime), que a análise de ponteiro/ADR não rastreia.

**16.3 — Conclusão.** **Não foi possível localizar um gate patchável** para o
120P por análise estática de strings: os símbolos de 120P existem, mas não levam
a um dispatcher nem a uma checagem de modelo rastreável. Achar o caminho real
exigiria rastrear o sistema de propriedades/PROP ou o `Omar_SensorVdProc` por
fluxo de controle (sem âncoras de string), um esforço bem maior e de baixa
confiança. A evidência funcional permanece: os modos de scan expostos param em
60F (sem `zPScanMode120F`) e todo o caminho de gravação/menu/S&F em 59.94P.

**Veredito final do eixo framerate:** 120p no C100 II **não é destravável por um
patch identificável** — nem como constante (item 14), nem por um gate localizável
(este item). A maquinaria de 120 no binário é muito provavelmente artefato da
base compartilhada Cinema EOS; e mesmo que houvesse um caminho, a leitura
contínua a 1080p120 no sensor HD CMOS PRO não é comprovável por estática e os
indícios (scan teto 60F, cap 59.94 em tudo que é exposto) vão contra. Recomenda-se
encerrar este eixo.

### 17. PROP/VdProc — mecanismo do framerate confirmado; 120p não tem modo de scan

Caminho profundo pedido: rastrear o sistema PROP e o `Omar_SensorVdProc`. Script:
[`scripts/ExtractVdProc.java`](scripts/ExtractVdProc.java).

**17.1 — VdProc é máquina de estados de VD, não seletor de framerate.**
`SensorVdProc` (`FUN_fc551cfe`, trace em 0x551d28) é o laço de **vertical drive**
do sensor: um `switch` de fases (casos 6–10 = start/expose/read/etc., default =
erro 0x11), chamando rotinas que programam os registradores do sensor. **Não há
literal de framerate nem branch de 120 aqui** — a taxa de leitura vem dos **dados
de timing por modo de scan** (SensorAdj / ROM do sensor), carregados conforme o
modo selecionado. `SensorAdjustProc` (`FUN_fc551ba2`) tem fases 0–0xb no mesmo
estilo.

**17.2 — Outra enum confirma o teto 60.** `FBC_FRAME_RATE_*` (0x26a54b4):
25P/50P/50I/C24/24P/30P/60P/60I — **sem 120P** (há inclusive `UnKnow
FBC_FRAME_RATE:%d` para valores fora). Soma-se a `zPScanMode*` (teto 60F) e à
tabela de formatos (59.94P).

**17.3 — Veredito definitivo do 120p.** A framerate não é um gate booleano: é
determinada por uma **definição de modo de scan** (timing de VD/linha nos dados
de calibração do sensor). Como **não existe um modo de scan 120F** no firmware
(nem nos dados de timing, nem nas enums FBC/zPScanMode/formato), habilitar 120p
não seria inverter uma checagem — seria **criar um modo de operação de sensor
inteiro** (período VD, timing de linha, pipeline VIN) que o firmware não possui,
com suporte de HW improvável e **não comprovável por estática**. As strings
`MODE_CMD_MVCAM_120P`/`zSensor_FrameRate_120` são resíduo da base compartilhada,
sem modo de scan que as concretize.

**Conclusão (encerra o eixo framerate):** 120p (e qualquer taxa >59.94P) no
C100 II **não é destravável por firmware** por nenhum caminho identificado —
constante (§14), gate (§16) ou PROP/VdProc (§17). O teto de 59.94P é imposto
pela ausência de um modo de scan de alta taxa, não por uma trava removível.

### 18. Caminho de RAW (ângulo "Magic Lantern") — existe, mas é one-shot (foto)

Investigação do ângulo estilo-ML: existe um stream de raw Bayer bufferizado e
desviável? Scripts: [`scripts/search_raw.py`](scripts/search_raw.py),
[`scripts/ExtractRaw.java`](scripts/ExtractRaw.java).

**18.1 — Existe sim um caminho de raw Bayer.** Strings/funções:
`SSRAW_RGGB14P` (RGGB 14-bit empacotado), `BAYER_UV`, `raw 14u`,
`DoOneshotCaptureRawData`, `GetImgRawDataAdd`, `AttachImgRawData`,
`GetFactoryRawSizeH/V`, `GetSensorDataAddress`. E um buffer com endereço + H + V:
`FUN_fc5508d8` lê de uma struct em RAM `{Raw Add, Raw H size, Raw V size}`.
Um mecanismo de gravação existe: `RAW Request → RawDataWriteReq → RAW Save Proc
→ RAW Addr 0x%08lX Size 0x%04lX` (`FUN_fc082dbc`). São **os mesmos blocos que o
ML usa** (buffer raw + pega-endereço + grava-no-cartão).

**18.2 — MAS é o caminho de captura de FOTO (one-shot), não vídeo contínuo.**
`FUN_fc082dbc` é uma sequência "TestRec" de **still**: `Capture QScale/QTable`
(JPEG), `GetCurrentStillEvData/YsData`, `Capture Request`, e um `while(true)` que
faz **polling de UMA captura** até terminar — não um loop por-quadro. `DoOneshot`
confirma: captura de quadro único. O caminho DCCD lê `RAW_WIDTH`/`RAW_HEIGHT` de
propriedade.

**18.3 — Por que isso difere do ML em DSLR (o ponto decisivo).** Nas DSLRs o ML
grava RAW de vídeo porque o **LiveView já produz um stream raw CONTÍNUO** a
~24-30 fps (é assim que o vídeo/LiveView funciona); o ML só intercepta esse stream
já contínuo. Na C100 II o stream **contínuo** é o do HD CMOS PRO **já processado**
(debayer + combinação 4→1 para HD) — **não** é raw de alta-res. O raw de resolução
cheia existe **só como foto one-shot**. Ou seja, **não há um stream de raw
contínuo de alta-res para interceptar** — só um raw de um quadro.

**18.4 — Veredito do ângulo RAW.** Os building blocks do ML existem (buffer raw
14-bit, endereço, save), então um "RAW still → DNG" seria concebível (uma FOTO).
Mas RAW de **vídeo** em alta-res esbarra em: (a) não existe modo de leitura
contínua de raw full-res (o contínuo é HD processado); (b) a taxa de dados de raw
full-res 14-bit a 24 fps (centenas de MB/s) excede cartão SD e provavelmente o
barramento acessível — a razão de o C300 II precisar de silício novo + CFast.
Então o ângulo ML de "destravar raw de vídeo" **não é viável** aqui, agora com
evidência (não só arquitetura): o que falta não é um flag, é um **modo de leitura
contínua de raw** que o hardware deste corpo não oferece.

**18.5 — Sub-ângulo RAW still / DNG (investigado).** O raw one-shot existe, mas:
- É uma ferramenta de **FÁBRICA / ajuste (FA)**: `Omar_FaTestRec`, `Marius_FaTestRec`
  ("Fa" = Factory Adjustment), `ExecuteTestRecSequence`, `FA StillRec`,
  `Oneshot WB` (white balance de calibração), `DCCDCRAW`. Serve para mapear pixel
  defeituoso e calibrar o sensor, acionado por comandos de serviço/debug — **não
  por UI de usuário**.
- **Não há escritor de DNG/TIFF** no firmware (nenhuma extensão `.dng/.tif/.raw`);
  o "RAW Save" despeja o raw num **buffer interno (DCCD)** com endereço + H + V
  (`FUN_fc07867e` lê `{addr, H, V}` em runtime), não num arquivo padrão.
- A resolução é a **leitura cheia do sensor** (valores runtime), i.e., o raw
  nativo ~Super35 14-bit — genuinamente atraente como FOTO.
- Existe maquinaria de still ao usuário (`StillRecordable`, `ExecuteStillRec`),
  mas o caminho de arquivo é **JPEG** (`Execute TestRecJPG`, QScale/QTable), não
  raw; e a exposição real disso no C100 II é incerta (possível resíduo compartilhado).

**18.6 — CONFIRMADO: a foto JPG do usuário usa o pipeline HD, não o raw.**
Script: [`scripts/ExtractStill2.java`](scripts/ExtractStill2.java). O handler da
foto do usuário é `FUN_fc0b27ee` (imprime `[ui] *** Still Capture Request ***`).
Ele chama **`FUN_fc0e8e30`**, que é um dos chamadores de **`FUN_fc0e74f2`** — o
**mesmo caminho de pipeline/encode da gravação de vídeo** (itens 11–12). Ou seja,
a foto é um **quadro do pipeline HD 1080 já processado**, codificado como JPEG —
**não** toca o caminho de raw de fábrica (DCCD). Por isso a foto é 1080 (~2 MP):
se viesse da leitura cheia do sensor seria ~8 MP. O `testStillRec` (raw) é só um
**comando de debug** (registrado em `FUN_fc097382` junto de `memmap`, `fread`,
`fatestwrite`…), não a foto do usuário.

Conclusão: **readaptar a função de foto JPG NÃO entrega DNG de alta-res** — a
entrada dela é 1080 processado; não há dado de alta resolução nem Bayer passando
por ela. Reformatar a saída daria um "DNG" de 1080 processado (inútil). A
plumbing de salvar-arquivo-no-cartão dela é reusável, mas o dado de alta-res vem
do caminho DCCD/fábrica, separado.

**Veredito do DNG:** o dado existe e é alcançável (raw 14-bit full-res num buffer
+ GetImgRawDataAdd), mas extrair um DNG exigiria firmware customizado que: aciona
a captura FA, lê o buffer, **escreve o container DNG por conta própria** (o
firmware não tem esse writer) e salva no cartão. É um projeto de desenvolvimento
estilo-ML (do zero, em DryOS), não um flag — e entrega uma **foto**, não vídeo.
Mais plausível que os eixos de vídeo (o raw de um quadro realmente existe no
buffer), porém é engenharia nova + risco de brick, sujeito à regra do projeto.

### 19. Cruzamento C100 Mark II x C300 Mark II (firmware VLB4) — confirma a parede de hardware

Para investigar 4K/4:2:2/120p, cruzamos com o firmware do C300 Mark II (VLB4.FIM,
v1.1.3.1). Scripts: [`scripts/probe_fw.py`](scripts/probe_fw.py),
[`scripts/ExtractC300SF.java`](scripts/ExtractC300SF.java). O firmware do C300 II
e o descriptografado NAO sao versionados (pasta separada, fora do repo).

**19.1 — Mesma cripto.** Magic `VLBX` (vs `VKIX`), mas o mesmo XOR de chave
repetida 0x1040 (teste de periodo = 7,65% de bytes zero vs ~0,4% de ruido).
Descriptografado (confianca 21,8%), base **0xFC000000** (vetor de reset -> 0xfc000028).

**19.2 — Tabelas de formato: tudo que falta na C100 II esta explicito no C300 II.**

| | C100 Mark II (VKI7) | C300 Mark II (VLB4) |
|---|---|---|
| Processador | DIGIC DV 4 (unico) | DIGIC DV 5 (duplo) |
| Resolucao de gravacao | 1920x1080 / 720 | 1920x1080, 2048x1080 (2K), **3840x2160 (4K)** |
| Chroma interno | 4:2:0 | **4:2:2 (YCC422)** |
| Codec | H.264 MP4/AVCHD | **XF-AVC / MXF** (All-I e LongGOP) |
| Saida monitor | HDMI 1080 4:2:2 8-bit | **SDI RGB444 12-bit** + HDMI |
| Midia | SD | SD **+ CFast** |
| S&F / HFR | menu limitado (capta ate 59.94) | **"S&F Frame Rate" + HFR, ate ~120** |

Strings de formato do C300 II sao explicitas, ex.:
`3840x2160 29.97p YCC422/8bit All-I SDCard/CFast`.

**19.3 — Confirmacao ao nivel de codigo (120p no C300 II).** `FUN_fc29886c`
(dump dos parametros de gravacao) lista cada campo com seu maximo: RecMode (max
10), SlowFastRec (max 1), e um campo `puVar1[5]` com **max = 0x78 = 120** (logo
apos SlowFastRec = a taxa S&F). Ou seja, o C300 II tem um **campo de framerate S&F
com teto 120 na propria struct de gravacao** — exposto e usado. A C100 II nao tem
esse campo: capa em 59.94 (menu) e nao tem modo de scan 120 (itens 14, 17).

**19.4 — Veredito do cruzamento.** O C300 II prova que **4K, 4:2:2 interno e 120p
S&F sao capacidades reais, enumeradas e respaldadas por hardware** (DIGIC DV 5
duplo + sensor proprio + banda de CFast). A C100 II nao tem nem as entradas de
tabela nem o hardware. Portanto o cruzamento **confirma, com evidencia lado a
lado, que a diferenca e de hardware/pipeline, nao um flag de software** — nao ha
como portar esses modos para a C100 II so por firmware. Isso valida (agora
empiricamente, com o firmware do modelo superior) os vereditos dos itens 9-18.

**19.5 — Diff aprofundado: a struct de formato do C300 II e tridimensional.**
O resolvedor `FUN_fc26a70a` (C300 II) decodifica a config de gravacao como
campos independentes:
- **Resolucao** (campo +0x14, switch): 0=1920x1080, 1=**4096x2160** (4K DCI),
  2=2048x1080 (2K), 3=**3840x2160** (4K UHD), 4=1280x720.
- **Chroma** (campo +0x18): 4 opcoes (4:2:0 / 4:2:2 / 4:4:4 / RGB).
- **Profundidade** (campo +0x1c): 8 / **10-bit** / **12-bit**.

Ou seja, no C300 II resolucao x chroma x profundidade sao **eixos selecionaveis
independentes** (ate 12 bits). Na C100 II o formato e uma lista plana de modos
1080/720 e o descritor de codec do TRIC_ENC e **constante (`0x0400`, 4:2:0 8-bit)**
- sem campo de chroma nem de depth (itens 9.2, 11). Essa e a diferenca estrutural
exata: o C100 II nao tem a maquinaria de formato multi-dimensional, porque o
pipeline dele (HD CMOS PRO + DIGIC DV 4) so entrega 1080 4:2:0 8-bit. Confirma,
no nivel de struct/codigo, que 4K/4:2:2/10-12bit sao do hardware do C300 II, nao
portaveis por firmware.

### 20. Cruzamento com XF205 (DIGIC DV 4) — REFINA o veredito de 4:2:2

O XF205 usa o **mesmo DIGIC DV 4** da C100 II e grava **MPEG-2 4:2:2 8-bit 50 Mbps**
(codec XF, MXF em CompactFlash). Cruzamento feito com VKC6.FIM (v1.0.5.0).

**20.1 — Cripto segmentada (nota de metodo).** Magic `VKCX`, mesmo XOR 0x1040,
mas a recuperacao global de chave falhou (menos padding-zero: 7,26%). O firmware
tem regioes com menos padding; recuperando a chave de uma regiao bem preenchida
(0x400000-0x800000) e aplicando globalmente, descriptografou (entropia 6,85,
97k strings). A chave e continua; o problema era estatistico, nao de esquema.

**20.2 — Mesma arquitetura de encoder.** O XF205 tem a **mesma struct
`CWR_TRIC_ENC_INIT_PARAM_T`** da C100 II, campo por campo (ConFormat, ConBitRate,
VesProfile, VesLevel, VesEntropyCodingMode, VesColorMatrix, VesVideoFormat...).
Nem a C100 nem o XF205 tem um campo "chroma" isolado: o chroma e definido por
**ConFormat (codec) + VesProfile**. A C100 II tem **os mesmos campos** (ConFormat
0xfc25d12f, VesProfile 0xfc25d29b, etc.), vocabulario de **chroma**, e referencias
a **MXF** (`IsMode MXF`).

**20.3 — Conclusao que CORRIGE a leitura anterior.** O XF205 **prova que o encoder
TRIC_ENC do DIGIC DV 4 — o mesmo chip da C100 II — e capaz de 4:2:2** (via MPEG-2
422). Logo o 4:2:0 da C100 II **NAO e um limite de silicio do encoder**, como os
itens 9/11/18 tendiam a concluir ("suporte de HW incerto"). O encoder suporta.

Isso promove o 4:2:2 interno a **candidato mais plausivel** (depois do bitrate):
- A favor: encoder provadamente faz 422; C100 tem os campos de config + chroma + MXF.
- Incognitas (honestas, ainda abertas): (a) o **feed do VIN/sensor** da C100 entrega
  4:2:2 ao encoder, ou a cadeia HD CMOS PRO ja subamostra para 4:2:0 antes? (b) a
  C100 tem uma config de modo 422 completa e utilizavel (ConFormat+VesProfile+
  container MXF), ou so os modos H.264 420? (c) segmentacao de produto deliberada.
- Continua sendo **projeto de firmware**, nao um flag: montar a config 422 +
  garantir o feed 422 + o container. Mas a objecao "o encoder nao faz" caiu.

**Ajuste aos itens 4:2:2 (9.x, 11.4, 18, escopo):** onde se leu "4:2:2 interno
exige suporte de HW incerto / barreira de hardware", corrija para: **o encoder do
DIGIC DV 4 suporta 4:2:2 (provado pelo XF205); o bloqueio na C100 II e de
firmware/pipeline, nao do encoder.** 4K e >60p permanecem parede de hardware
(itens 11.3, 19); so o 4:2:2 muda de status.

**20.4 — O 4:2:2 do XF205 e MPEG-2, nao H.264.** O builder do VES/TRIC_ENC do
XF205 (`FUN_fc242158`) e quase identico ao da C100 (`FUN_fc25d780`): ConFormat=2,
VesProfile=2 iguais, e tem `VesEntropyCodingMode` (CABAC/CAVLC = H.264). Logo o
VES = encoder **H.264** (420 nos dois; o MP4 do XF205 tambem e 420). O 4:2:2 do
XF205 vem do caminho **MPEG-2 / MXF** (codec XF 50 Mbps), um caminho separado.

**20.5 — A C100 II TEM a mesma maquinaria MPEG-2/MXF 422 (dormente).** As funcoes
de descritor MXF MPEG-2 sao **identicas** nos dois firmwares: `meta_SetMPEG2Video
DescriptorSet_*` com **`ColorSiting`** e **`VerticalSubsampling`** (os campos que
codificam 4:2:2), `ProfileAndLevel`, `PictureEssenceCoding`, "MPEG2 Video
Descriptor Set". A C100 tambem tem `IsMode MXF` (checagem de modo). Ou seja, o
codigo de container/metadado MXF 4:2:2 esta presente na C100, so nao exposto
(residuo da base Cinema EOS, como o 120p do item 16).

**20.6 — O pipeline da C100 carrega 4:2:2.** A saida HDMI da C100 e **1080 4:2:2
8-bit** (item 4) e as strings YCbCr422 estao no caminho de linha/display. Logo o
pipeline **produz 4:2:2 internamente** antes do encoder H.264 subamostrar para
420. O dado 4:2:2 existe na cadeia.

**20.7 — Veredito honesto e final do 4:2:2.** Reunindo tudo: (1) o SoC DIGIC DV 4
tem encoder MPEG-2 422 (XF205); (2) a C100 tem a maquinaria MXF/MPEG-2 422 no
firmware (dormente); (3) o pipeline da C100 carrega 4:2:2 (saida HDMI). Isso faz
do 4:2:2 interno o **unico alvo de video com caminho plausivel** por firmware -
muito diferente de 4K/120p (sem maquinaria nem hardware). POReM, continua
**nao confirmado e seria um projeto grande**, pois falta provar: (a) que o bloco
encoder MPEG-2 do SoC esta **provisionado/ativo** na variante de DIGIC DV 4 da
C100 (pode ter sido fundido/desabilitado - so teste confirma); (b) que o feed
4:2:2 e roteavel para a entrada do encoder MPEG-2; (c) reativar a cadeia de
gravacao MXF inteira (encoder + mode table + container). Veredito: **plausivel,
nao trivial, nao confirmado** - e o melhor candidato de "unlock" de video depois
do bitrate, mas exige teste na camera (risco de brick) para sair do "em tese".

**20.8 — Dormente, sem hook vivo achado (rastreio estatico encerrado).** Procurei
um caminho vivo que ative o MPEG-2/422 na C100 e nao achei:
- O builder principal do encoder (`FUN_fc25d780`) fixa **ConFormat=2** (H.264) -
  o caminho normal de gravacao e H.264 420 (confirma itens 9/12).
- A tabela de modos de gravacao so tem modos H.264 1080/720 (item 9.1).
- O comando de debug `recdp codec` (`FUN_fc09387a`) escreve **valores fixos**
  (0x804c, 0x8000) numa struct - nao e um seletor geral de codec/chroma.
- As funcoes de descritor MXF MPEG-2 (`meta_SetMPEG2VideoDescriptorSet_*`) estao
  presentes mas nao foram achadas sendo chamadas por um caminho de gravacao vivo.

Conclusao: o MPEG-2/MXF 422 na C100 e **codigo dormente** (presente, nao exposto),
nao um modo escondido atras de um flag. Ativar 4:2:2 exigiria: criar a config
(ConFormat=MPEG-2 + entrada de mode table + container MXF) E confirmar por teste
que o encoder MPEG-2 do SoC esta provisionado e aceita o feed 4:2:2. A analise
estatica chega ate aqui; o resto so com teste controlado na camera (brick-risk).
Resumo do eixo 4:2:2: **mais plausivel que 4K/120p (maquinaria + dado 4:2:2
existem), mas e um projeto de firmware do zero + teste, nao um destravamento.**

### 21. Integridade do update: checksum (keyless), NAO assinatura — e testes reais

Investigacao do processo de atualizacao (para avaliar instalar mods). Firmware do
XF205/C300 fora do repo; aqui so os achados da C100 II e os scripts.

**21.1 — Teste real na camera (dados empiricos, nao so estatica).**
- `.FIM` com bitrate alterado (versao NAO mudada) -> camera diz **"Firmware already
  up to date"** (gate de versao bloqueia mesma versao; mas o arquivo foi LIDO ok).
- `.FIM` com **versao subida** (1.0.5.1->1.0.5.2, 1 byte, corpo 100% oficial) ->
  camera **aceita e inicia a instalacao**, mas **da erro durante o flash**.
- Em ambos os casos a **camera continua 100% funcional** -> o updater **verifica
  integridade e aborta com seguranca (NAO brica)**.

**21.2 — O mecanismo e um CHECKSUM ADITIVO, nao assinatura.** `FUN_fc14a950`:
soma de palavras de 32 bits (`for i: sum += word[i]`). A verificacao `FUN_fc14a96c`
checa `stored == ~sum` (complemento) e imprime `VICP -> DUKE Signature CheckSum Err
data %08x calc %08x` (compara guardado vs calculado = checksum, nao RSA). **Nao foi
achada nenhuma assinatura criptografica.** Keyless -> **reproduzivel/recalculavel.**

**21.3 — Estrutura do `.FIM` (parcial).** Header em texto claro `VKIX` + versao
(`01 00 05 01 00 00 00 00`, lida direto do offset 7) + campo de 16 bytes (prov.
checksum/hash do header). Corpo XOR 0x1040. O parser do update (`FUN_fc1721ba`) e
**multi-componente**: processa **M3, VIC e R4** (sub-firmwares, cada um com
Address + Size + checksum proprio) e envolve o coprocessador **VICP** (`SYS
UPDATE_M3/VIC/R4 Address[0x%x] Size[%d]`).

**21.4 — Veredito e o que falta.** A barreira critica ("e assinatura?") esta
**respondida: NAO** - e so checksum keyless, logo firmware modificado **pode**
ser tornado instalavel recalculando os checksums. POReM, o `.FIM` tem **multiplos
checksums em camadas** (por componente + header), e reproduzir TODOS corretamente
exige mapear a planta completa do container multi-componente. O checksum de header
que bloqueou o `stock_v152` ainda **nao foi localizado com precisao**. Produzir um
`.FIM` que instale de fato e um **projeto de RE continuado** (varios passos +
ciclos de teste de flash, que falham com seguranca). Scripts: `patch_bitrate.py`,
`reencrypt.py`, `ExtractVerify.java`, `ExtractChecksum.java`, `ExtractFimParser.java`.

**21.5 — Tentativa de cracking do checksum de header (sem sucesso rapido).**
Rastreio: as checagens pre-flight `FUN_fc0d806a`/`FUN_fc0d7f78` sao de ESTADO da
camera (REC/PB/IDLE), nao integridade; a verificacao real esta no estagio
VICP/bootloader (multi-processador), dificil de ligar por xref. Empirico: o header
e `VKIX` + versao + **campo de 16 bytes de alta entropia** (c397b4ed1c713b58...),
que NAO bate com MD5 nem com checksum aditivo das faixas obvias (corpo, arquivo
todo, com/sem footer). O footer termina com estrutura `0000 8601 0400 0300 0000
0001 f4ac6b80` (contadores + provavel checksum final), tambem sem match simples.
Conclusao pratica: a validacao do `.FIM` e **em camadas e opaca** (prov. hash
sobre faixa especifica + checksums por componente + verificacao no VICP). Crackear
tudo para gerar um `.FIM` instalavel e um **esforco grande e incerto** (muitas
horas de RE especializada + cripto-analise do formato + ciclos de teste). O marco
"nao e assinatura, e keyless" permanece valido; o caminho ate um firmware
instalavel esta aberto mas e longo.

## Nota de escopo: 4K e 4:2:2 (viabilidade)

Pergunta adicional do dono do projeto: o sensor é Super35 ~4K mas a câmera
faz downscale e grava 1080 8-bit 4:2:0; seria possível entregar 4K e/ou
4:2:2 8-bit (ou melhor)?

Distinção importante entre dois tipos de "destravamento":
- **Destravar algo que o hardware já faz mas está gated por software**
  (ex.: bitrate/format por slot, item 8) — plausível via firmware.
- **Adicionar uma capacidade que o silício não provê** — não é destravável
  por firmware.

Avaliação — **agora CONFIRMADA pela tabela de modos decompilada (ver item 9)**:
- **4K gravado/saída: inviável por firmware.** O C100 II é um pipeline de 1080
  (DIGIC DV 4 único); a Canon separou a linha — o 4K ficou no C300 Mark II, com
  arquitetura nova (DIGIC DV 5 duplo, mídia CFast). A tabela de modos (item 9.1)
  não tem nenhuma geometria acima de 1920×1080. Não é flag, é hardware/codec.
- **4:2:2 interno: inexistente como modo.** A saída HDMI já é 1080 4:2:2 8-bit,
  mas o encoder de arquivo é 4:2:0: todos os modos de gravação compartilham o
  mesmo descritor de codec (`0x0400…`, item 9.2) — não há um modo 4:2:2 escondido
  para destravar. O 4:2:2 vive só no caminho de saída HDMI/display (item 9.3).
- **Caminho de maior qualidade que já existe hoje:** gravar o 1080 4:2:2
  8-bit da saída HDMI em um gravador externo.

Conclusão de escopo: o único espaço de mod por firmware é **bitrate** dentro do
envelope 1080 4:2:0 (item 9.2); 4K e 4:2:2 interno não são destraváveis.

## Regras do projeto

- **Nenhum código é testado na câmera física sem aprovação explícita,
  etapa por etapa.** Risco real de brick (inutilizar a câmera).
- O firmware original (`VKI7.FIM`), o firmware descriptografado e
  qualquer chave derivada **não são publicados nem distribuídos** — só
  ferramentas e descobertas documentadas vão para o repositório público/
  privado.
