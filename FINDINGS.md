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

## Status: investigação inicial da criptografia — CONCLUÍDA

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

## Próximos passos

1. **Resolver o endereço-base de carregamento de forma confiável** —
   precisa de Ghidra (auto-análise completa) ou de um script que
   rastreie pares MOVW/MOVT, já que a tentativa simples por ponteiro
   solto não encontrou nada.
2. Com o endereço-base resolvido, encontrar os xrefs reais das strings
   `RECORDER_RECSLOT_*` listadas acima — isso leva à função que lê/
   escreve o campo `bitrate` de cada slot.
3. A partir dessa função, mapear: de onde vem o valor do bitrate (é
   fixo/hardcoded? vem de uma tabela indexada por modelo de câmera?
   existe alguma checagem que distingue C100 II de C200/C300 na mesma
   geração DIGIC DV?).
4. Investigar a função por trás de `GetHdmiOutputFormat`/
   `HdmiConnectStatus` para confirmar de fato quais formatos a saída
   HDMI entrega (questão em aberto desde o início do projeto).
5. Documentar achados incrementalmente neste arquivo.

**Nota prática:** a etapa 1 em diante é bem mais rápida com Ghidra rodando
localmente (auto-análise resolve xrefs e MOVW/MOVT automaticamente em
minutos). Vale priorizar continuar isso numa sessão do Claude Code no seu
computador, com Ghidra instalado, usando este mesmo repositório clonado.

## Regras do projeto

- **Nenhum código é testado na câmera física sem aprovação explícita,
  etapa por etapa.** Risco real de brick (inutilizar a câmera).
- O firmware original (`VKI7.FIM`), o firmware descriptografado e
  qualquer chave derivada **não são publicados nem distribuídos** — só
  ferramentas e descobertas documentadas vão para o repositório público/
  privado.
