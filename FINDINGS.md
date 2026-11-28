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

## Próximos passos

1. Carregar `firmware/VKI7_decrypted.bin` no Ghidra com arquitetura ARM,
   modo Thumb/Thumb-2.
2. Mapear a tabela de vetores de interrupção e identificar o entry point
   real.
3. Localizar funções/strings relacionadas a: codec de vídeo, controle de
   bitrate, formato de gravação, saída HDMI, controle do slot SD
   secundário, e qualquer checagem de modelo/licença que diferencie
   recursos entre câmeras da mesma geração DIGIC DV (C100 vs. C200 vs.
   C300, que compartilham arquitetura mas têm recursos diferentes
   liberados).
4. Documentar achados incrementalmente neste arquivo.

## Regras do projeto

- **Nenhum código é testado na câmera física sem aprovação explícita,
  etapa por etapa.** Risco real de brick (inutilizar a câmera).
- O firmware original (`VKI7.FIM`), o firmware descriptografado e
  qualquer chave derivada **não são publicados nem distribuídos** — só
  ferramentas e descobertas documentadas vão para o repositório público/
  privado.
