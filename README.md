# c100-firmware-research

Pesquisa pessoal de engenharia reversa do firmware da Canon EOS C100 Mark II
(Cinema EOS, DIGIC DV 4, DryOS), com o objetivo de entender seu
funcionamento e avaliar a viabilidade de habilitar recursos de software já
presentes no hardware.

É uma câmera de minha propriedade. Este não é um projeto de distribuição de
firmware modificado — apenas documentação de pesquisa e ferramentas de
análise.

**O firmware oficial da Canon, qualquer versão descriptografada dele, e
qualquer chave de criptografia extraída NÃO são incluídos neste
repositório** (ver `.gitignore`). Para reproduzir os resultados, baixe o
firmware oficial da Canon você mesmo e rode os scripts em `scripts/`.

Veja [`FINDINGS.md`](FINDINGS.md) para o histórico completo de achados.

## Estrutura

- `firmware/` — local para o firmware baixado e arquivos derivados (git-ignorado)
- `scripts/` — ferramentas de análise
- `docs/` — notas adicionais
- `FINDINGS.md` — changelog de descobertas técnicas

## Status atual

Esquema de criptografia identificado e quebrado (XOR com chave repetida de
4160 bytes, mesmo esquema usado em camcorders Canon DIGIC DV II/III
anteriores). Próxima etapa: análise com Ghidra (ARM/Thumb-2).
