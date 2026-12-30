# ArmorL

Hardening customizado para Ubuntu, com base no CIS, em um script só. Ele mostra como a máquina está, diz o que pode quebrar, aplica o que você escolher e desfaz se algo der errado.

> [!WARNING]
> **Em homologação.** O ArmorL ainda está em testes, e o uso em produção não foi validado. Rode primeiro em uma máquina de teste, com snapshot.

## Impacto, não gravidade

Cada controle tem um nível de **impacto**: o risco de quebrar algo ao aplicar. Comece pelo baixo e suba um nível por vez.

| Impacto | No comando | Controles | O que esperar |
|---|---|---|---|
| Baixo | `low` | 163 | Ninguém nota |
| Médio | `medium` | 47 | Alguém pode reclamar de um hábito que mudou |
| Alto | `high` | 50 | Pode parar um serviço ou um acesso antigo |
| Crítico | `critical` | 5 | Pode cortar a rede ou o acesso à máquina |

São 265 controles para o **Ubuntu 26.04 LTS**, de estação de trabalho. Em 33 deles o script só aponta ou pede conferência, e quem resolve é você.

## Como usar

Baixe o [`ArmorL.sh`](ArmorL.sh) e rode:

```bash
sudo bash ArmorL.sh
```

Ele abre um menu. Você escolhe a ação, o nível e, na hora de aplicar, marca os controles com as setas e o espaço. A ordem que recomendo:

1. **Check**: mede a adesão à baseline e salva o backup da máquina como ela está. É a garantia de que dá para voltar.
2. **Analyze**: mostra o valor de hoje e o novo de cada controle, procura quem usa o que vai mudar e sugere o que deixar de fora. Não muda nada.
3. **Apply**: aplica o que você escolheu. Reinicie e use a máquina por alguns dias.
4. **Restore**: volta a máquina para o Check. Teste a volta antes de precisar dela.

O Apply não cria backup, ele usa o do Check. Se você esquecer o Check, ele salva um antes de mudar qualquer coisa e avisa.

Antes de aplicar, crie um ponto de restauração, com snapshot ou Timeshift. O script lembra você disso. Em acesso por SSH, mantenha uma segunda sessão aberta.

### Um nível por vez

O Restore volta para um Check e desfaz tudo o que foi aplicado depois dele. Para poder desfazer só o último nível, rode um Check antes de cada um:

```
Check → Apply baixo → reinicia → Check → Apply médio → reinicia → Check
```

Assim, se o médio der problema, o Restore tira só o médio e o baixo continua. Sem o Check do meio, os dois saem juntos.

## Para automatizar

Depois que você marca os controles no menu, o script mostra a mesma escolha em um comando só, pronto para o Ansible, o ManageEngine ou o cron:

```bash
sudo bash ArmorL.sh --action apply --level low,medium --exclude 2.2.4 --silent
```

Com `--silent` ele não pergunta nada, responde uma linha de JSON e termina com `0` (certo), `1` (algum controle falhou) ou `2` (falta requisito ou a opção está errada). Usar `--silent` ou `--yes` vale como aceite do aviso de responsabilidade. Nível crítico e `--full` pedem também `--accept-risk`.

`bash ArmorL.sh --help` explica todas as opções.

## O que ele gera

Tudo fica em `/var/backups/armor`, com uma cópia em `/tmp/hardening`, que some no reboot:

- **Um relatório em Excel por dia**, com a máquina e a data no nome: `MAQUINA-30-12-2026.xlsx`. Cada execução entra no mesmo arquivo, com a hora, o que foi feito e como a adesão mudou, por exemplo: "7,1% → 28,6%".
- **O backup** de cada Check, em uma pasta com a data e a hora.
- **O `execution.log`**, em formato syslog (RFC 5424). Cada erro traz um código, o motivo e o que fazer.

O Excel usa o `python3`, que já vem no Ubuntu. Sem ele, o relatório sai em CSV. As mensagens saem em português ou inglês, conforme o sistema.

Relatórios e logs têm nome de máquina e contas. Não publique.

## O que não volta com o Restore

- **Atualização de pacote** feita junto com um controle. O pacote instalado sai, mas o que foi atualizado fica na versão nova.
- **Senhas trocadas** por causa da política nova.

Até agora, o ArmorL foi testado de ponta a ponta em uma cópia descartável do Ubuntu 26.04, não em uma máquina em uso.

## Responsabilidade

Aplicar estes controles sem os devidos testes é por conta e risco de quem executa. Os autores e colaboradores não se responsabilizam por nenhum problema causado pela aplicação, como falha, parada de serviço, perda de acesso ou perda de dados.

O CIS é a base, não o espelho: valores, impacto e textos foram ajustados aqui. Este projeto é independente, sem certificação nem apoio do CIS. O número dos controles serve para você comparar com o seu scanner.

## Contribuir

Faça um fork e abra um pull request, ou conte em uma issue o que quebrou na sua máquina. Só não anexe relatório nem log: eles mostram nomes, contas e falhas do ambiente.

Usa Windows? Veja o [ArmorW](https://github.com/boliveiras/ArmorW).

## Licença

MIT: use, copie, mude e distribua, inclusive em projeto comercial, mantendo o aviso abaixo.

<details>
<summary>Texto da licença</summary>

MIT License

Copyright (c) 2026 Bruno Santos

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

</details>
