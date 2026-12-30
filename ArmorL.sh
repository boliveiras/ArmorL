#!/usr/bin/env bash
#
# ArmorL: hardening customizado para Ubuntu, com base no CIS, por nível de impacto, com backup e volta.
#         Customized Ubuntu hardening, based on CIS, by impact level, with backup and rollback.
# -----------------------------------------------------------------------------
# EM HOMOLOGAÇÃO: este script ainda está em testes. O uso em produção não foi validado.
#
# Sem opções, abre o modo interativo: você escolhe a ação, o nível e, ao aplicar, quais controles.
# Com opções, roda direto e sai. As mensagens saem em português ou inglês, conforme o sistema.
#
# Impacto é o risco de quebrar algo ao aplicar, não a gravidade da falha. Comece pelo baixo, use a
# máquina por alguns dias e só então suba um nível.
#
# A ordem é Check, Analyze, Apply e, se precisar, Restore:
#   Check    mede a adesão e salva o backup da máquina como está.
#   Analyze  mostra o que mudaria e o que pode quebrar. Não muda nada.
#   Apply    aplica. Não cria backup: usa o do Check. Se não houver um, salva antes de mudar.
#   Restore  volta a máquina para o Check escolhido.
#
# Para aplicar em camadas (baixo, depois médio), rode um Check antes de cada nível, já com a máquina reiniciada.
# Sem ele, o Restore desfaz os dois níveis juntos.
#
# Tudo fica em dois lugares:
#   /tmp/hardening      fácil de achar
#   /var/backups/armor  a cópia que sobrevive ao reboot (o /tmp do Ubuntu 26.04 fica na memória e some)
# O relatório é um Excel por dia, <máquina>-DD-MM-AAAA.xlsx, que cresce a cada execução: hora, o que foi feito e
# como a adesão mudou. O motivo de cada erro fica em execution.log (RFC 5424).
#
# AVISO: aplicar estes controles sem os devidos testes é por conta e risco de quem executa. Os autores e
# colaboradores não se responsabilizam por nenhum problema causado pela aplicação.
#
# ENGLISH: UNDER TESTING, not validated for production use yet. Run it without options for the interactive mode,
# or use --action check, analyze, apply or restore, in this order. Check measures compliance and saves the backup,
# Analyze shows what would change and what may break, Apply changes the machine, and Restore goes back to a Check.
# To be able to undo a single level, run Check before applying each one. Impact is the risk of breaking something
# when a control is applied. There is one Excel report per day, <machine>-DD-MM-YYYY.xlsx, and execution.log keeps
# the reason of each error. Applying these controls without proper testing is at the sole risk of whoever runs them;
# the authors and contributors are not liable for any problem.
#
# SPDX-License-Identifier: MIT
# Segurança: tier 1 (script local, só root). Rede, banco e autenticação: N/A, o script não usa.
# Saída: 0 certo, 1 algum controle falhou, 2 falta requisito ou parâmetro inválido.
# -----------------------------------------------------------------------------

set -Eeuo pipefail

# Português no sistema em português, inglês em qualquer outro; --language escolhe na mão. C e POSIX não dizem
# nada sobre quem lê: aí vale o que está em /etc/default/locale.
idioma_do_sistema() {
    local v
    for v in "${LC_ALL:-}" "${LC_MESSAGES:-}" "${LANG:-}" "$(sed -nE 's/^\s*LANG="?([^"]*)"?.*/\1/p' /etc/default/locale 2>/dev/null | tail -n1)"; do
        case "$v" in "" | C | C.* | POSIX) ;; pt*) echo pt-BR; return 0 ;; *) echo en-US; return 0 ;; esac
    done
    echo en-US
}
IDIOMA=auto; pedido=""
for a in "$@"; do [[ "$pedido" != --language ]] || IDIOMA="$a"; pedido="$a"; done
IDIOMA_PEDIDO="${IDIOMA,,}"
case "$IDIOMA_PEDIDO" in pt-br) IDIOMA=pt-BR ;; en-us) IDIOMA=en-US ;; auto) IDIOMA="$(idioma_do_sistema)" ;; *) IDIOMA_RUIM="$IDIOMA"; IDIOMA="$(idioma_do_sistema)" ;; esac
unset a pedido
# As duas versões de cada mensagem ficam lado a lado: "${PT:+em português}${EN:+in English}". Só uma aparece.
PT=1; EN=""; [[ "$IDIOMA" == pt-BR ]] || { PT=""; EN=1; }
readonly PT EN IDIOMA IDIOMA_PEDIDO IDIOMA_RUIM="${IDIOMA_RUIM:-}"

export LC_ALL=C
umask 022

readonly VERSAO="0.14.0"
ARQUIVO="$(readlink -f -- "${BASH_SOURCE[0]:-$0}" || true)"; readonly ARQUIVO
readonly RAIZ_TMP="/tmp/hardening"
readonly RAIZ_FIXA="/var/backups/armor"
readonly NIVEIS=(baixo medio alto critico)
# Por dentro o nível é em português; nas opções e nos comandos prontos, em inglês
declare -rA NIVEL_INGLES=([baixo]=low [medio]=medium [alto]=high [critico]=critical)
# Situação, resultado e parecer são comparados em português no código inteiro; a tradução é só ao mostrar
declare -A NOMES=([baixo]=low [medio]=medium [alto]=high [critico]=critical [todos]=all [RESUMO]=SUMMARY
    ["Resumo"]="Summary" ["Execuções"]="Runs" ["Mudanças"]="Changes" ["Análise"]="Analysis" ["Controles"]="Controls"
    ["Aplicado"]="Applied" ["Restaurado"]="Restored" ["Já conforme"]="Already compliant" ["Não aplicado"]="Not applied" ["Falhou"]="Failed"
    ["Não se aplica"]="Not applicable" ["Conferir à mão"]="Check manually" ["Corrigir à mão"]="Fix manually"
    ["Uso observado"]="Usage found" ["Confirmar antes"]="Confirm first" ["Não verificado"]="Not checked" ["Nenhum sinal"]="No sign of use"
    ["Sem verificação automática"]="No automatic check" ["Sem risco conhecido"]="No known risk" ["deve quebrar"]="likely to break" ["confirme antes"]="confirm first")
[[ -n "$EN" ]] || for nome in "${!NOMES[@]}"; do NOMES[$nome]="$nome"; done
readonly NOMES
unset nome
readonly SYSCTL_ARMOR="/etc/sysctl.d/99-zz-armor.conf"
readonly SSHD_ARMOR="/etc/ssh/sshd_config.d/00-armor.conf"
readonly JOURNALD_ARMOR="/etc/systemd/journald.conf.d/60-armor.conf"
readonly SUDO_ARMOR="/etc/sudoers.d/zz-armor"
readonly COREDUMP_ARMOR="/etc/systemd/coredump.conf.d/60-armor.conf"

ACAO="menu"; SO_NIVEIS=""; SO_IDS=""; FORA=""; BACKUP=""; ASSUME_SIM=0; FORCAR_ROTEAMENTO=0
FULL=0; ACEITO_RISCO=0; DIAS=7
INTERATIVO=0; SILENCIOSO=0; CANCELADO=0; INTERROMPIDO=0
INICIO=""                  # segundo em que a ação começou; vazio quando não há ação em curso
LOGS=(); LOG_FALHOU=0      # execution.log abertos nesta execução
ULTIMO_ERRO=""             # código do último erro, para o fim da execução
TRABALHO=""                # pasta temporária desta execução, apagada na saída
SISTEMA=""                 # nome e versão do sistema
HORA=""; DIA=""            # quando a ação começou, para o relatório do dia
ESCOLHIDO=""; DE_FORA=""   # o que foi pedido, como aparece no relatório, e os pendentes deixados de fora
NO_HISTORICO=""            # 1 quando esta execução já está guardada para o relatório
FOTO=""; FOTO_NOVA=0       # a foto do Check em uso, e se foi esta execução que a tirou
EVOLUIU=""                 # 1 quando esta execução mudou algo e há um antes e um depois para comparar
TERMINAL=""                # ajustes do terminal guardados enquanto a lista com setas está aberta
APONTADOS=""               # no modo interativo, arquivo com o que a última análise apontou
readonly AVISO_PADRAO="Acesso restrito a pessoas autorizadas. O uso pode ser monitorado e registrado."
AVISO="$AVISO_PADRAO"
readonly RESPONSABILIDADE=(
    "${PT:+EM HOMOLOGAÇÃO: este script ainda está em testes, e o uso em produção não foi validado.}${EN:+UNDER TESTING: this script is still being validated and is not approved for production use.}"
    "${PT:+AVISO: aplicar estes controles sem os devidos testes é por conta e risco de quem executa.}${EN:+WARNING: applying these controls without proper testing is at the sole risk of whoever runs them.}"
    "${PT:+Teste antes em uma máquina de homologação e tenha um backup completo ou snapshot.}${EN:+Test on a staging machine first and keep a full backup or a snapshot.}"
    "${PT:+Os autores e colaboradores do ArmorL não se responsabilizam por nenhum problema causado pela aplicação,}${EN:+The ArmorL authors and contributors are not liable for any problem caused by applying them,}"
    "${PT:+como falha, parada de serviço, perda de acesso ou perda de dados.}${EN:+such as failures, stopped services, loss of access or loss of data.}")
readonly BASELINE="Ubuntu 26.04 LTS"

DETALHE=""                 # cada verificação explica aqui o que encontrou
BK_TMP=""; BK_FIXO=""      # onde esta aplicação anota o que vai mudar
declare -A VISTO=()        # o que já foi guardado nesta execução
declare -a IDS=() TODOS=() MENSAGENS=()
declare -A NIVEL=() TIPO=() ARGS=() TITULO=() MOTIVO=() SITUACAO=() ACHADO=()
declare -A SECAO=() JUSTIFICATIVA=() ANTES=() ACHADO_ANTES=() FEITO=()
declare -A PARECER=() EVIDENCIA=() SEM_LER=() LIMITES=() # o que o Analyze achou
declare -A SAIDA=([mudou]=false [reiniciar]=false [aplicados]=0 [falhas]=0 [pendentes]=null [corrigir_a_mao]=null [adesao_antes]=null [adesao]=null [proximo_nivel]="" [backup]="" [relatorio]="" [excluir]="" [confirmar]="")

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    C_0=$'\033[0m'; C_AZUL=$'\033[34m'; C_VERDE=$'\033[32m'; C_AMAR=$'\033[33m'; C_VERM=$'\033[31m'; C_FRACO=$'\033[2m'
else
    C_0=""; C_AZUL=""; C_VERDE=""; C_AMAR=""; C_VERM=""; C_FRACO=""
fi
# As mensagens têm um canal só delas (4): enquanto um controle é aplicado, a saída de erro é guardada para
# explicar o que falhou, e o que é para quem está olhando continua indo para a tela.
exec 4>&2
log_info() { printf '%s[INFO]%s %s\n' "$C_AZUL" "$C_0" "$*" >&4; }
log_ok()   { printf '%s[ OK ]%s %s\n' "$C_VERDE" "$C_0" "$*" >&4; }
log_warn() { printf '%s[%s]%s %s\n' "$C_AMAR" "${PT:+AVISO}${EN:+WARNING}" "$C_0" "$*" >&4; }

cor_nivel() { case "$1" in baixo) printf '%s' "$C_VERDE";; medio) printf '%s' "$C_AMAR";; *) printf '%s' "$C_VERM";; esac; }
tem() { command -v "$1" >/dev/null 2>&1; }

mostra_aviso() { printf '\n'; printf "  $C_AMAR%s$C_0\n" "${RESPONSABILIDADE[@]}"; }

# --- execution.log ---
# Uma linha por acontecimento, no formato do syslog (RFC 5424), que qualquer SIEM lê:
#   <PRI>1 DATA MÁQUINA ArmorL PID EVENTO [armor@32473 campo="valor" ...] texto
# 32473 é o número que o RFC 5612 reserva para exemplos. Se a sua empresa tem um no IANA, troque aqui.
texto_log() { # texto_log <texto>: define LIMPO. Quebra de linha no meio do valor viraria um registro falso
    LIMPO="${1//[[:cntrl:]]/ }"
    ((${#LIMPO} <= 1000)) || LIMPO="$(iconv -cf UTF-8 -t UTF-8 <<<"${LIMPO:0:1000}" || true)..."
}
registro() { # registro <EVENTO> <erro|aviso|marco|info> <texto> [<campo> <valor>]...
    ((${#LOGS[@]})) || return 0
    local evento="$1" pri=134 texto dados="mode=\"$ACAO\"" f quando LIMPO
    case "$2" in erro) pri=131 ;; aviso) pri=132 ;; marco) pri=133 ;; esac
    texto_log "$3"; texto="$LIMPO"; shift 3
    while (($#)); do
        texto_log "$2"; LIMPO="${LIMPO//\\/\\\\}"; LIMPO="${LIMPO//\"/\\\"}"; LIMPO="${LIMPO//]/\\]}"
        dados+=" $1=\"$LIMPO\""; shift 2
    done
    # O date do Ubuntu 26.04 ignora o 3 de %3N e devolve nove casas; o RFC aceita até seis
    quando="$(date +%FT%T.%N%:z)"; [[ ! "$quando" =~ ^(.*\.[0-9]{3})[0-9]*(.*)$ ]] || quando="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
    printf -v texto '<%d>1 %s %s ArmorL %d %s [armor@32473 %s] %s' "$pri" "$quando" "$HOSTNAME" "$$" "$evento" "$dados" "$texto"
    for f in "${LOGS[@]}"; do
        { printf '%s\n' "$texto" >>"$f"; } 2>/dev/null && continue
        # Falha ao registrar não pode parar uma aplicação no meio: avisa uma vez e segue
        ((LOG_FALHOU)) || log_warn "${PT:+Não consegui escrever em $f. A execução segue, mas o registro ficará incompleto.}${EN:+Could not write to $f. The run goes on, but the log will be incomplete.}"
        LOG_FALHOU=1
    done
}
log_confiavel() { [[ -f "$1" && ! -L "$1" && "$(stat -c '%u %h' -- "$1")" == "0 1" ]]; } # do root e sem outro nome no disco
abre_log() { # as pastas já são só do root: um atalho ou arquivo alheio com este nome é de antes disso
    local f outro
    LOGS=()
    for f in "$RAIZ_FIXA/execution.log" "$RAIZ_TMP/execution.log"; do
        if [[ -e "$f" || -L "$f" ]] && ! log_confiavel "$f"; then
            outro="${f%.log}-recusado-$(date +%Y%m%d-%H%M%S).log"
            mv -- "$f" "$outro" || return 1
            log_warn "${PT:+O $f não foi criado pelo root. Guardei como $outro e comecei outro.}${EN:+$f was not created by root. It was kept as $outro and a new one was started.}"
        fi
        [[ -e "$f" ]] || install -m 600 /dev/null "$f" || return 1
        LOGS+=("$f")
    done
}

# --- erros ---
# Todo erro sai com um código fixo, o motivo e o que fazer: na tela, no execution.log e no JSON do --silent.
# O código não muda com o idioma: serve para busca e para alerta no SIEM.
falha() { # falha <EVENTO> <título> <CÓDIGO> <motivo> <o que fazer> <detalhe> [<campo> <valor>]...
    local evento="$1" codigo="$3" motivo="$4" solucao="$5" detalhe="${6:0:600}" texto
    texto="${2:+$2: }$motivo${detalhe:+ ($detalhe)}"
    ULTIMO_ERRO="$codigo"
    MENSAGENS+=("$codigo: $texto $solucao")
    printf '%s[%s]%s %s: %s\n       %s %s\n' "$C_VERM" "${PT:+ERRO}${EN:+ERROR}" "$C_0" "$codigo" "$texto" "${PT:+O que fazer:}${EN:+What to do:}" "$solucao" >&4
    shift 6
    registro "$evento" erro "$texto" result failure error "$codigo" reason "$motivo" fix "$solucao" where "${ONDE_ERRO:-${FUNCNAME[1]}:${BASH_LINENO[0]}}" detail "$detalhe" "$@"
}
# Dentro da aplicação de um controle: diz por que não deu, e quem chamou transforma em erro. Vai pela saída de
# erro porque parte dos controles roda no fim de um pipe, onde uma variável se perderia.
nega() { printf '@%s\t%s\t%s\n' "$1" "$2" "$3" >&2; } # nega <CÓDIGO> <motivo> <o que fazer>

explica() { # explica <saída de erro>: define CODIGO, PORQUE, SOLUCAO e DETALHE_ERRO a partir do que o sistema respondeu
    local linha; linha="$(grep -m1 '^@[A-Z_]*'$'\t' <<<"$1" || true)"
    DETALHE_ERRO="$(grep -v '^@[A-Z_]*'$'\t' <<<"$1" | grep -v '^\s*$' | tail -n3 | paste -sd' ' || true)"
    if [[ -n "$linha" ]]; then IFS=$'\t' read -r CODIGO PORQUE SOLUCAO <<<"${linha#@}"; return 0; fi
    case "$DETALHE_ERRO" in
        *"No space left"* | *"not have enough free space"*) CODIGO=DISK_FULL; PORQUE="${PT:+O disco está cheio.}${EN:+The disk is full.}"
            SOLUCAO="${PT:+Libere espaço e rode de novo.}${EN:+Free up space and run it again.}" ;;
        *"Read-only file system"*) CODIGO=READ_ONLY; PORQUE="${PT:+O sistema de arquivos está só para leitura.}${EN:+The file system is read-only.}"
            SOLUCAO="${PT:+Veja no dmesg se há erro no disco. Em contêiner ou sistema imutável, este controle tem de entrar na imagem.}${EN:+Check dmesg for disk errors. In a container or an immutable system, this control has to go into the image.}" ;;
        *"ot permitted"* | *"ermission denied"*) CODIGO=ACCESS_DENIED; PORQUE="${PT:+O sistema negou o acesso, mesmo ao root.}${EN:+The system denied access, even to root.}"
            SOLUCAO="${PT:+Veja se o arquivo está travado (lsattr mostra um i), se é um contêiner ou se um antivírus protege o item.}${EN:+Check whether the file is locked (lsattr shows an i), whether this is a container, or whether an antivirus protects the item.}" ;;
        *"ould not get lock"* | *"dpkg was interrupted"* | *"held by process"*) CODIGO=APT_BUSY; PORQUE="${PT:+Outra instalação está usando o apt, ou parou no meio.}${EN:+Another installation is using apt, or stopped halfway.}"
            SOLUCAO="${PT:+Espere a atualização terminar. Se nada estiver rodando, use sudo dpkg --configure -a e rode de novo.}${EN:+Wait for the update to finish. If nothing is running, use sudo dpkg --configure -a and run it again.}" ;;
        *"ailed to fetch"* | *"emporary failure resolving"* | *"nable to locate package"* | *"no installation candidate"*) CODIGO=APT_NO_PACKAGE; PORQUE="${PT:+O pacote não pôde ser baixado.}${EN:+The package could not be downloaded.}"
            SOLUCAO="${PT:+Confira a rede e os repositórios com sudo apt update e rode de novo.}${EN:+Check the network and the repositories with sudo apt update and run it again.}" ;;
        *"command not found"* | *"No such file"*) CODIGO=NOT_FOUND; PORQUE="${PT:+Um item esperado não existe nesta máquina.}${EN:+An expected item does not exist on this machine.}"
            SOLUCAO="${PT:+Veja no detalhe qual é o item. Se o recurso não é usado aqui, deixe o controle de fora com --exclude.}${EN:+See which item it is in the detail. If the feature is not used here, leave the control out with --exclude.}" ;;
        *) CODIGO=APPLY_FAILED; PORQUE="${PT:+O sistema não aceitou a mudança.}${EN:+The system did not accept the change.}"
            SOLUCAO="${PT:+Veja o detalhe e rode de novo só este controle, com --control. Se repetir, abra uma issue no projeto, sem o nome da máquina.}${EN:+See the detail and run only this control again, with --control. If it repeats, open an issue in the project, without the machine name.}" ;;
    esac
}
ao_falhar() { # ao_falhar <linha> <comando>: erro que ninguém tratou
    local ONDE_ERRO="${FUNCNAME[1]:-main}:$1"
    falha ERROR "" UNEXPECTED "${PT:+Erro que o ArmorL não esperava.}${EN:+An error ArmorL did not expect.}" \
        "${PT:+Rode de novo. Se repetir, abra uma issue no projeto com esta linha do execution.log, sem o nome da máquina.}${EN:+Run it again. If it repeats, open an issue in the project with this execution.log line, without the machine name.}" "$2"
}
trap 'ao_falhar "$LINENO" "$BASH_COMMAND"' ERR
recusa() { # recusa <CÓDIGO> <motivo> <o que fazer>: vem antes de o ArmorL preparar as pastas; só fica registrada se o arquivo já existir
    local r ONDE_ERRO="${FUNCNAME[1]}:${BASH_LINENO[0]}"
    if ((EUID == 0 && ${#LOGS[@]} == 0)); then
        for r in "$RAIZ_FIXA" "$RAIZ_TMP"; do
            if [[ -d "$r" && ! -L "$r" && "$(stat -c %u "$r")" == 0 ]] && log_confiavel "$r/execution.log"; then LOGS+=("$r/execution.log"); fi
        done
    fi
    falha REFUSED "" "$1" "$2" "$3" "" user "${SUDO_USER:-root}"
}
param_ruim() { recusa BAD_PARAMETER "$1" "${PT:+Rode com --help para ver as opções.}${EN:+Run it with --help to see the options.}"; exit 2; }

devolve_terminal() { [[ -z "$TERMINAL" ]] || stty "$TERMINAL" || true; TERMINAL=""; }
vigia_sinais() { # sem isto, Ctrl+C ou janela fechada no meio terminaria no registro como sucesso
    trap 'INTERROMPIDO=1; exit 130' INT; trap 'INTERROMPIDO=1; exit 143' TERM; trap 'INTERROMPIDO=1; exit 129' HUP
}
ao_sair() { # ao_sair <código>: fecha o registro e, com --silent, escreve o JSON
    local r=failure texto="${PT:+com falha}${EN:+with failures}" codigo="$1" aplicados="${SAIDA[aplicados]}" falhas="${SAIDA[falhas]}" erro="$ULTIMO_ERRO"
    devolve_terminal # Ctrl+C no meio da lista
    # Mudou a máquina e parou antes de guardar: o Excel fica para a próxima execução, que agora a pessoa quer sair logo
    [[ -z "$INICIO" || "${SAIDA[mudou]}" == false || -n "$NO_HISTORICO" ]] || guarda_execucao 1 2>/dev/null || true
    [[ -z "$TRABALHO" ]] || rm -rf -- "$TRABALHO"
    if [[ -n "$INICIO" ]]; then
        if ((INTERROMPIDO)); then
            r=interrupted; texto="${PT:+interrompido, nada foi alterado}${EN:+interrupted, nothing was changed}"; erro=""
            [[ "${SAIDA[mudou]}" == false ]] || { aplicados=""; falhas=""; texto="${PT:+interrompido no meio das mudanças. Rode o Check e, se precisar, restaure o backup}${EN:+interrupted in the middle of the changes. Run Check and, if needed, restore the backup}"; }
        elif ((CANCELADO)); then r=cancelled; texto="${PT:+cancelado, nada foi alterado}${EN:+cancelled, nothing was changed}"; codigo=0; erro=""
        elif ((codigo == 0)); then r=success; texto="${PT:+sem falha}${EN:+no failures}"; erro=""
        elif ((codigo == 2)); then r=refused; texto="${PT:+recusado, nada foi alterado}${EN:+refused, nothing was changed}"; fi
        registro END "$([[ "$codigo" == 0 ]] && echo marco || echo erro)" "${PT:+Fim}${EN:+End}: $ACAO, $texto" result "$r" code "$codigo" changed "${SAIDA[mudou]}" error "$erro" \
            applied "$aplicados" failed "$falhas" adherence_before "${SAIDA[adesao_antes]/null/}" adherence "${SAIDA[adesao]/null/}" \
            backup "${SAIDA[backup]}" report "${SAIDA[relatorio]}" seconds "$((SECONDS - INICIO))"
        INICIO=""
    fi
    ((!SILENCIOSO)) || saida_json "$1" >&3
}

# Com --silent só esta linha de JSON sai, no fim. Os nomes e os valores de resultado não mudam com o idioma.
json_texto() { # texto entre aspas, ou null quando vazio
    [[ -n "$1" ]] || { printf 'null'; return 0; }
    local x="${1//\\/\\\\}"; x="${x//\"/\\\"}"; x="${x//[[:cntrl:]]/ }"
    printf '"%s"' "$x"
}
saida_json() { # saida_json <código>
    local r=falha m lista="" k
    case "$1" in 0) r=ok ;; 2) r=requisito ;; esac
    for m in "${MENSAGENS[@]:0:20}"; do lista+="${lista:+,}$(json_texto "$m")"; done
    printf '{"armor":"%s","maquina":%s,"perfil":"ubuntu","acao":%s' "$VERSAO" "$(json_texto "$HOSTNAME")" "$(json_texto "$ACAO")"
    for k in mudou reiniciar aplicados falhas pendentes corrigir_a_mao adesao_antes adesao; do printf ',"%s":%s' "$k" "${SAIDA[$k]}"; done
    for k in proximo_nivel backup relatorio excluir confirmar; do printf ',"%s":%s' "$k" "$(json_texto "${SAIDA[$k]}")"; done
    printf ',"codigo":%d,"resultado":"%s","mensagens":[%s]}\n' "$1" "$r" "$lista"
}
silencia() {
    ASSUME_SIM=1; SILENCIOSO=1
    exec 3>&1 >/dev/null 2>&1 </dev/null 4>/dev/null
}

usage() {
    if [[ -n "$PT" ]]; then
        cat <<EOF
ArmorL $VERSAO: hardening customizado para Ubuntu, com base no CIS, com backup e volta.
Em homologação: uso em produção ainda não validado.

Uso: sudo bash ArmorL.sh [opções]
Sem opções, abre o modo interativo. Com elas, roda direto e sai.

  --action AÇÃO         menu (padrão, o modo interativo) ou, nesta ordem:
                        check    mede a adesão e salva o backup da máquina como está
                        analyze  mostra o que mudaria e o que pode quebrar, e sugere
                                 o que pôr em --exclude; não muda nada
                        apply    aplica; não cria backup, usa o do check (sem um,
                                 salva antes de mudar)
                        restore  volta a máquina para o check escolhido
                        Para aplicar em camadas (baixo, depois médio), rode um check
                        antes de cada nível, já com a máquina reiniciada. Sem ele, o
                        restore desfaz os dois níveis juntos.
  --days N              dias de log que o analyze olha (padrão: 7)
  --level LISTA         low (baixo), medium (médio), high (alto), critical (crítico)
  --control LISTA       só estes, pelo número (ex.: 3.3.1.1,3.3.1.2)
  --exclude LISTA       não aplica estes
  --full                todos os níveis de uma vez, inclusive o crítico (IMPACTO MUITO GRANDE)
  --backup DATA-HORA    para qual backup voltar: o nome da pasta (ex.: 20261228-213000),
                        ou "latest", o check anterior ao último apply
  --banner TEXTO        frase exibida antes do login
  --force-routing       desliga o encaminhamento de pacotes mesmo com Docker ou libvirt
  --language IDIOMA     auto (padrão: o do sistema), pt-BR ou en-US
  --yes                 não pergunta nada; ao usar, você aceita o aviso do fim desta ajuda;
                        com controle crítico, exige também --accept-risk
  --accept-risk         declara que você leu o aviso de risco do nível crítico e do --full
  --silent              para ManageEngine, Ansible e afins: igual a --yes, e escreve
                        só uma linha de JSON no fim
  -h, --help            esta ajuda

Exemplos:
EOF
    else
        cat <<EOF
ArmorL $VERSAO: customized Ubuntu hardening, based on CIS, with backup and rollback.
Under testing: not validated for production use yet.

Usage: sudo bash ArmorL.sh [options]
Without options it opens the interactive mode. With them, it runs straight through and exits.

  --action ACTION       menu (default, the interactive mode) or, in this order:
                        check    measures compliance and saves the backup of the machine
                        analyze  shows what would change and what may break, and suggests
                                 what to put in --exclude; changes nothing
                        apply    applies; creates no backup, uses the one from check
                                 (without one, saves it before changing anything)
                        restore  brings the machine back to the check you choose
                        To apply in layers (low, then medium), run a check before each
                        level, with the machine already restarted. Without it, restore
                        undoes both levels together.
  --days N              days of logs analyze looks at (default: 7)
  --level LIST          low, medium, high, critical
  --control LIST        only these, by number (e.g. 3.3.1.1,3.3.1.2)
  --exclude LIST        do not apply these
  --full                every level at once, including critical (VERY LARGE IMPACT)
  --backup DATE-TIME    which backup to go back to: the folder name (e.g. 20261228-213000),
                        or "latest", the check before the last apply
  --banner TEXT         sentence shown before login
  --force-routing       turns packet forwarding off even with Docker or libvirt
  --language LANGUAGE   auto (default: the one of the system), pt-BR or en-US
  --yes                 asks nothing; by using it you accept the disclaimer at the end of this help;
                        with a critical control, it also requires --accept-risk
  --accept-risk         states that you read the risk warning of the critical level and of --full
  --silent              for ManageEngine, Ansible and the like: same as --yes, and writes
                        a single JSON line at the end
  -h, --help            this help

Examples:
EOF
    fi
    cat <<EOF
  sudo bash ArmorL.sh
  sudo bash ArmorL.sh --action check
  sudo bash ArmorL.sh --action analyze --level low,medium
  sudo bash ArmorL.sh --action apply --level low --exclude 2.2.4
  sudo bash ArmorL.sh --action apply --level low --silent
  sudo bash ArmorL.sh --action apply --full --accept-risk --silent
  sudo bash ArmorL.sh --action restore --backup latest

${PT:+Backup, relatório do dia (Excel) e registro (syslog, RFC 5424):}${EN:+Backup, report of the day (Excel) and log (syslog, RFC 5424):} $RAIZ_FIXA, $RAIZ_TMP

$(printf '%s\n' "${RESPONSABILIDADE[@]}")
EOF
}

parse_args() {
    local precisa
    [[ -z "$IDIOMA_RUIM" ]] || param_ruim "${PT:+Idioma inválido: $IDIOMA_RUIM. Use auto, pt-BR ou en-US.}${EN:+Invalid language: $IDIOMA_RUIM. Use auto, pt-BR or en-US.}"
    while (($#)); do
        precisa=1
        case "$1" in
            --yes) ASSUME_SIM=1; precisa=0 ;;
            --silent) precisa=0 ;; # já tratado no começo do main
            --full) FULL=1; precisa=0 ;;
            --accept-risk) ACEITO_RISCO=1; precisa=0 ;;
            --force-routing) FORCAR_ROTEAMENTO=1; precisa=0 ;;
            -h | --help) usage || true; exit 0 ;;
            --action | --level | --control | --exclude | --backup | --banner | --days | --language)
                (($# >= 2)) || param_ruim "${PT:+Falta o valor de $1.}${EN:+$1 needs a value.}" ;;
            *) param_ruim "${PT:+Não entendi esta parte do comando: $1. Em lista, não ponha espaço depois da vírgula.}${EN:+This part of the command was not understood: $1. In a list, do not put a space after the comma.}" ;;
        esac
        case "$1" in
            --action) ACAO="${2,,}" ;;
            --level) SO_NIVEIS="${2,,}" ;;
            --control) SO_IDS="$2" ;;
            --exclude) FORA="$2" ;;
            --backup) BACKUP="$2" ;;
            --banner) AVISO="$2" ;;
            --days) DIAS="$2" ;;
        esac
        shift $((1 + precisa))
    done
    case "$ACAO" in menu | check | analyze | apply | restore) ;; *) param_ruim "${PT:+Ação inválida: $ACAO. Use check, analyze, apply ou restore.}${EN:+Invalid action: $ACAO. Use check, analyze, apply or restore.}" ;; esac
    [[ "$DIAS" =~ ^[1-9][0-9]{0,2}$ ]] || param_ruim "${PT:+Use --days com um número de 1 a 999.}${EN:+Use --days with a number from 1 to 999.}"
    local n pedido internos=""
    for pedido in ${SO_NIVEIS//,/ }; do
        for n in "${NIVEIS[@]}"; do [[ "${NIVEL_INGLES[$n]}" != "$pedido" ]] || { internos+="${internos:+,}$n"; continue 2; }; done
        param_ruim "${PT:+Nível inválido: $pedido. Use low, medium, high ou critical.}${EN:+Invalid level: $pedido. Use low, medium, high or critical.}"
    done
    SO_NIVEIS="$internos"
    if ((FULL)) && [[ -n "$SO_NIVEIS$SO_IDS" ]]; then param_ruim "${PT:+Use --full sozinho, sem --level nem --control. Para tirar algum item, use --exclude.}${EN:+Use --full alone, without --level or --control. To leave an item out, use --exclude.}"; fi
    if ((!ASSUME_SIM)) && [[ "$ACAO" == menu && ("$FULL" == 1 || -n "$SO_NIVEIS$SO_IDS$BACKUP") ]]; then param_ruim "${PT:+Diga também a ação, com --action. Para escolher na tela, rode sem opções.}${EN:+Say the action too, with --action. To choose on the screen, run it without options.}"; fi
    if ((ASSUME_SIM)) && [[ "$ACAO" == menu ]]; then param_ruim "${PT:+Sem perguntas não há modo interativo: diga a ação com --action.}${EN:+Without questions there is no interactive mode: say the action with --action.}"; fi
    if [[ "$ACAO" == apply && -z "$SO_NIVEIS$SO_IDS" ]] && ((!FULL)); then param_ruim "${PT:+Diga o que aplicar com --level, --control ou --full.}${EN:+Say what to apply with --level, --control or --full.}"; fi
}

# =============================================================================
# Requisitos: só fala do que falta, com a solução. Com tudo certo, não escreve nada
# =============================================================================
checa_requisitos() {
    local c id_like livre falta=() f codigo item como
    precisa() { falta+=("$1"$'\t'"$2"$'\t'"$3"); } # precisa <CÓDIGO> <o que falta> <como resolver>
    ((EUID == 0)) || precisa NOT_ROOT "${PT:+O ArmorL não está rodando como root.}${EN:+ArmorL is not running as root.}" "${PT:+Rode com sudo: sudo bash $0}${EN:+Run it with sudo: sudo bash $0}"
    ((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 404)) || precisa BASH_VERSION "${PT:+O bash daqui é o $BASH_VERSION, e o ArmorL precisa do 4.4 ou mais novo.}${EN:+This is bash $BASH_VERSION, and ArmorL needs 4.4 or newer.}" "${PT:+Atualize com sudo apt install bash.}${EN:+Update it with sudo apt install bash.}"
    id_like="$(. /etc/os-release 2>/dev/null; printf '%s %s' "${ID:-}" "${ID_LIKE:-}")"
    [[ " $id_like " == *" ubuntu "* || " $id_like " == *" debian "* ]] || precisa UNSUPPORTED_SYSTEM "${PT:+Não há controles para este sistema: $SISTEMA.}${EN:+There are no controls for this system: $SISTEMA.}" "${PT:+O ArmorL foi feito para o Ubuntu 26.04. Outros sistemas da família Debian rodam por sua conta: rode antes o Analyze.}${EN:+ArmorL was made for Ubuntu 26.04. Other Debian-family systems run at your own risk: run Analyze first.}"
    for c in apt-get:apt dpkg-query:dpkg systemctl:systemd systemd-analyze:systemd sysctl:procps findmnt:util-linux modprobe:kmod stat:coreutils find:findutils awk:mawk sed:sed tac:coreutils tee:coreutils tar:tar sha256sum:coreutils runuser:util-linux getent:libc-bin chage:passwd; do
        tem "${c%:*}" || precisa PROGRAM_MISSING "${PT:+O comando ${c%:*} não existe aqui.}${EN:+The ${c%:*} command does not exist here.}" "${PT:+Instale com sudo apt install ${c#*:}.}${EN:+Install it with sudo apt install ${c#*:}.}"
    done
    [[ -d /run/systemd/system ]] || precisa NO_SYSTEMD "${PT:+O systemd não está em execução.}${EN:+systemd is not running.}" "${PT:+Em contêiner sem systemd os serviços não podem ser configurados. Aplique na máquina que hospeda o contêiner, ou na imagem.}${EN:+In a container without systemd the services cannot be configured. Apply it on the host machine, or in the image.}"
    for c in /tmp /var/backups; do
        livre="$(df -Pk "$c" 2>/dev/null | awk 'NR==2 {print $4}')" || livre=0
        ((${livre:-0} >= 51200)) || precisa LOW_DISK "${PT:+Faltam 50 MB livres em $c para o backup.}${EN:+50 MB of free space are needed in $c for the backup.}" "${PT:+Libere espaço em $c.}${EN:+Free up space in $c.}"
    done
    if ((${#falta[@]})); then
        printf '\n%s%s%s\n' "$C_AMAR" "${PT:+Falta isto para o ArmorL funcionar. Nada foi alterado.}${EN:+This is missing for ArmorL to work. Nothing was changed.}" "$C_0"
        for f in "${falta[@]}"; do IFS=$'\t' read -r codigo item como <<<"$f"; recusa "$codigo" "$item" "$como"; done
        return 1
    fi
    [[ "$SISTEMA" == *"26.04"* ]] || log_warn "${PT:+Os controles são do Ubuntu 26.04, e este é $SISTEMA. Rode antes o Analyze e compare com o seu scanner.}${EN:+The controls are for Ubuntu 26.04, and this is $SISTEMA. Run Analyze first and compare with your scanner.}"
    if tem systemd-detect-virt && c="$(systemd-detect-virt --container 2>/dev/null)"; then
        log_warn "${PT:+Ambiente $c: kernel, módulos e montagens podem não aceitar mudança.}${EN:+$c environment: kernel, modules and mounts may not accept changes.}"
    fi
}

# O backup do ArmorL desfaz o que o ArmorL mudou; a cópia do sistema serve para quando nem ele sobe direito.
mostra_ponto() {
    local ferramenta=image v=""
    ! tem systemd-detect-virt || v="$(systemd-detect-virt 2>/dev/null || true)"
    printf '\n%s%s%s\n' "$C_AZUL" "${PT:+Recomendado antes de aplicar: um ponto de restauração do sistema}${EN:+Recommended before applying: a system restore point}" "$C_0"
    if tem timeshift; then
        ferramenta=timeshift
        printf '%s\n    %s\n' "  ${PT:+O Timeshift está instalado. Em outra janela:}${EN:+Timeshift is installed. In another window:}" "sudo timeshift --create --comments \"${PT:+Antes do ArmorL}${EN:+Before ArmorL}\""
    elif [[ -n "$v" && "$v" != none ]]; then
        ferramenta="$v"
        echo "  ${PT:+Esta máquina é virtual ($v). Tire um snapshot dela.}${EN:+This is a virtual machine ($v). Take a snapshot of it.}"
    else
        echo "  ${PT:+O Ubuntu não cria um sozinho. Faça uma imagem do disco, ou instale o Timeshift:}${EN:+Ubuntu does not create one by itself. Make a disk image, or install Timeshift:}"
        printf '    %s\n' "sudo apt install timeshift && sudo timeshift --create --comments \"${PT:+Antes do ArmorL}${EN:+Before ArmorL}\""
    fi
    echo "  ${PT:+O backup do ArmorL desfaz o que ele muda. O ponto é a segunda saída, se o sistema não subir direito.}${EN:+The ArmorL backup undoes what ArmorL changes. The restore point is the second way out, if the system does not start properly.}"
    registro RESTORE_POINT info "${PT:+Recomendação de ponto de restauração mostrada}${EN:+Restore point recommendation shown}" tool "$ferramenta"
}
# =============================================================================
# Backup
# =============================================================================
# /tmp aceita escrita de qualquer um. Se a pasta já existir e não for do root,
# alguém pode tê-la criado de propósito: melhor parar.
prepara_raiz() { # prepara_raiz <pasta>
    if [[ -L "$1" ]] || { [[ -e "$1" ]] && [[ "$(stat -c %u "$1")" != 0 || ! -d "$1" ]]; }; then
        recusa FOLDER_NOT_TRUSTED "${PT:+A pasta $1 já existe e não é do root.}${EN:+The folder $1 already exists and does not belong to root.}" "${PT:+Alguém pode tê-la criado de propósito. Veja o que há nela, remova e rode de novo.}${EN:+Someone may have created it on purpose. See what is in it, remove it and run again.}"
        return 1
    fi
    [[ -d "$1" ]] || mkdir -m 700 -- "$1" || { recusa FOLDER_NOT_CREATED "${PT:+Não consegui criar a pasta $1.}${EN:+Could not create the folder $1.}" "${PT:+Veja se o disco tem espaço e aceita gravação.}${EN:+Check whether the disk has space and accepts writes.}"; return 1; }
    chmod 700 -- "$1"
}

# --- foto: o backup que o Check salva ---
# Cada foto é uma pasta com a data e a hora: a situação de todos os controles e uma cópia da /etc. O Apply não cria
# backup: a cada mudança, anota antes na foto mais nova o que vai mudar (apply-<data-hora>/manifesto.tsv, com os
# arquivos de antes ao lado). O Restore desfaz essas anotações, e só elas: o que outra pessoa mudou fica.
# Até a 0.13 cada aplicação tinha a própria pasta, com o manifesto direto nela, e elas continuam valendo.
data_do_carimbo() { # 20261230-091000 vira 30/12/2026 09:10
    local a="${1:0:4}" m="${1:4:2}" d="${1:6:2}" h="${1:9:2}:${1:11:2}"
    printf '%s' "${PT:+$d/$m/$a $h}${EN:+$a-$m-$d $h}"
}
novo_carimbo() { # novo_carimbo <começo do caminho, dentro das duas pastas>: define CARIMBO. Dois nomes iguais no mesmo segundo apagariam um backup
    while :; do
        CARIMBO="$(date +%Y%m%d-%H%M%S)"
        [[ -e "$RAIZ_FIXA/$1$CARIMBO" || -e "$RAIZ_TMP/$1$CARIMBO" ]] || return 0
        sleep 0.2
    done
}
lista_fotos() { # da mais nova para a mais antiga; vale a cópia fixa e, na falta dela, a do /tmp
    local r d
    for r in "$RAIZ_FIXA" "$RAIZ_TMP"; do
        for d in "$r"/*/; do
            d="${d%/}"
            if [[ "${d##*/}" =~ ^[0-9]{8}-[0-9]{6}$ && ! -L "$d" && (-f "$d/foto.tsv" || -f "$d/manifesto.tsv") && "$(stat -c '%u' "$d")" == 0 ]]; then printf '%s\n' "${d##*/}"; fi
        done
    done | sort -ru
    return 0
}
pasta_foto() { local r; for r in "$RAIZ_FIXA" "$RAIZ_TMP"; do [[ ! -f "$r/$1/foto.tsv" && ! -f "$r/$1/manifesto.tsv" ]] || { printf '%s' "$r/$1"; return 0; }; done; }
aplicacoes_de() { # aplicacoes_de <foto>: as que ainda valem, da mais nova para a mais antiga
    local p d; p="$(pasta_foto "$1")"
    if [[ ! -f "$p/foto.tsv" ]]; then [[ -e "$p/restaurado" ]] || printf '%s\n' "$1"; return 0; fi
    for d in "$p"/apply-*/; do
        d="${d%/}"
        [[ ! "${d##*/}" =~ ^apply-[0-9]{8}-[0-9]{6}$ || -e "$d/restaurado" ]] || printf '%s\n' "$1/${d##*/}"
    done | sort -r
}
pasta_aplicacao() { # pasta_aplicacao <aplicação>: a cópia que dá para ler, ou nada. Queda de energia pode cortar uma delas
    local r
    for r in "$RAIZ_FIXA" "$RAIZ_TMP"; do
        [[ -f "$r/$1/manifesto.tsv" ]] || continue
        [[ "$(head -n1 -- "$r/$1/manifesto.tsv" | tr -d '\0')" != '#armor '*$'\t'*$'\t'* ]] || { printf '%s' "$r/$1"; return 0; }
    done
}
foto_atual() { # define FOTO, a que o próximo Apply pode usar, ou vazio
    # Só a mais nova serve, e só se for desta máquina: assim a ordem das pastas é sempre a ordem do que foi feito
    local f p maquina=""
    FOTO=""
    while IFS= read -r f; do
        p="$(pasta_foto "$f")"
        [[ ! -e "$p/superada" && ! (-f "$p/manifesto.tsv" && -e "$p/restaurado") ]] || continue
        [[ -f "$p/foto.tsv" ]] || return 0
        IFS=$'\t' read -r _ maquina _ <"$p/foto.tsv" || true
        [[ "$maquina" != "$HOSTNAME" ]] || FOTO="$f"
        return 0
    done < <(lista_fotos)
}
espelha() { # espelha <foto>: repõe a cópia que falta. A do /tmp some no reboot
    local r de; de="$(pasta_foto "$1")"
    for r in "$RAIZ_FIXA" "$RAIZ_TMP"; do
        [[ -f "$r/$1/foto.tsv" ]] || { rm -rf -- "${r:?}/$1" && cp -a -- "$de" "$r/"; } || return 1
    done
}
tira_foto() { # tira_foto <1 quando quem tira é o Apply>: define FOTO e FOTO_NOVA. Se nada mudou, continua valendo a última
    local id r p antiga="" assinatura valores="$TRABALHO/valores.tsv" etc="$TRABALHO/etc.tar.gz"
    FOTO_NOVA=0
    for id in "${TODOS[@]}"; do printf '%s\t%s\t%s\n' "$id" "${SITUACAO[$id]}" "${ACHADO[$id]//[$'\n\t']/ }"; done >"$valores" || return 1
    # O código 1 do tar é arquivo que mudou durante a leitura: a cópia continua boa
    assinatura="$({ cat -- "$valores"; tar -C / --sort=name --mtime=@0 -cf - etc 2>/dev/null || (($? == 1)); } | sha256sum)" || return 1
    foto_atual
    if [[ -n "$FOTO" && -z "$(aplicacoes_de "$FOTO")" ]]; then
        p="$(pasta_foto "$FOTO")"
        IFS=$'\t' read -r _ _ _ _ antiga <"$p/foto.tsv" || true
        [[ "$antiga" != "${assinatura%% *}" ]] || { espelha "$FOTO"; return; }
    fi
    tar -C / -czpf "$etc" etc 2>/dev/null || (($? == 1)) || return 1
    adesao todos SITUACAO
    novo_carimbo ""; FOTO="$CARIMBO"
    for r in "$RAIZ_FIXA" "$RAIZ_TMP"; do
        # O foto.tsv vai por último: pasta sem ele é foto que não terminou, e ninguém a usa
        if ! { mkdir -m 700 -- "$r/$FOTO" && install -m 600 -- "$valores" "$etc" "$r/$FOTO/" &&
            printf '#foto %s\t%s\t%s\t%s\t%s\n' "$VERSAO" "$HOSTNAME" "$AD_PCT" "$1" "${assinatura%% *}" >"$r/$FOTO/foto.tsv"; }; then
            rm -rf -- "${RAIZ_FIXA:?}/$FOTO" "${RAIZ_TMP:?}/$FOTO"; return 1
        fi
    done
    FOTO_NOVA=1
    registro BACKUP info "${PT:+Foto da máquina salva em $RAIZ_FIXA/$FOTO e $RAIZ_TMP/$FOTO}${EN:+Snapshot of the machine saved to $RAIZ_FIXA/$FOTO and $RAIZ_TMP/$FOTO}" result success backup "$FOTO"
}
abre_aplicacao() { # abre_aplicacao <níveis> <quantos controles>: prepara, na foto atual, onde o Apply anota o que vai mudar
    foto_atual; FOTO_NOVA=0
    if [[ -n "$FOTO" ]]; then espelha "$FOTO" || return 1; else tira_foto 1 || return 1; fi
    novo_carimbo "$FOTO/apply-"
    BK_TMP="$RAIZ_TMP/$FOTO/apply-$CARIMBO"; BK_FIXO="$RAIZ_FIXA/$FOTO/apply-$CARIMBO"
    if ! { mkdir -m 700 -- "$BK_TMP" "$BK_FIXO" && printf '#armor %s\t%s\t%s\t%s\n' "$VERSAO" "$HOSTNAME" "$1" "$2" | tee "$BK_TMP/manifesto.tsv" >"$BK_FIXO/manifesto.tsv"; }; then
        rm -rf -- "$BK_TMP" "$BK_FIXO"; return 1
    fi
    VISTO=()
}
nome_aplicacao() { # "Low de 30/12/2026 10:02 (163 controles)"
    local p n niveis="" lista="" quantos="" quando
    quando="$(data_do_carimbo "${1##*apply-}")"; p="$(pasta_aplicacao "$1")"
    [[ -n "$p" ]] || { printf '%s' "${PT:+aplicação de $quando, que não consigo ler}${EN:+run of $quando, which cannot be read}"; return 0; }
    IFS=$'\t' read -r _ _ lista quantos <"$p/manifesto.tsv" || true
    for n in ${lista//,/ }; do n="${NIVEL_INGLES[$n]:-$n}"; niveis+="${niveis:+, }${n^}"; done
    [[ -z "$quantos" ]] || quantos=" ($(conta "$quantos" "${PT:+controle}${EN:+control}" "${PT:+controles}${EN:+controls}"))"
    printf '%s' "$niveis ${PT:+de}${EN:+of} $quando$quantos"
}
nome_foto() { # "Check de 30/12/2026 09:10, adesão 61,0%"
    local p quando pct="" automatica=0
    quando="$(data_do_carimbo "$1")"; p="$(pasta_foto "$1")"
    [[ -f "$p/foto.tsv" ]] || { printf '%s' "${PT:+Backup de $quando, de uma versão anterior}${EN:+Backup of $quando, from an earlier version}"; return 0; }
    IFS=$'\t' read -r _ _ pct automatica _ <"$p/foto.tsv" || true
    pct="${pct/null/}"; pct="${pct:+, ${PT:+adesão ${pct/./,}}${EN:+compliance $pct}%}"
    if [[ "$automatica" == 1 ]]; then printf '%s' "${PT:+Foto tirada pelo Apply de $quando$pct}${EN:+Snapshot taken by Apply on $quando$pct}"
    else printf '%s' "${PT:+Check de $quando$pct}${EN:+Check of $quando$pct}"; fi
}
mostra_volta() { # para onde o Restore volta depois da aplicação que vem aí: quem aplica em camadas precisa saber antes
    local a abertas
    foto_atual; echo
    if [[ -z "$FOTO" ]]; then log_warn "${PT:+Você ainda não rodou o Check. Antes de mudar, tiro a foto da máquina e salvo o backup.}${EN:+You have not run Check yet. Before any change, the snapshot of the machine is taken and the backup is saved.}"; return 0; fi
    mapfile -t abertas < <(aplicacoes_de "$FOTO")
    if ((${#abertas[@]} == 0)); then echo "${PT:+Se precisar desfazer, o Restore volta para:}${EN:+If you need to undo, Restore goes back to:} $(nome_foto "$FOTO")."; return 0; fi
    log_warn "${PT:+O Restore volta para:}${EN:+Restore goes back to:} $(nome_foto "$FOTO")."
    echo "${PT:+E desfaz junto o que já foi aplicado depois dele:}${EN:+And it also undoes what was already applied after it:}"
    for a in "${abertas[@]}"; do echo "  $(nome_aplicacao "$a")"; done
    echo "${PT:+Para poder desfazer só esta camada, cancele, rode o Check e aplique de novo.}${EN:+To be able to undo only this layer, cancel, run Check and apply again.}"
}

registra() { # registra <tipo> <campos...>; o primeiro estado visto é o que vale
    local chave="$1:$2" linha
    [[ -z "${VISTO[$chave]:-}" ]] || return 0
    # Campo vazio vira "-": o read junta tabulações seguidas e trocaria as colunas
    local campo; linha=""
    for campo in "$@"; do linha+="${campo:--}"$'\t'; done
    printf '%s\n' "${linha%$'\t'}" | tee -a "$BK_TMP/manifesto.tsv" >>"$BK_FIXO/manifesto.tsv" || return 1
    VISTO[$chave]=1
}

guarda_arquivo() { # copia o arquivo para o backup antes de alguém mexer nele
    # Consulta o manifesto em disco, não só a memória: quem é chamado no fim de um pipe
    # roda em subshell, e o que ele anota em VISTO se perde.
    local d
    [[ -z "${VISTO[f:$1]:-}" ]] || return 0
    if awk -F'\t' -v p="$1" '($1=="arquivo" || $1=="ausente") && $2==p {a=1} END {exit !a}' "$BK_FIXO/manifesto.tsv"; then return 0; fi
    if [[ -e "$1" || -L "$1" ]]; then
        for d in "$BK_TMP" "$BK_FIXO"; do
            mkdir -p -- "$d/arquivos$(dirname -- "$1")" && cp -a -- "$1" "$d/arquivos$1" || return 1
        done
        registra arquivo "$1" || return 1
    else
        registra ausente "$1" || return 1
    fi
    VISTO[f:$1]=1
}

cria_pasta() { # cria_pasta <pasta> [modo]
    local p="$1" falta=()
    while [[ ! -d "$p" ]]; do falta=("$p" "${falta[@]}"); p="$(dirname -- "$p")"; done
    for p in "${falta[@]}"; do registra pasta "$p" && mkdir -m "${2:-755}" -- "$p" || return 1; done
}

escreve() { # escreve <arquivo> [modo]  (conteúdo pela entrada padrão)
    local novo
    cria_pasta "$(dirname -- "$1")" && guarda_arquivo "$1" || return 1
    novo="$(mktemp -- "$1.XXXXXX")" || return 1
    cat >"$novo"
    if [[ -f "$1" && ! -L "$1" ]]; then chmod --reference="$1" -- "$novo"; chown --reference="$1" -- "$novo"; else chmod "${2:-644}" -- "$novo"; fi
    mv -f -- "$novo" "$1"
}

edita() { # edita <arquivo> <expressões do sed...>
    local f="$1"; shift
    guarda_arquivo "$f" && sed -i --follow-symlinks -E "$@" -- "$f"
}

acrescenta() { # acrescenta <arquivo> <linha> [cabeçalho se o arquivo for novo]
    if [[ -s "$1" ]]; then
        grep -qxF -- "$2" "$1" && return 0
        { cat -- "$1"; [[ -z "$(tail -c1 -- "$1")" ]] || echo; printf '%s\n' "$2"; } | escreve "$1"
    else
        printf '%s\n' "# armor" ${3:+"$3"} "$2" | escreve "$1"
    fi
}

ajusta_modo() { # ajusta_modo <arquivo> <modo máximo> <dono> <grupos aceitos>
    local m u g novo
    read -r m u g < <(stat -Lc '%a %U %G' -- "$1")
    registra modo "$1" "$m" "$u" "$g" || return 1
    [[ "$u" == "$3" && ",$4," == *",$g,"* ]] || chown -- "$3:$([[ ",$4," == *",$g,"* ]] && echo "$g" || echo "${4%%,*}")" "$1"
    printf -v novo '%o' $((8#$m & 8#$2))
    chmod -- "$novo" "$1"
}
modo_bom() { # modo_bom <arquivo> <modo máximo> <dono> <grupos aceitos>
    local m u g
    read -r m u g < <(stat -Lc '%a %U %G' -- "$1")
    (((8#$m & ~8#$2 & 8#7777) == 0)) && [[ "$u" == "$3" && ",$4," == *",$g,"* ]] && return 0
    DETALHE+="${PT:+$1 está $m $u:$g; }${EN:+$1 is $m $u:$g; }"
    return 1
}

# =============================================================================
# Verificar (v_*) e aplicar (a_*), um par por tipo do catálogo
# v_*: 0 conforme, 1 pendente, 2 não se aplica, 3 o script não sabe conferir
# =============================================================================
v_manual() { return 3; }

# --- módulos do kernel ---
v_modulo() {
    local nome="${1//-/_}" conf
    [[ -n "$(find /lib/modules -name "${1//_/[-_]}.ko*" -print -quit 2>/dev/null)" ]] || { DETALHE="${PT:+módulo não existe neste kernel}${EN:+module does not exist in this kernel}"; return 0; }
    conf="$(modprobe --showconfig 2>/dev/null)"
    if [[ -d "/sys/module/$nome" ]]; then DETALHE="${PT:+carregado agora}${EN:+loaded now}"; return 1; fi
    grep -qE "^install ${nome} (/usr)?/bin/(false|true)" <<<"$conf" && grep -qE "^blacklist ${nome}$" <<<"$conf" && return 0
    DETALHE="${PT:+pode ser carregado}${EN:+can be loaded}"; return 1
}
a_modulo() {
    printf '# armor\ninstall %s /bin/false\nblacklist %s\n' "$1" "$1" | escreve "/etc/modprobe.d/armor-$1.conf" || return 1
    modprobe -r "$1" 2>/dev/null || log_warn "${PT:+O módulo $1 está em uso; deixa de carregar no próximo reboot.}${EN:+The $1 module is in use; it stops loading at the next reboot.}"
}

# --- montagens ---
v_montagem() { # <ponto> <opção>
    local ponto="${1% *}" opcao="${1#* }" op
    op="$(findmnt -kno OPTIONS -M "$ponto" 2>/dev/null | tail -n1)"
    [[ -n "$op" ]] || { DETALHE="${PT:+$ponto não é uma partição própria}${EN:+$ponto is not a separate partition}"; return 2; }
    [[ ",$op," == *",$opcao,"* ]] && return 0
    DETALHE="${PT:+$ponto montado sem $opcao}${EN:+$ponto mounted without $opcao}"; return 1
}
a_montagem() {
    local ponto="${1% *}" opcao="${1#* }" linha
    if awk -v p="$ponto" '$1 !~ /^#/ && $2 == p {a=1} END {exit !a}' /etc/fstab; then
        awk -v p="$ponto" -v o="$opcao" '$1 !~ /^#/ && $2 == p && ("," $4 ",") !~ ("," o ",") {$4 = $4 "," o} {print}' /etc/fstab | escreve /etc/fstab || return 1
    elif [[ "$ponto" == /tmp ]] && linha="$(systemctl cat tmp.mount 2>/dev/null | grep '^Options=' | tail -n1)" && [[ -n "$linha" ]]; then
        printf '# armor\n[Mount]\n%s,%s\n' "$linha" "$opcao" | escreve /etc/systemd/system/tmp.mount.d/60-armor.conf || return 1
        systemctl daemon-reload || true
    elif [[ "$ponto" == /dev/shm ]]; then
        acrescenta /etc/fstab "tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,$opcao,relatime 0 0" || return 1
    else
        nega NOT_IN_FSTAB "${PT:+O $ponto não está no /etc/fstab.}${EN:+$ponto is not in /etc/fstab.}" "${PT:+Crie a entrada dele no /etc/fstab e aplique de novo.}${EN:+Create its entry in /etc/fstab and apply again.}"; return 1
    fi
    registra montagem "$ponto" "${opcao#no}" && mount -o "remount,$opcao" "$ponto"
}

# --- permissões ---
arquivos_de() { # expande o curinga; pasta só entra quando pedida pelo nome
    local f
    while IFS= read -r f; do [[ "$1" == "$f" || -f "$f" ]] && printf '%s\n' "$f"; done < <(compgen -G "$1" || true)
    return 0
}
v_permissao() { # <caminho> <modo máximo> <dono> <grupos>
    local c m u g f ruim=0 n=0
    read -r c m u g <<<"$1"
    while IFS= read -r f; do n=1; modo_bom "$f" "$m" "$u" "$g" || ruim=1; done < <(arquivos_de "$c")
    ((n)) || { DETALHE="${PT:+$c não existe}${EN:+$c does not exist}"; return 2; }
    return "$ruim"
}
a_permissao() {
    local c m u g f
    read -r c m u g <<<"$1"
    while IFS= read -r f; do modo_bom "$f" "$m" "$u" "$g" || ajusta_modo "$f" "$m" "$u" "$g" || return 1; done < <(arquivos_de "$c")
}
v_pasta() { [[ -d "${1%% *}" ]] || { DETALHE="${PT:+${1%% *} não existe}${EN:+${1%% *} does not exist}"; return 1; }; v_permissao "$1"; }
a_pasta() { [[ -d "${1%% *}" ]] || cria_pasta "${1%% *}" || return 1; a_permissao "$1"; }

# --- parâmetros do kernel ---
arquivo_ufw_sysctl() { [[ ! -r /etc/default/ufw ]] || sed -nE 's/^\s*IPT_SYSCTL=\s*"?([^"[:space:]]+)"?.*/\1/p' /etc/default/ufw | tail -n1; }
sysctl_normal() { sed -E 's/^\s*-?\s*//; /^[#;]/d; /=/!d' | awk -F= '{k=$1; gsub(/[ \t]/,"",k); gsub("/",".",k); v=substr($0,index($0,"=")+1); gsub(/^[ \t]+|[ \t]+$/,"",v); print k "=" v}'; }
sysctl_arquivos_etc() {
    local f
    for f in /etc/sysctl.conf /etc/sysctl.d/*.conf "$(arquivo_ufw_sysctl)"; do if [[ -f "$f" ]]; then readlink -f -- "$f"; fi; done | sort -u
}
v_sysctl() { # <chave>=<valor>[/<valor aceito>...]
    local chave="${1%%=*}" aceitos="/${1#*=}/" arq agora ultimo ufw outro
    arq="/proc/sys/${chave//.//}"
    [[ -r "$arq" ]] || { DETALHE="${PT:+$chave não existe neste kernel}${EN:+$chave does not exist in this kernel}"; return 2; }
    agora="$(<"$arq")"; ufw="$(arquivo_ufw_sysctl)"
    ultimo="$({ systemd-analyze cat-config sysctl.d 2>/dev/null; [[ ! -f /etc/sysctl.conf ]] || cat /etc/sysctl.conf; [[ -z "$ufw" || ! -f "$ufw" ]] || cat "$ufw"; } | sysctl_normal | awk -F= -v k="$chave" '$1==k {v=$2} END {print v}')"
    [[ "$aceitos" == *"/$agora/"* && -n "$ultimo" && "$aceitos" == *"/$ultimo/"* ]] || { DETALHE="${PT:+agora $agora, no arquivo ${ultimo:-não definido}}${EN:+now $agora, in the file ${ultimo:-not set}}"; return 1; }
    while IFS= read -r arq; do
        while IFS= read -r outro; do
            [[ "$aceitos" == *"/$outro/"* ]] || { DETALHE="${PT:+$arq ainda pede $outro}${EN:+$arq still asks for $outro}"; return 1; }
        done < <(sysctl_normal <"$arq" | awk -F= -v k="$chave" '$1==k {print $2}')
    done < <(sysctl_arquivos_etc)
}
a_sysctl() {
    local chave="${1%%=*}" valor arq re
    valor="${1#*=}"; valor="${valor%%/*}"; re="${chave//./[.\/]}"
    registra sysctl "$chave" "$(<"/proc/sys/${chave//.//}")" || return 1
    while IFS= read -r arq; do
        if grep -qE "^\s*-?\s*${re}\s*=" "$arq"; then edita "$arq" "s/^(\s*-?\s*${re}\s*=.*)\$/# armor: \1/" || return 1; fi
    done < <(sysctl_arquivos_etc)
    acrescenta "$SYSCTL_ARMOR" "$chave = $valor" && sysctl -qw "$chave=$valor"
}
roteador_em_uso() {
    ((FORCAR_ROTEAMENTO)) && return 1
    local i
    for i in /sys/class/net/{docker,virbr,lxdbr,incusbr,podman,cni,br-}*; do
        [[ -e "$i" ]] && { DETALHE="${PT:+${i##*/} em uso (Docker, libvirt ou LXD); use --force-routing se quiser mesmo assim}${EN:+${i##*/} in use (Docker, libvirt or LXD); use --force-routing to do it anyway}"; return 0; }
    done
    return 1
}
v_roteamento() { roteador_em_uso && return 2; v_sysctl "$1"; }
a_roteamento() { a_sysctl "$1"; }

# --- arquivos "chave valor" ---
conf_arquivos() {
    case "$1" in
        */pwquality.conf.d/*) compgen -G '/etc/security/pwquality.conf' || true; compgen -G '/etc/security/pwquality.conf.d/*.conf' || true ;;
        /etc/apt/*) compgen -G '/etc/apt/apt.conf.d/*' || true ;;
        *) [[ ! -f "$1" ]] || printf '%s\n' "$1" ;;
    esac
}
conf_valores() { # <arquivo> <chave>: um valor por ocorrência ("-" quando é só a palavra)
    local f
    while IFS= read -r f; do
        sed -E 's/(^|\s)(#|\/\/).*//; s/=/ /' "$f" | awk -v k="$2" '$1==k {print ($2=="" ? "-" : $2)}'
    done < <(conf_arquivos "$1")
}
v_conf() { # <arquivo>|<chave>|<valor>|<regra>
    local arq chave valor regra v n=0
    IFS='|' read -r arq chave valor regra <<<"$1"
    while IFS= read -r v; do
        n=1
        case "$regra" in
            sinal) ;;
            igual) [[ "${v,,}" == "${valor,,}" ]] || { DETALHE="$chave = $v"; return 1; } ;;
            apt) [[ "$v" == "$valor" ]] || { DETALHE="$chave = $v"; return 1; } ;;
            max) [[ "$v" =~ ^[0-9]+$ ]] && ((v > 0 && v <= valor)) || { DETALHE="$chave = $v"; return 1; } ;;
            min | minpadrao) [[ "$v" =~ ^[0-9]+$ ]] && ((v >= valor)) || { DETALHE="$chave = $v"; return 1; } ;;
            min0) [[ "$v" =~ ^[0-9]+$ ]] && ((v == 0 || v >= valor)) || { DETALHE="$chave = $v"; return 1; } ;;
        esac
    done < <(conf_valores "$arq" "$chave")
    ((n)) || [[ "$regra" == minpadrao ]] || { DETALHE="${PT:+$chave não definido}${EN:+$chave not set}"; return 1; }
}
a_conf() {
    local arq chave valor regra f linha
    IFS='|' read -r arq chave valor regra <<<"$1"
    while IFS= read -r f; do
        if [[ -n "$(conf_valores "$f" "$chave")" ]] && grep -qE "^\s*${chave}(\s|=|\$)" "$f"; then
            edita "$f" "s/^(\s*${chave}(\s|=|\$).*)/# armor: \1/" || return 1
        fi
    done < <(conf_arquivos "$arq")
    case "$regra:$arq" in
        sinal:*) linha="$chave" ;;
        apt:* | *:/etc/login.defs) linha="$chave $valor" ;;
        *) linha="$chave = $valor" ;;
    esac
    acrescenta "$arq" "$linha"
}

# --- pacotes ---
estado_pacote() { dpkg-query -W -f '${db:Status-Status}' "$1" 2>/dev/null || true; }
tem_pacote() { [[ "$(estado_pacote "$1")" == installed ]]; }
# Espera até 5 minutos se outra atualização estiver usando o apt
apt() { DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef "$@"; }
v_pacote_remove() {
    local p
    for p in $1; do case "$(estado_pacote "$p")" in "" | not-installed) ;; *) DETALHE+="${PT:+$p instalado; }${EN:+$p installed; }" ;; esac; done
    [[ -z "$DETALHE" ]]
}
remove_pacotes() { # só remove se nada além do pedido sair junto
    local p extra
    extra="$(apt -s purge "$@" 2>/dev/null | awk '/^(Remv|Purg)/ {print $2}' | sort -u | grep -vxF -- "$(printf '%s\n' "$@")" || true)"
    [[ -z "$extra" ]] || { nega WOULD_REMOVE_OTHERS "${PT:+Remover $* levaria junto ${extra//$'\n'/ }.}${EN:+Removing $* would also remove ${extra//$'\n'/ }.}" "${PT:+Se nada disso é usado, remova à mão com apt purge. Senão, deixe o controle de fora com --exclude.}${EN:+If none of it is used, remove it manually with apt purge. Otherwise, leave the control out with --exclude.}"; return 1; }
    apt purge "$@" >/dev/null
}
a_pacote_remove() {
    local p f alvo=()
    for p in $1; do
        case "$(estado_pacote "$p")" in "" | not-installed) continue ;; esac
        while read -r f _; do [[ -z "$f" || ! -e "$f" ]] || guarda_arquivo "$f" || return 1; done < <(dpkg-query -W -f '${Conffiles}\n' "$p")
        ! tem_pacote "$p" || registra pacote "$p" presente || return 1
        alvo+=("$p")
    done
    remove_pacotes "${alvo[@]}"
}
v_pacote_instala() {
    local p
    for p in $1; do tem_pacote "$p" || DETALHE+="${PT:+$p não instalado; }${EN:+$p not installed; }"; done
    [[ -z "$DETALHE" ]]
}
a_pacote_instala() {
    local plano p
    # shellcheck disable=SC2086  # a lista vem do catálogo, separada por espaço
    plano="$(apt -s install --no-install-recommends $1 2>/dev/null)" || { apt update >/dev/null 2>&1 || true; plano="$(apt -s install --no-install-recommends $1 2>/dev/null)"; } ||
        { nega APT_NO_PACKAGE "${PT:+O apt não encontrou: $1.}${EN:+apt did not find: $1.}" "${PT:+Confira a rede e os repositórios com sudo apt update e aplique de novo.}${EN:+Check the network and the repositories with sudo apt update and apply again.}"; return 1; }
    ! grep -q '^Remv' <<<"$plano" || { nega WOULD_REMOVE_OTHERS "${PT:+Instalar $1 removeria outro pacote.}${EN:+Installing $1 would remove another package.}" "${PT:+Veja qual com apt -s install $1. Se puder sair, instale à mão.}${EN:+See which one with apt -s install $1. If it can go, install it manually.}"; return 1; }
    p="$(awk '/^Inst [^ ]+ \[/ {print $2}' <<<"$plano" | paste -sd' ')"
    [[ -z "$p" ]] || log_warn "${PT:+Instalar $1 também atualiza: $p. Essa atualização não é desfeita na restauração.}${EN:+Installing $1 also upgrades: $p. That upgrade is not undone by a restore.}"
    guarda_pam || return 1
    while read -r p; do tem_pacote "$p" || registra pacote "$p" ausente || return 1; done < <(awk '/^Inst/ {print $2}' <<<"$plano")
    # shellcheck disable=SC2086
    apt install --no-install-recommends $1 >/dev/null
}

# --- serviços ---
existe_unidade() { systemctl cat -- "$1" >/dev/null 2>&1; }
estado_unidade() { # "<habilitado> <ativo>"
    printf '%s %s' "$(systemctl is-enabled -- "$1" 2>/dev/null || true)" "$(systemctl is-active -- "$1" 2>/dev/null || true)"
}
v_servico_desligado() {
    local u e n=0
    for u in $1; do
        existe_unidade "$u" || continue
        n=1; e="$(estado_unidade "$u")"
        [[ "$e" != enabled* && "$e" != *" active" ]] || DETALHE+="${PT:+$u está ${e/ /, }; }${EN:+$u is ${e/ /, }; }"
    done
    ((n)) || { DETALHE="${PT:+não instalado}${EN:+not installed}"; return 2; }
    [[ -z "$DETALHE" ]]
}
desliga_unidade() {
    local e; e="$(estado_unidade "$1")"
    registra servico "$1" "${e% *}" "${e#* }" || return 1
    systemctl stop -- "$1" 2>/dev/null || true
    systemctl disable -- "$1" >/dev/null 2>&1 || true
    systemctl mask -- "$1" >/dev/null
}
a_servico_desligado() { local u; for u in $1; do ! existe_unidade "$u" || desliga_unidade "$u" || return 1; done; }
v_servico_ligado() { # "!" no fim: a unidade tem de existir
    local u="${1%!}" e
    if ! existe_unidade "$u"; then DETALHE="${PT:+$u não existe}${EN:+$u does not exist}"; [[ "$1" == *! ]] && return 1; return 2; fi
    e="$(estado_unidade "$u")"
    [[ "$e" =~ ^(enabled|static|indirect|alias)\ active$ ]] || { DETALHE="${PT:+$u está ${e/ /, }}${EN:+$u is ${e/ /, }}"; return 1; }
}
a_servico_ligado() {
    local u="${1%!}" e; e="$(estado_unidade "$u")"
    registra servico "$u" "${e% *}" "${e#* }" || return 1
    systemctl unmask -- "$u" >/dev/null 2>&1 || true
    systemctl enable --now -- "$u" >/dev/null
}
v_apport() {
    existe_unidade apport.service || [[ -f /etc/default/apport ]] || { DETALHE="${PT:+apport não instalado}${EN:+apport not installed}"; return 0; }
    if [[ -f /etc/default/apport ]] && ! grep -qE '^\s*enabled\s*=\s*0' /etc/default/apport; then DETALHE="${PT:+ligado em /etc/default/apport}${EN:+on in /etc/default/apport}"; return 1; fi
    v_servico_desligado apport.service || (($? == 2))
}
a_apport() {
    if [[ -f /etc/default/apport ]]; then edita /etc/default/apport 's/^\s*enabled\s*=.*/enabled=0/' && acrescenta /etc/default/apport 'enabled=0' || return 1; fi
    a_servico_desligado apport.service
}

# --- journald e core dump (arquivos .ini do systemd) ---
ini_valor() { systemd-analyze cat-config "$1" 2>/dev/null | sed -nE "s/^\s*$2\s*=\s*(.*\S)\s*\$/\1/p" | tail -n1; }
v_journald() {
    local par v
    for par in $1; do
        v="$(ini_valor systemd/journald.conf "${par%%=*}")"
        case "$par" in
            Storage=* | Compress=*) [[ -z "$v" || "${v,,}" == "${par#*=}" ]] || DETALHE+="${par%%=*}=$v; " ;;
            *) [[ -n "$v" ]] || DETALHE+="${PT:+${par%%=*} não definido; }${EN:+${par%%=*} not set; }" ;;
        esac
    done
    [[ -z "$DETALHE" ]]
}
a_journald() {
    local par
    for par in $1; do acrescenta "$JOURNALD_ARMOR" "$par" '[Journal]' || return 1; done
    systemctl try-reload-or-restart systemd-journald 2>/dev/null || true
}
v_coredump() {
    [[ -x /usr/lib/systemd/systemd-coredump ]] || { DETALHE="${PT:+systemd-coredump não instalado}${EN:+systemd-coredump not installed}"; return 0; }
    [[ "$(ini_valor systemd/coredump.conf "${1%%=*}")" == "${1#*=}" ]] || { DETALHE="${PT:+${1%%=*} não é ${1#*=}}${EN:+${1%%=*} is not ${1#*=}}"; return 1; }
}
a_coredump() { acrescenta "$COREDUMP_ARMOR" "$1" '[Coredump]'; }
core_frouxo() { grep -HE '^\s*[^#[:space:]]+\s+(hard|-)\s+core\s+([1-9][0-9]*|unlimited|-1)' /etc/security/limits.conf /etc/security/limits.d/*.conf 2>/dev/null || true; }
v_limite_core() {
    [[ -z "$(core_frouxo)" ]] || { DETALHE="${PT:+há limite de core maior que zero}${EN:+there is a core limit above zero}"; return 1; }
    grep -qsE '^\s*\*\s+hard\s+core\s+0\b' /etc/security/limits.conf /etc/security/limits.d/*.conf || { DETALHE="${PT:+sem limite de core}${EN:+no core limit}"; return 1; }
}
a_limite_core() {
    local f
    while IFS=: read -r f _; do edita "$f" 's/^(\s*[^#[:space:]]+\s+(hard|-)\s+core\s+([1-9][0-9]*|unlimited|-1).*)/# armor: \1/' || return 1; done < <(core_frouxo)
    acrescenta /etc/security/limits.d/60-armor.conf '* hard core 0'
}

# --- avisos de login ---
v_texto_sem_sistema() {
    [[ -s "$1" ]] || { [[ "$1" == /etc/motd ]] && return 0; DETALHE="${PT:+$1 vazio}${EN:+$1 is empty}"; return 1; }
    ! grep -qiE '\\[mrsv]|ubuntu|debian|linux' "$1" || { DETALHE="${PT:+$1 mostra o sistema}${EN:+$1 shows the system}"; return 1; }
}
a_texto_sem_sistema() { printf '%s\n' "$AVISO" | escreve "$1"; }
v_motd_dinamico() { [[ -f /run/motd.dynamic ]] || { DETALHE="${PT:+/run/motd.dynamic não existe}${EN:+/run/motd.dynamic does not exist}"; return 1; }; modo_bom /run/motd.dynamic 644 root root; }
a_motd_dinamico() {
    printf '# armor\nf /run/motd.dynamic 0644 root root -\n' | escreve /etc/tmpfiles.d/armor-motd.conf || return 1
    if [[ -f /run/motd.dynamic ]]; then ajusta_modo /run/motd.dynamic 644 root root; else guarda_arquivo /run/motd.dynamic && : >/run/motd.dynamic; fi
}

# --- tela de entrada do GNOME ---
gdm_linhas() { # seção|chave|valor|trecho recusado em outros arquivos
    case "$1" in
        banner) printf '%s\n' "org/gnome/login-screen|banner-message-enable|true" "org/gnome/login-screen|banner-message-text|'${AVISO//\'/}'" ;;
        lista) printf '%s\n' "org/gnome/login-screen|disable-user-list|true" ;;
        bloqueio) printf '%s\n' "org/gnome/desktop/session|idle-delay|uint32 900" "org/gnome/desktop/screensaver|lock-delay|uint32 5" ;;
        autorun) printf '%s\n' "org/gnome/desktop/media-handling|autorun-never|true" ;;
    esac
}
v_gdm() {
    local s k v
    tem_pacote gdm3 || { DETALHE="${PT:+GDM não instalado}${EN:+GDM not installed}"; return 2; }
    grep -qs '^system-db:local' /etc/dconf/profile/user || { DETALHE="${PT:+perfil do dconf sem system-db:local}${EN:+dconf profile without system-db:local}"; return 1; }
    while IFS='|' read -r s k v; do
        grep -rqsF -- "/$s/$k" /etc/dconf/db/local.d/locks/ || DETALHE+="${PT:+$k não travado; }${EN:+$k not locked; }"
        [[ "$k" != banner-message-text ]] || v="'"
        grep -d skip -hsF -- "$k=$v" /etc/dconf/db/local.d/* | grep -v '^\s*#' >/dev/null || DETALHE+="${PT:+$k diferente; }${EN:+$k is different; }"
    done < <(gdm_linhas "$1")
    [[ -z "$DETALHE" ]]
}
a_gdm() {
    local s k v ultima="" f
    guarda_arquivo /etc/dconf/db/local || return 1
    [[ -f /etc/dconf/profile/user ]] || printf 'user-db:user\n' | escreve /etc/dconf/profile/user || return 1
    acrescenta /etc/dconf/profile/user 'system-db:local' || return 1
    while IFS='|' read -r s k v; do
        for f in /etc/dconf/db/*.d/*; do
            [[ -f "$f" ]] && grep -qE "^\s*$k=" "$f" && { edita "$f" "s/^(\s*$k=.*)/# armor: \1/" || return 1; }
        done
    done < <(gdm_linhas "$1")
    { while IFS='|' read -r s k v; do [[ "$s" == "$ultima" ]] || printf '[%s]\n' "$s"; ultima="$s"; printf '%s=%s\n' "$k" "$v"; done < <(gdm_linhas "$1"); } | escreve "/etc/dconf/db/local.d/60-armor-$1" || return 1
    gdm_linhas "$1" | awk -F'|' '{print "/" $1 "/" $2}' | escreve "/etc/dconf/db/local.d/locks/60-armor-$1" || return 1
    dconf update
}

# --- agendadores e relógio ---
v_chrony_usuario() {
    tem_pacote chrony || { DETALHE="${PT:+chrony não instalado}${EN:+chrony not installed}"; return 2; }
    grep -qrsE '^\s*user\s+_chrony\b' /etc/chrony/chrony.conf /etc/chrony/conf.d/ || { DETALHE="${PT:+usuário do chrony não declarado}${EN:+chrony user not declared}"; return 1; }
}
a_chrony_usuario() { printf '# armor\nuser _chrony\n' | escreve /etc/chrony/conf.d/60-armor.conf; }
v_lista_permitidos() { # <allow> <deny> <grupo aceito>
    local allow deny grupo
    read -r allow deny grupo <<<"$1"
    if [[ "$allow" == *cron* ]]; then tem crontab || { DETALHE="${PT:+cron não instalado}${EN:+cron not installed}"; return 2; }; else tem at || { DETALHE="${PT:+at não instalado}${EN:+at not installed}"; return 2; }; fi
    [[ -e "$allow" ]] || { DETALHE="${PT:+$allow não existe}${EN:+$allow does not exist}"; return 1; }
    modo_bom "$allow" 640 root "$grupo,root" && { [[ ! -e "$deny" ]] || modo_bom "$deny" 640 root "$grupo,root"; }
}
a_lista_permitidos() {
    local allow deny grupo
    read -r allow deny grupo <<<"$1"
    getent group "$grupo" >/dev/null || grupo=root
    if [[ ! -e "$allow" ]]; then guarda_arquivo "$allow" && : >"$allow" && chown "root:$grupo" "$allow" && chmod 640 "$allow" || return 1; else ajusta_modo "$allow" 640 root "$grupo,root" || return 1; fi
    [[ ! -e "$deny" ]] || ajusta_modo "$deny" 640 root "$grupo,root"
}

# --- firewall ---
v_ufw_padrao() { # <variável> <direção>
    grep -qsE "^${1% *}=\"?(DROP|REJECT)\"?" /etc/default/ufw || { DETALHE="${PT:+padrão de ${1#* } não é negar}${EN:+the default for ${1#* } is not deny}"; return 1; }
}
tem_ufw() { tem ufw || { nega DEPENDS_ON "${PT:+O ufw não está instalado.}${EN:+ufw is not installed.}" "${PT:+Aplique antes o 4.1.1, que o instala.}${EN:+Apply 4.1.1 first, which installs it.}"; return 1; }; }
guarda_ufw() { local f; for f in /etc/default/ufw /etc/ufw/*; do [[ ! -f "$f" ]] || guarda_arquivo "$f" || return 1; done; }
a_ufw_padrao() { tem_ufw || return 1; guarda_ufw && ufw default deny "${1#* }" >/dev/null; }
v_ufw_ligado() { tem ufw && [[ "$(ufw status 2>/dev/null)" == "Status: active"* ]] || { DETALHE="${PT:+ufw desligado}${EN:+ufw is off}"; return 1; }; }
a_ufw_ligado() {
    local porta e
    tem_ufw || return 1
    e="$(estado_unidade ufw.service)"
    registra servico ufw.service "${e% *}" "${e#* }" && registra ufw estado inativo && guarda_ufw || return 1
    if tem sshd; then
        while read -r porta; do ufw allow "$porta/tcp" comment 'armor: SSH' >/dev/null || return 1; done < <(sshd_atual | awk '$1=="port" {print $2}')
    fi
    systemctl unmask ufw.service >/dev/null 2>&1 || true
    systemctl enable ufw.service >/dev/null 2>&1 || true
    ufw --force enable >/dev/null
}

# --- servidor SSH ---
sshd_atual() { mkdir -p /run/sshd; sshd -T 2>/dev/null || true; }
v_sshd() { # <Parâmetro> <valor>
    local p="${1%% *}" v="${1#* }" agora ok=1
    tem sshd || { DETALHE="${PT:+servidor SSH não instalado}${EN:+SSH server not installed}"; return 2; }
    agora="$(sshd_atual | awk -v p="${p,,}" '$1==p {$1=""; sub(/^ /,""); print; exit}')"
    case "$p" in
        Banner) [[ "$agora" == /* ]] || ok=0 ;;
        ClientAliveInterval) ((${agora:-0} > 0)) || ok=0 ;;
        MaxAuthTries | MaxSessions) ((${agora:-999} <= v)) || ok=0 ;;
        LoginGraceTime) ((${agora:-0} > 0 && ${agora:-0} <= v)) || ok=0 ;;
        LogLevel) [[ "$agora" == INFO || "$agora" == VERBOSE ]] || ok=0 ;;
        MaxStartups) [[ "$agora" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]] && ((BASH_REMATCH[1] <= 10 && BASH_REMATCH[2] <= 30 && BASH_REMATCH[3] <= 60)) || ok=0 ;;
        *) [[ "${agora,,}" == "${v,,}" ]] || ok=0 ;;
    esac
    ((ok)) || { DETALHE="${PT:+$p = ${agora:-não lido}}${EN:+$p = ${agora:-not read}}"; return 1; }
}
a_sshd() { # escreve num arquivo lido antes dos outros e só mantém se o sshd aceitar
    [[ -d /etc/ssh/sshd_config.d ]] || cria_pasta /etc/ssh/sshd_config.d 700 || return 1
    grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config || edita /etc/ssh/sshd_config '1i Include /etc/ssh/sshd_config.d/*.conf' || return 1
    acrescenta "$SSHD_ARMOR" "$1" || return 1
    chmod 600 "$SSHD_ARMOR"
    mkdir -p /run/sshd
    if ! sshd -t 2>/dev/null; then sed -i '$d' "$SSHD_ARMOR"; nega SSHD_REFUSED "${PT:+O sshd recusou a opção ${1%% *}, e a linha foi retirada.}${EN:+sshd refused the ${1%% *} option, and the line was removed.}" "${PT:+Rode sudo sshd -t para ver se a configuração atual já tem outro erro.}${EN:+Run sudo sshd -t to see whether the current configuration already has another error.}"; return 1; fi
    systemctl try-reload-or-restart ssh.service 2>/dev/null || true
}
v_sshd_sem() { # <Parâmetro> <algoritmos proibidos>
    local p="${1%% *}" lista a
    tem sshd || { DETALHE="${PT:+servidor SSH não instalado}${EN:+SSH server not installed}"; return 2; }
    lista=",$(sshd_atual | awk -v p="${p,,}" '$1==p {print $2}'),"
    [[ "$lista" != ",," ]] || { DETALHE="${PT:+$p não lido}${EN:+$p not read}"; return 1; }
    local proibidos="${1#* }"
    for a in ${proibidos//,/ }; do [[ "$lista" != *",$a,"* ]] || DETALHE+="$a "; done
    [[ -z "$DETALHE" ]] || { DETALHE="${PT:+aceita $DETALHE}${EN:+accepts $DETALHE}"; return 1; }
}
a_sshd_sem() { a_sshd "${1%% *} -${1#* }"; }

# --- PAM ---
guarda_pam() { local f; for f in /etc/pam.d/common-* /var/lib/pam/* /usr/share/pam-configs/*; do [[ ! -f "$f" ]] || guarda_arquivo "$f" || return 1; done; }
pam_atualiza() { # liga os perfis e confere se ainda dá para entrar; se não, desfaz na hora
    local f
    DEBIAN_FRONTEND=noninteractive pam-auth-update --enable "$@" >/dev/null 2>&1 || true
    if grep -qE '^auth.*pam_unix\.so' /etc/pam.d/common-auth && grep -qE '^auth.*pam_deny\.so' /etc/pam.d/common-auth &&
        grep -qE '^auth.*pam_permit\.so' /etc/pam.d/common-auth && grep -qE '^account.*pam_unix\.so' /etc/pam.d/common-account &&
        grep -qE '^password.*pam_unix\.so' /etc/pam.d/common-password; then return 0; fi
    nega PAM_INCOMPLETE "${PT:+O PAM ficaria incompleto e poderia impedir o login. Voltei os arquivos anteriores.}${EN:+PAM would be left incomplete and could block sign-in. The previous files were put back.}" "${PT:+Os arquivos /etc/pam.d/common-* foram editados à mão. Rode sudo pam-auth-update e aplique de novo.}${EN:+The /etc/pam.d/common-* files were edited manually. Run sudo pam-auth-update and apply again.}"
    for f in /etc/pam.d/common-*; do [[ ! -f "$BK_FIXO/arquivos$f" ]] || cp -a -- "$BK_FIXO/arquivos$f" "$f"; done
    return 1
}
v_pam() { local a m; read -r _ a m <<<"$1"; grep -qE "^[^#]*\b${m//./\\.}" "/etc/pam.d/$a" || { DETALHE="${PT:+$m fora de $a}${EN:+$m missing from $a}"; return 1; }; }
a_pam() { guarda_pam && pam_atualiza "${1%% *}"; }
v_pam_faillock() {
    grep -qE '^auth.*pam_faillock\.so\s.*preauth' /etc/pam.d/common-auth && grep -qE '^auth.*pam_faillock\.so\s.*authfail' /etc/pam.d/common-auth &&
        grep -qE '^account.*pam_faillock\.so' /etc/pam.d/common-account || { DETALHE="${PT:+pam_faillock não está ligado}${EN:+pam_faillock is not on}"; return 1; }
}
a_pam_faillock() {
    guarda_pam || return 1
    escreve /usr/share/pam-configs/faillock <<'EOF' || return 1
Name: Enable pam_faillock to deny access
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
EOF
    escreve /usr/share/pam-configs/faillock_notify <<'EOF' || return 1
Name: Notify of failed login attempts and reset count upon success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
EOF
    pam_atualiza faillock faillock_notify
}
v_pam_historico() { grep -qE '^password.*pam_pwhistory\.so.*use_authtok' /etc/pam.d/common-password || { DETALHE="${PT:+pam_pwhistory não está ligado}${EN:+pam_pwhistory is not on}"; return 1; }; }
a_pam_historico() {
    # Prioridade abaixo do pwquality (1024) para receber a senha que ele já validou
    guarda_pam || return 1
    grep -q 'pam_pwquality\.so' /etc/pam.d/common-password || { nega DEPENDS_ON "${PT:+O pam_pwquality não está ligado, e é ele que pede a senha nova.}${EN:+pam_pwquality is not on, and it is the one that asks for the new password.}" "${PT:+Aplique antes o 5.3.1.3 e o 5.3.2.3.}${EN:+Apply 5.3.1.3 and 5.3.2.3 first.}"; return 1; }
    escreve /usr/share/pam-configs/pwhistory <<'EOF' || return 1
Name: pwhistory password history checking
Default: yes
Priority: 1000
Password-Type: Primary
Password:
	requisite	pam_pwhistory.so remember=24 enforce_for_root use_authtok try_first_pass
EOF
    pam_atualiza pwhistory
}
v_pam_sem_nullok() { ! grep -qE '^[^#]*pam_unix\.so.*\bnullok\b' /etc/pam.d/common-* || { DETALHE="${PT:+pam_unix aceita senha vazia}${EN:+pam_unix accepts empty passwords}"; return 1; }; }
a_pam_sem_nullok() {
    local f
    guarda_pam || return 1
    for f in /usr/share/pam-configs/*; do ! grep -qE 'pam_unix\.so.*\bnullok\b' "$f" || edita "$f" '/pam_unix\.so/s/\s+nullok\b//g' || return 1; done
    pam_atualiza unix
}
v_su_restrito() { grep -qE "^\s*auth\s+(required|requisite)\s+pam_wheel\.so\s+.*use_uid.*group=$1\b" /etc/pam.d/su || { DETALHE="${PT:+qualquer usuário pode usar su}${EN:+any user can use su}"; return 1; }; }
a_su_restrito() {
    if ! getent group "$1" >/dev/null; then registra grupo "$1" && groupadd "$1" || return 1; fi
    edita /etc/pam.d/su "/^\s*auth\s+sufficient\s+pam_rootok\.so/a auth required pam_wheel.so use_uid group=$1"
}

# --- senhas, sessão e umask ---
contas_com_senha() { awk -F: '$2 ~ /^\$/ {print $1, ($3=="" ? 0 : $3), ($5=="" ? -1 : $5), ($7=="" ? -1 : $7)}' /etc/shadow; }
v_validade_senha() { # <max|inativa> <limite>
    local modo="${1% *}" lim="${1#* }" padrao u troca max ina v
    if [[ "$modo" == max ]]; then padrao="$(conf_valores /etc/login.defs PASS_MAX_DAYS | tail -n1)"; else padrao="$(sed -nE 's/^\s*INACTIVE=//p' /etc/default/useradd 2>/dev/null | tail -n1)"; fi
    [[ "${padrao:-}" =~ ^[0-9]+$ ]] && ((padrao > 0 && padrao <= lim)) || DETALHE+="${PT:+padrão para conta nova: ${padrao:-nenhum}; }${EN:+default for new accounts: ${padrao:-none}; }"
    while read -r u troca max ina; do
        v="$max"; [[ "$modo" == max ]] || v="$ina"
        ((v >= 0 && v <= lim && (v > 0 || modo_inativa))) || DETALHE+="$u: $v; "
    done < <(contas_com_senha)
    [[ -z "$DETALHE" ]]
}
modo_inativa=0
a_validade_senha() {
    local modo="${1% *}" lim="${1#* }" u troca max ina hoje nmax nina bloqueio vencidas="" falhou=0
    hoje=$(($(date +%s) / 86400))
    if [[ "$modo" == max ]]; then a_conf "/etc/login.defs|PASS_MAX_DAYS|$lim|max" || return 1
    else guarda_arquivo /etc/default/useradd && guarda_arquivo /etc/default/useradd- && useradd -D -f "$lim" >/dev/null || return 1; fi
    while read -r u troca max ina; do
        nmax="$max"; nina="$ina"
        if [[ "$modo" == max ]]; then ((max > 0 && max <= lim)) && continue; nmax="$lim"; else ((ina >= 0 && ina <= lim)) && continue; nina="$lim"; fi
        # Quem ficaria com a senha vencida (ou a conta bloqueada) hoje não é mexido
        bloqueio=$((troca + nmax)); [[ "$modo" == max ]] || bloqueio=$((bloqueio + nina))
        if ((nmax > 0 && bloqueio <= hoje)); then vencidas+=" $u"; falhou=1; continue; fi
        registra chage "$u" "$max" "$ina" && chage -M "$nmax" -I "$nina" "$u" || falhou=1
    done < <(contas_com_senha)
    [[ -z "$vencidas" ]] || nega PASSWORD_WOULD_EXPIRE "${PT:+A senha destas contas já estaria vencida:$vencidas.}${EN:+The password of these accounts would already be expired:$vencidas.}" "${PT:+Troque a senha delas com passwd e aplique de novo.}${EN:+Change their password with passwd and apply again.}"
    return "$falhou"
}
v_tmout() {
    local v
    v="$(sed -nE 's/^[^#]*\bTMOUT=([0-9]+).*/\1/p' /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh 2>/dev/null | sort -n | tail -n1)"
    [[ -n "$v" ]] && ((v > 0 && v <= $1)) || { DETALHE="${PT:+TMOUT ${v:-não definido}}${EN:+TMOUT ${v:-not set}}"; return 1; }
}
a_tmout() {
    local f
    for f in /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh; do [[ -f "$f" ]] && grep -qE '^[^#]*\bTMOUT=' "$f" && { edita "$f" 's/^([^#]*\bTMOUT=.*)/# armor: \1/' || return 1; }; done
    # O teste evita erro no sh (dash), que também lê o /etc/profile e não conhece typeset
    # shellcheck disable=SC2016  # o texto vai literal para o arquivo
    printf '# armor\nif [ -n "${BASH_VERSION:-}" ]; then\ntypeset -xr TMOUT=%s\nfi\n' "$1" | escreve /etc/profile.d/50-armor-tmout.sh
}
umask_frouxo() { # umask_frouxo [arquivos]: lista "arquivo valor" com umask mais aberto que 027
    local f v
    (($#)) || set -- /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh
    while read -r f v; do (((8#$v & 8#027) == 8#027)) || printf '%s %s\n' "$f" "$v"; done < <(awk '/^[ \t]*umask[ \t]+[0-7]+/ {print FILENAME, $2}' "$@" 2>/dev/null || true)
}
v_umask() {
    local v; v="$(conf_valores /etc/login.defs UMASK | tail -n1)"
    [[ "$v" =~ ^[0-7]+$ ]] && (((8#$v & 8#027) == 8#027)) || DETALHE+="${PT:+UMASK ${v:-não definido} em login.defs; }${EN:+UMASK ${v:-not set} in login.defs; }"
    [[ -z "$(umask_frouxo)" ]] || DETALHE+="$(umask_frouxo | tr '\n' ';') "
    grep -qsE "^\s*umask\s+0?0?[2367]7" /etc/profile /etc/profile.d/*.sh || DETALHE+="${PT:+sem umask em /etc/profile.d}${EN:+no umask in /etc/profile.d}"
    [[ -z "$DETALHE" ]]
}
a_umask() {
    local f
    while read -r f _; do edita "$f" 's/^(\s*umask\s+[0-7]+.*)/# armor: \1/' || return 1; done < <(umask_frouxo)
    a_conf "/etc/login.defs|UMASK|$1|igual" && printf '# armor\numask %s\n' "$1" | escreve /etc/profile.d/60-armor-umask.sh
}

# --- arquivos pelo disco ---
regra_log() { # <arquivo>: define R_MODO, R_DONO e R_GRUPO, como pede o 6.1.3.1
    R_DONO='root|syslog'; R_GRUPO='root|adm'; R_MODO=640
    [[ "$(dirname -- "$1")" == */apt ]] && { R_DONO=root; R_MODO=644; return; }
    case "$(basename -- "$1")" in
        lastlog | lastlog.* | wtmp | wtmp.* | wtmp-* | btmp | btmp.* | btmp-* | README) R_DONO=root; R_GRUPO='root|utmp'; R_MODO=664 ;;
        cloud-init.log* | localmessages* | waagent.log*) R_MODO=644 ;;
        secure | auth.log | syslog | messages) ;;
        SSSD | sssd) R_DONO='root|SSSD'; R_GRUPO='root|SSSD'; R_MODO=660 ;;
        gdm | gdm3) R_DONO=root; R_GRUPO='root|gdm|gdm3'; R_MODO=660 ;;
        *.journal | *.journal~) R_DONO=root; R_GRUPO='root|systemd-journal' ;;
        *) if [[ "$2" == root ]] || ! grep -qxF -- "$(getent passwd "$2" | cut -d: -f7)" /etc/shells; then R_DONO+="|$2"; R_GRUPO+="|$3"; fi ;;
    esac
}
logs_errados() { # imprime "arquivo<TAB>modo<TAB>dono<TAB>grupo" desejados
    local f m u g R_MODO R_DONO R_GRUPO du dg novo
    while IFS= read -r -d '' f; do
        IFS=$'\t' read -r m u g < <(stat -Lc $'%a\t%U\t%G' -- "$f")
        regra_log "$f" "$u" "$g"
        du="$u"; dg="$g"
        [[ "|$R_DONO|" == *"|$u|"* ]] || du=root
        [[ "|$R_GRUPO|" == *"|$g|"* ]] || dg=root
        printf -v novo '%o' $((8#$m & 8#$R_MODO))
        [[ "$((8#$m))" == "$((8#$novo))" && "$du" == "$u" && "$dg" == "$g" ]] || printf '%s\t%s\t%s\t%s\n' "$f" "$novo" "$du" "$dg"
    done < <(find -L /var/log -type f \( -perm /0137 -o ! -user root -o ! -group root \) -print0 2>/dev/null)
}
v_logs() { local n; n="$(logs_errados | wc -l)"; ((n == 0)) || { DETALHE="${PT:+$n arquivo(s) de log com permissão larga}${EN:+$n log file(s) with loose permissions}"; return 1; }; }
a_logs() {
    local f novo du dg m u g
    while IFS=$'\t' read -r f novo du dg; do
        read -r m u g < <(stat -Lc '%a %U %G' -- "$f")
        registra modo "$f" "$m" "$u" "$g" && chown -- "$du:$dg" "$f" && chmod -- "$novo" "$f" || return 1
    done < <(logs_errados)
}
gravaveis_por_todos() { # arquivo comum gravável por todos, ou pasta sem sticky bit
    local ponto
    while read -r ponto; do
        find "$ponto" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp -o -path /snap -o -path /boot/efi \
            -o -path '*/containers/storage' -o -path '*/containerd' -o -path '*/kubelet' -o -path /var/lib/docker \) -prune -o \
            \( \( -type f -perm -0002 \) -o \( -type d -perm -0002 ! -perm -1000 \) \) -print0 2>/dev/null
    done < <(findmnt -knlo TARGET -t ext2,ext3,ext4,xfs,btrfs,zfs,f2fs,overlay | grep -vE '^/(proc|sys|dev|run|snap|tmp|var/tmp|var/lib/docker)(/|$)' | sort -u)
}
v_escrita_mundial() {
    local n; n="$(gravaveis_por_todos | tr -dc '\0' | wc -c)"
    ((n == 0)) || { DETALHE="${PT:+$n item(ns) graváveis por todos}${EN:+$n world-writable item(s)}"; return 1; }
}
a_escrita_mundial() {
    local f m u g
    while IFS= read -r -d '' f; do
        [[ "$f" != *$'\n'* && "$f" != *$'\t'* ]] || { log_warn "${PT:+Nome de arquivo estranho, ajuste à mão: ${f@Q}}${EN:+Odd file name, adjust it manually: ${f@Q}}"; continue; }
        read -r m u g < <(stat -c '%a %U %G' -- "$f")
        registra modo "$f" "$m" "$u" "$g" || return 1
        if [[ -d "$f" ]]; then chmod a+t -- "$f"; else chmod o-w -- "$f"; fi
    done < <(gravaveis_por_todos)
}
pessoas() { # "usuário<TAB>pasta" de quem tem shell de verdade
    local u s h
    while IFS=: read -r u _ _ _ _ h s; do
        [[ "$s" != */nologin && "$s" != */false && -d "$h" && "$h" != / ]] && grep -qxF -- "$s" /etc/shells && printf '%s\t%s\n' "$u" "$h"
    done < <(getent passwd)
    return 0
}
pontos_errados() { # <f|d>: "usuário<TAB>modo atual<TAB>modo novo<TAB>caminho"
    local u h f m max novo
    while IFS=$'\t' read -r u h; do
        while IFS= read -r -d '' f; do
            case "$1:${f##*/}" in f:.bash_history | f:.netrc) max=600 ;; f:*) max=644 ;; d:.ssh) max=700 ;; *) max=750 ;; esac
            m="$(stat -c %a -- "$f")"
            printf -v novo '%o' $((8#$m & (8#$max | 8#7000)))
            [[ "$m" == "$novo" || "$f" == *$'\n'* || "$f" == *$'\t'* ]] || printf '%s\t%s\t%s\t%s\n' "$u" "$m" "$novo" "$f"
        done < <(find "$h" -xdev -mindepth 1 -type "$1" -name '.*' -user "$u" -print0 2>/dev/null)
    done < <(pessoas)
}
v_ponto() { local n; n="$(pontos_errados "$1" | wc -l)"; ((n == 0)) || { DETALHE="${PT:+$n item(ns) com permissão larga}${EN:+$n item(s) with loose permissions}"; return 1; }; }
# O chmod roda como o próprio usuário: se ele trocar o arquivo por um atalho no meio
# do caminho, o root não acaba mudando a permissão de outra coisa.
a_ponto() {
    local u m novo f
    while IFS=$'\t' read -r u m novo f; do
        registra modo_usuario "$f" "$m" "$u" && runuser -u "$u" -- chmod -- "$novo" "$f" || return 1
    done < <(pontos_errados "$1")
}
v_arquivos_ponto() { v_ponto f; }
a_arquivos_ponto() { a_ponto f; }
v_pastas_ponto() { v_ponto d; }
a_pastas_ponto() { a_ponto d; }

v_aide() { v_pacote_instala "aide aide-common" || return 1; [[ -s /var/lib/aide/aide.db ]] || { DETALHE="${PT:+base do AIDE não criada}${EN:+AIDE database not created}"; return 1; }; }
a_aide() {
    v_pacote_instala "aide aide-common" || a_pacote_instala "aide aide-common" || return 1
    guarda_arquivo /var/lib/aide/aide.db && guarda_arquivo /var/lib/aide/aide.db.new || return 1
    log_info "${PT:+Montando a base do AIDE. Pode levar vários minutos.}${EN:+Building the AIDE database. It may take several minutes.}"
    aideinit -y -f >/dev/null
}

# =============================================================================
# Só aponta (v_* sem a_*): entra na adesão, nunca é aplicado e o motivo do catálogo
# diz como resolver. São casos em que a máquina não tem como saber a resposta certa.
# =============================================================================
v_particao() { findmnt -kno TARGET -M "$1" >/dev/null 2>&1 || { DETALHE="${PT:+$1 divide o disco com o resto do sistema}${EN:+$1 shares the disk with the rest of the system}"; return 1; }; }
v_repositorio_https() { # <arquivos, com curinga>
    local f lista=""
    for f in $1; do
        [[ ! -f "$f" ]] || lista+="$(sed -E 's/(^|\s)#.*//' "$f" | grep -oE 'http://[^][:space:]/]+' | sort -u | paste -sd' ' || true) "
    done
    [[ -z "${lista// /}" ]] || { DETALHE="${PT:+sem https: $lista}${EN:+without https: $lista}"; return 1; }
}
v_apparmor_partida() {
    if [[ " $(</proc/cmdline) " == *" apparmor=0 "* ]] || grep -qsE '^\s*GRUB_CMDLINE[^#]*\bapparmor=0' /etc/default/grub /etc/default/grub.d/*.cfg; then
        DETALHE="${PT:+apparmor=0 na linha de boot}${EN:+apparmor=0 on the boot line}"; return 1
    fi
    [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)" == Y ]] || { DETALHE="${PT:+desligado no kernel em uso}${EN:+off in the running kernel}"; return 1; }
}
v_timesyncd_servidor() {
    timesyncd_em_uso || return 2
    [[ -n "$(ini_valor systemd/timesyncd.conf NTP)$(ini_valor systemd/timesyncd.conf FallbackNTP)" ]] || { DETALHE="${PT:+nenhum servidor de hora definido}${EN:+no time server set}"; return 1; }
}
v_chrony_servidor() {
    tem_pacote chrony || { DETALHE="${PT:+chrony não instalado}${EN:+chrony not installed}"; return 2; }
    grep -qhsE '^\s*(server|pool)\s+\S' /etc/chrony/chrony.conf /etc/chrony/conf.d/*.conf /etc/chrony/sources.d/*.sources || { DETALHE="${PT:+nenhum servidor de hora definido}${EN:+no time server set}"; return 1; }
}
v_ssh_quem_entra() {
    tem sshd || { DETALHE="${PT:+servidor SSH não instalado}${EN:+SSH server not installed}"; return 2; }
    grep -qE '^(allow|deny)(users|groups) ' <<<"$(sshd_atual)" || { DETALHE="${PT:+qualquer conta pode tentar entrar}${EN:+any account can try to sign in}"; return 1; }
}
v_uid_zero() { DETALHE="$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd | paste -sd' ')"; [[ -z "$DETALHE" ]]; }
v_gid_zero() { DETALHE="$(awk -F: '$4 == 0 && $1 !~ /^(root|sync|shutdown|halt|operator)$/ {print $1}' /etc/passwd | paste -sd' ')"; [[ -z "$DETALHE" ]]; }
v_grupo_zero() { DETALHE="$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/group | paste -sd' ')"; [[ -z "$DETALHE" ]]; }
v_grupo_existe() { DETALHE="$(awk -F: 'FNR == NR {g[$3] = 1; next} !($4 in g) {print $1 " (GID " $4 ")"}' /etc/group /etc/passwd | paste -sd' ')"; [[ -z "$DETALHE" ]]; }
v_sem_repetir() { # <arquivo> <coluna>
    DETALHE="$(awk -F: -v c="${1#* }" '{n[$c]++; q[$c] = q[$c] " " $1} END {for (k in n) if (n[k] > 1) printf "%s:%s; ", k, q[k]}' "${1% *}")"
    [[ -z "$DETALHE" ]]
}
v_root_path() { # o PATH de uma entrada do root, mais o que o PAM lê de /etc/environment
    local lista p m u
    # shellcheck disable=SC2016  # quem expande é o bash de dentro
    lista="$(env -i HOME=/root USER=root LOGNAME=root SHELL=/bin/bash TERM=dumb timeout 10 bash -lc 'printf "\n%s" "$PATH"' </dev/null 2>/dev/null | tail -n1)"
    p="$(sed -nE 's/^\s*PATH="?([^"]*)"?.*/\1/p' /etc/environment 2>/dev/null | tail -n1)"; lista+="${p:+:$p}"
    [[ ":$lista:" != *::* ]] || DETALHE+="${PT:+trecho vazio, que vale como a pasta atual; }${EN:+empty entry, which means the current folder; }"
    while IFS= read -r p; do
        if [[ "$p" != /* ]]; then DETALHE+="${PT:+$p não é um caminho completo; }${EN:+$p is not a full path; }"; continue; fi
        if [[ ! -d "$p" ]]; then DETALHE+="${PT:+$p não existe; }${EN:+$p does not exist; }"; continue; fi
        read -r m u < <(stat -Lc '%a %U' -- "$p")
        (((8#$m & 8#022) == 0)) && [[ "$u" == root ]] || DETALHE+="${PT:+$p está $m $u; }${EN:+$p is $m $u; }"
    done < <(tr ':' '\n' <<<"$lista" | sed '/^$/d' | sort -u)
    [[ -z "$DETALHE" ]]
}

# =============================================================================
# Tipos que conferem e corrigem
# =============================================================================
# --- apt ---
v_apt_opcao() {
    local v; v="$(apt-config dump 2>/dev/null | sed -nE "s/^$1 \"(.*)\";\$/\1/p" | tail -n1)"
    case "${v,,}" in "" | 0 | no | false) ;; *) DETALHE="$1 = $v"; return 1 ;; esac
}
a_apt_opcao() { acrescenta /etc/apt/apt.conf.d/99-zz-armor.conf "$1 \"0\";"; }
v_pacote_atual() {
    local tem_v nova
    tem_pacote "$1" || { DETALHE="${PT:+$1 não instalado}${EN:+$1 not installed}"; return 1; }
    read -r tem_v nova < <(apt-cache policy "$1" 2>/dev/null | awk '/^  Installed:/ {i = $2} /^  Candidate:/ {c = $2} END {print i, c}')
    [[ "$tem_v" == "$nova" ]] || { DETALHE="${PT:+$1 $tem_v, já existe $nova}${EN:+$1 $tem_v, $nova is available}"; return 1; }
}
a_pacote_atual() { a_pacote_instala "$1"; }

# --- mensagem montada na hora do logon ---
motd_que_mostram() {
    local f
    for f in 00-header 10-help-text 10-uname 50-motd-news 88-esm-announce 91-contract-ua-esm-status 91-release-upgrade; do
        f="/etc/update-motd.d/$f"; [[ ! -x "$f" ]] || printf '%s\n' "$f"
    done
}
v_motd_sistema() {
    DETALHE="$(motd_que_mostram | sed 's|.*/||' | paste -sd' ')"
    [[ -z "$DETALHE" ]] || { DETALHE="${PT:+scripts que mostram o sistema: $DETALHE}${EN:+scripts that show the system: $DETALHE}"; return 1; }
    ! grep -qsiE '\\[mrsv]|ubuntu|debian|linux' /run/motd.dynamic || { DETALHE="${PT:+/run/motd.dynamic mostra o sistema}${EN:+/run/motd.dynamic shows the system}"; return 1; }
}
a_motd_sistema() {
    local f
    while IFS= read -r f; do ajusta_modo "$f" 644 root root || return 1; done < <(motd_que_mostram)
    [[ ! -f /run/motd.dynamic ]] || edita /run/motd.dynamic '/\\[mrsv]|ubuntu|debian|linux/Id'
}

# --- tela de entrada pela rede e correio ---
xdmcp_ligado() {
    local f
    for f in /etc/gdm3/custom.conf /etc/gdm3/daemon.conf /etc/gdm/custom.conf; do
        [[ ! -f "$f" ]] || awk 'tolower($0) ~ /^[ \t]*\[/ {s = tolower($0)} s ~ /\[xdmcp\]/ && tolower($0) ~ /^[ \t]*enable[ \t]*=[ \t]*(true|1)/ {a = 1} END {exit !a}' "$f" || continue
        [[ ! -f "$f" ]] || printf '%s\n' "$f"
    done
}
v_xdmcp() {
    tem_pacote gdm3 || { DETALHE="${PT:+GDM não instalado}${EN:+GDM not installed}"; return 2; }
    DETALHE="$(xdmcp_ligado | paste -sd' ')"; [[ -z "$DETALHE" ]] || { DETALHE="${PT:+ligado em $DETALHE}${EN:+on in $DETALHE}"; return 1; }
}
a_xdmcp() { local f; while IFS= read -r f; do edita "$f" '/^\s*\[xdmcp\]/I,/^\s*\[/s/^(\s*enable\s*=.*)/# armor: \1/I' || return 1; done < <(xdmcp_ligado); }
v_correio_local() {
    local v
    if tem postconf && [[ -f /etc/postfix/main.cf ]]; then
        v="$(postconf -h inet_interfaces 2>/dev/null || true)"
        [[ "$v" == loopback-only || "$v" == localhost ]] || { DETALHE="${PT:+o postfix atende em: ${v:-não lido}}${EN:+postfix listens on: ${v:-not read}}"; return 1; }
    fi
    v="$(ss -Hltn 2>/dev/null | awk '$4 ~ /:(25|465|587)$/ && $4 !~ /^(127\.|\[::1\])/ {print $4}' | paste -sd' ')"
    [[ -z "$v" ]] || { DETALHE="${PT:+correio escutando em $v}${EN:+mail listening on $v}"; return 1; }
}
a_correio_local() {
    tem postconf && [[ -f /etc/postfix/main.cf ]] || { nega UNKNOWN_MAIL_SERVER "${PT:+O servidor de correio daqui não é o postfix, o único que o ArmorL sabe ajustar.}${EN:+The mail server here is not postfix, the only one ArmorL can adjust.}" "${PT:+Na configuração dele, limite a escuta a 127.0.0.1.}${EN:+In its configuration, limit listening to 127.0.0.1.}"; return 1; }
    registra reinicia postfix.service - && guarda_arquivo /etc/postfix/main.cf && postconf -e 'inet_interfaces = loopback-only' || return 1
    systemctl try-restart postfix.service 2>/dev/null || true
}

# --- relógio ---
relogios_ligados() {
    local u e
    for u in chrony.service systemd-timesyncd.service ntpsec.service ntp.service openntpd.service; do
        existe_unidade "$u" || continue
        e="$(estado_unidade "$u")"
        [[ "$e" == alias* ]] || { [[ "$e" == enabled* || "$e" == *" active" ]] && printf '%s\n' "$u"; }
    done
    return 0
}
timesyncd_em_uso() { # não quando falta o serviço ou outro já cuida da hora
    local outro
    existe_unidade systemd-timesyncd.service || { DETALHE="${PT:+systemd-timesyncd não instalado}${EN:+systemd-timesyncd not installed}"; return 1; }
    outro="$(relogios_ligados | grep -v '^systemd-timesyncd' | paste -sd' ' || true)"
    [[ -z "$outro" ]] || { DETALHE="${PT:+a hora vem de $outro}${EN:+time comes from $outro}"; return 1; }
}
v_relogio_unico() {
    local lista=(); mapfile -t lista < <(relogios_ligados)
    ((${#lista[@]} == 1)) || { DETALHE="${PT:+ligados: ${lista[*]:-nenhum}}${EN:+on: ${lista[*]:-none}}"; return 1; }
}
a_relogio_unico() {
    local lista=() u fica
    mapfile -t lista < <(relogios_ligados)
    if ((${#lista[@]} == 0)); then
        for u in chrony.service systemd-timesyncd.service; do ! existe_unidade "$u" || { a_servico_ligado "$u"; return; }; done
        nega NO_TIME_SERVICE "${PT:+Nenhum serviço de hora está instalado.}${EN:+No time service is installed.}" "${PT:+Instale com sudo apt install chrony e aplique de novo.}${EN:+Install it with sudo apt install chrony and apply again.}"; return 1
    fi
    fica="${lista[0]}" # a lista já vem com o chrony na frente
    for u in "${lista[@]}"; do [[ "$u" == "$fica" ]] || desliga_unidade "$u" || return 1; done
}
v_timesyncd_ligado() { timesyncd_em_uso || return 2; v_servico_ligado systemd-timesyncd.service; }
a_timesyncd_ligado() { a_servico_ligado systemd-timesyncd.service; }

# --- sudo ---
# O Ubuntu 26.04 usa o sudo-rs, que recusa opções do sudo clássico e para de funcionar com
# arquivo inválido. Por isso nada entra no lugar antes de o visudo aceitar uma cópia.
sudoers_arquivos() {
    local f
    for f in /etc/sudoers /etc/sudoers-rs; do [[ ! -f "$f" ]] || printf '%s\n' "$f"; done
    for f in /etc/sudoers.d/*; do case "${f##*/}" in *.* | *~) ;; *) [[ ! -f "$f" ]] || printf '%s\n' "$f" ;; esac; done
}
sudoers_texto() { local f; while IFS= read -r f; do sed -E ':a;/\\$/{N;s/\\\n//;ba}' "$f"; echo; done < <(sudoers_arquivos) | sed -E '/^\s*#/d'; }
sudo_grava() { # sudo_grava <arquivo>  (conteúdo pela entrada padrão)
    local novo; novo="$(mktemp)" || return 1
    cat >"$novo"
    if tem visudo && visudo -cf "$novo" >/dev/null 2>&1; then escreve "$1" 440 <"$novo" || { rm -f -- "$novo"; return 1; }
    else rm -f -- "$novo"; nega VISUDO_REFUSED "${PT:+O visudo recusou a mudança em $1, e nada foi gravado.}${EN:+visudo refused the change in $1, and nothing was written.}" "${PT:+Rode sudo visudo -c: é provável que o arquivo já tenha um erro.}${EN:+Run sudo visudo -c: the file probably already has an error.}"; return 1; fi
    rm -f -- "$novo"
}
sudo_troca() { # sudo_troca <texto que identifica o arquivo> <expressão do sed>
    local f; while IFS= read -r f; do ! grep -qE "^[^#]*$1" "$f" || sed -E "/^\s*#/!$2" "$f" | sudo_grava "$f" || return 1; done < <(sudoers_arquivos)
}
tem_sudo() { tem sudo || { DETALHE="${PT:+sudo não instalado}${EN:+sudo not installed}"; return 1; }; }
v_sudo_instalado() { tem_sudo; }
a_sudo_instalado() { if [[ -n "$(apt-cache policy sudo-rs 2>/dev/null)" ]]; then a_pacote_instala sudo-rs; else a_pacote_instala sudo; fi; }
v_sudo_pty() {
    local t; tem_sudo || return 2
    t="$(sudoers_texto)"
    ! grep -qE '^\s*Defaults.*!use_pty\b' <<<"$t" || { DETALHE="${PT:+há !use_pty no sudoers}${EN:+there is !use_pty in sudoers}"; return 1; }
    grep -qE '^\s*Defaults\s+(.*[ ,])?use_pty\b' <<<"$t" || { DETALHE="${PT:+use_pty não definido}${EN:+use_pty not set}"; return 1; }
}
a_sudo_pty() {
    sudo_troca '!use_pty\b' 's/!use_pty\b/use_pty/g' || return 1
    ! v_sudo_pty || return 0
    { [[ ! -f "$SUDO_ARMOR" ]] || cat -- "$SUDO_ARMOR"; echo 'Defaults use_pty'; } | sudo_grava "$SUDO_ARMOR"
}
v_sudo_log() { # em arquivo do rsyslog, do próprio sudo ou no diário em disco
    local s; tem_sudo || return 2
    ! grep -qE '^\s*Defaults.*\blogfile\s*=' <<<"$(sudoers_texto)" || return 0
    if [[ "$(estado_unidade rsyslog.service)" == enabled* ]] && grep -vE '^\s*(#|\$)|authpriv\.none' <<<"$(rsyslog_texto)" | grep -E '(authpriv|\*)\.(\*|debug|info|notice)' >/dev/null; then return 0; fi
    s="$(ini_valor systemd/journald.conf Storage)"
    [[ "$s" == persistent || (-d /var/log/journal && "${s:-auto}" == auto) ]] || { DETALHE="${PT:+o uso do sudo não fica registrado em disco}${EN:+sudo usage is not logged to disk}"; return 1; }
}
a_sudo_log() {
    if ! tem rsyslogd; then a_journald Storage=persistent; return; fi
    printf '# armor\nauth,authpriv.*\t/var/log/auth.log\n' | rsyslog_grava /etc/rsyslog.d/60-armor-sudo.conf
}
v_sudo_senha() { tem_sudo || return 2; ! grep -qE '!authenticate\b' <<<"$(sudoers_texto)" || { DETALHE="${PT:+há !authenticate no sudoers}${EN:+there is !authenticate in sudoers}"; return 1; }; }
a_sudo_senha() {
    admin_com_senha || { nega NO_ADMIN_PASSWORD "${PT:+Ninguém do grupo sudo tem senha: exigir senha tiraria o sudo de todos.}${EN:+Nobody in the sudo group has a password: requiring one would take sudo away from everyone.}" "${PT:+Defina a senha de um administrador com passwd e aplique de novo.}${EN:+Set the password of an administrator with passwd and apply again.}"; return 1; }
    sudo_troca '!authenticate\b' '{s/(,\s*)?!authenticate\b//g;s/^(\s*Defaults\S*\s+),\s*/\1/;s/^\s*Defaults\S*\s*$//}'
}
v_sudo_tempo() {
    local v; tem_sudo || return 2
    while IFS= read -r v; do ((${v%%.*} >= 0 && ${v%%.*} <= $1)) && [[ "$v" != -* ]] || { DETALHE="timestamp_timeout = $v"; return 1; }; done < <(sudoers_texto | grep -oE 'timestamp_timeout\s*=\s*"?-?[0-9]+(\.[0-9]+)?' | grep -oE -- '-?[0-9.]+$' || true)
}
a_sudo_tempo() { sudo_troca 'timestamp_timeout' "s/(timestamp_timeout\s*=\s*\"?)(-[0-9.]+|1[6-9][0-9.]*|1[0-5][0-9][0-9.]*|[2-9][0-9][0-9.]*)/\1$1/g"; }

# --- PAM: opções do pam_unix ---
v_pam_sem_remember() { ! grep -qE '^[^#]*pam_unix\.so.*\bremember=' /etc/pam.d/common-* || { DETALHE="${PT:+pam_unix guarda senhas antigas por conta própria}${EN:+pam_unix keeps old passwords by itself}"; return 1; }; }
a_pam_sem_remember() {
    local f
    guarda_pam || return 1
    for f in /usr/share/pam-configs/*; do ! grep -qE 'pam_unix\.so.*\bremember=' "$f" || edita "$f" '/pam_unix\.so/s/\s+remember=[0-9]+//g' || return 1; done
    pam_atualiza unix
}
v_pam_senha_aprovada() {
    ! grep -qE '^password.*pam_unix\.so.*\buse_authtok\b' /etc/pam.d/common-password || return 0
    DETALHE="${PT:+pam_unix não usa a senha que já foi conferida}${EN:+pam_unix does not use the password that was already checked}"
    grep -qE '^password.*pam_(pwquality|pwhistory)\.so' /etc/pam.d/common-password || DETALHE="${PT:+nada confere a senha antes do pam_unix: aplique 5.3.2.3}${EN:+nothing checks the password before pam_unix: apply 5.3.2.3}"
    return 1
}
a_pam_senha_aprovada() {
    guarda_pam || return 1
    # Sem um módulo antes dele, use_authtok faria toda troca de senha falhar
    grep -qE '^password.*pam_(pwquality|pwhistory)\.so' /etc/pam.d/common-password || { nega DEPENDS_ON "${PT:+O pam_pwquality não está ligado, e é ele que confere a senha nova.}${EN:+pam_pwquality is not on, and it is the one that checks the new password.}" "${PT:+Aplique antes o 5.3.1.3 e o 5.3.2.3.}${EN:+Apply 5.3.1.3 and 5.3.2.3 first.}"; return 1; }
    edita /usr/share/pam-configs/unix '/^Password:/,/^[A-Za-z-]+:/{/use_authtok/!s/(pam_unix\.so.*)/\1 use_authtok/}' && pam_atualiza unix
}

# --- contas ---
admin_com_senha() { # alguém do grupo sudo consegue entrar com senha?
    local u; while IFS= read -r u; do [[ -z "$u" || "$(awk -F: -v u="$u" '$1 == u {print substr($2, 1, 1)}' /etc/shadow)" != '$' ]] || return 0; done < <(admins)
    return 1
}
admins() { getent group sudo admin | cut -d: -f4 | tr ',' '\n' || true; }
tranca_conta() { # guarda se a senha estava vazia, para a volta ser igual
    local s; s="$(awk -F: -v u="$1" '$1 == u {print ($2 == "" ? "vazia" : $2 ~ /^[!*]/ ? "trancada" : "cheia")}' /etc/shadow)"
    [[ "$s" == vazia || "$s" == cheia ]] || return 0
    registra tranca "$1" "$s" && usermod -L -- "$1"
}
v_troca_no_futuro() {
    DETALHE="$(awk -F: -v h="$(($(date +%s) / 86400))" '$2 ~ /^\$/ && $3 > h {print $1}' /etc/shadow | paste -sd' ')"
    [[ -z "$DETALHE" ]] || { DETALHE="${PT:+troca de senha datada do futuro: $DETALHE}${EN:+password change dated in the future: $DETALHE}"; return 1; }
}
a_troca_no_futuro() {
    local u d hoje; hoje=$(($(date +%s) / 86400))
    while read -r u d; do registra chage_data "$u" "$d" && chage -d "$hoje" -- "$u" || return 1; done < <(awk -F: -v h="$hoje" '$2 ~ /^\$/ && $3 > h {print $1, $3}' /etc/shadow)
}
sem_senha() { awk -F: -v q="$1" '$2 == "" && (q == "todos" || $1 == q) {print $1}' /etc/shadow; }
v_senha_vazia() { DETALHE="$(sem_senha "$1" | paste -sd' ')"; [[ -z "$DETALHE" ]] || { DETALHE="${PT:+sem senha: $DETALHE}${EN:+without password: $DETALHE}"; return 1; }; }
a_senha_vazia() {
    local u
    while IFS= read -r u; do
        if [[ "$u" == root ]] && ! admin_com_senha; then nega NO_ADMIN_PASSWORD "${PT:+Não tranquei o root: ninguém do grupo sudo tem senha para assumir.}${EN:+root was not locked: nobody in the sudo group has a password to take over.}" "${PT:+Defina a senha de um administrador com passwd e aplique de novo.}${EN:+Set the password of an administrator with passwd and apply again.}"; return 1; fi
        tranca_conta "$u" || return 1
    done < <(sem_senha "$1")
}
v_umask_root() { DETALHE="$(umask_frouxo /root/.profile /root/.bashrc /root/.bash_profile /root/.bash_login | paste -sd';')"; [[ -z "$DETALHE" ]]; }
a_umask_root() { local f; while read -r f _; do edita "$f" 's/^(\s*umask\s+[0-7]+.*)/# armor: \1/' || return 1; done < <(umask_frouxo /root/.profile /root/.bashrc /root/.bash_profile /root/.bash_login); }
servico_com_terminal() { # "conta<TAB>shell<TAB>uid" de conta de sistema que consegue abrir terminal
    local min; min="$(conf_valores /etc/login.defs UID_MIN | tail -n1)"
    awk -F: -v m="${min:-1000}" 'FNR == NR {if (/^\// && !/nologin$/) s[$0] = 1; next}
        ($3 < m + 0 || $3 == 65534) && $1 !~ /^(root|halt|sync|shutdown|nfsnobody)$/ && ($7 in s) {print $1 "\t" $7 "\t" $3}' /etc/shells /etc/passwd
}
v_servico_sem_terminal() { DETALHE="$(servico_com_terminal | cut -f1 | paste -sd' ')"; [[ -z "$DETALHE" ]] || { DETALHE="${PT:+com terminal: $DETALHE}${EN:+with a shell: $DETALHE}"; return 1; }; }
a_servico_sem_terminal() {
    local u s id admin="" falhou=0 nologin; nologin="$(command -v nologin)" || return 1
    while IFS=$'\t' read -r u s id; do
        if [[ "$id" == 0 ]] || grep -qxF -- "$u" <<<"$(admins)"; then admin+=" $u"; falhou=1; continue; fi
        registra shell "$u" "$s" && usermod -s "$nologin" -- "$u" && tranca_conta "$u" || falhou=1
    done < <(servico_com_terminal)
    [[ -z "$admin" ]] || nega ADMIN_ACCOUNT "${PT:+Não mexi em contas que administram a máquina:$admin.}${EN:+Accounts that administer the machine were not touched:$admin.}" "${PT:+Se a conta não precisa administrar, tire-a do grupo sudo e aplique de novo. Se o UID dela é 0, remova a conta.}${EN:+If the account does not need to administer, take it out of the sudo group and apply again. If its UID is 0, remove the account.}"
    return "$falhou"
}
sem_terminal_abertas() { # conta que não abre terminal, mas tem senha que funciona
    awk -F: 'FILENAME == "/etc/shells" {if (/^\// && !/nologin$/) s[$0] = 1; next} FILENAME == "/etc/passwd" {if ($1 != "root" && !($7 in s)) c[$1] = 1; next}
        ($1 in c) && $2 !~ /^[!*]/ {print $1}' /etc/shells /etc/passwd /etc/shadow
}
v_sem_terminal_trancada() { DETALHE="$(sem_terminal_abertas | paste -sd' ')"; [[ -z "$DETALHE" ]] || { DETALHE="${PT:+com senha válida: $DETALHE}${EN:+with a valid password: $DETALHE}"; return 1; }; }
a_sem_terminal_trancada() { local u; while IFS= read -r u; do tranca_conta "$u" || return 1; done < <(sem_terminal_abertas); }
v_senha_no_shadow() { DETALHE="$(awk -F: '$1 !~ /^[+-]/ && $2 != "x" {print $1}' /etc/passwd | paste -sd' ')"; [[ -z "$DETALHE" ]] || { DETALHE="${PT:+fora do /etc/shadow: $DETALHE}${EN:+outside /etc/shadow: $DETALHE}"; return 1; }; }
a_senha_no_shadow() { pwconv; } # sem volta de propósito: a senha não retorna ao arquivo que todos leem
v_grupo_shadow() {
    local g m p
    IFS=: read -r _ _ g m < <(getent group shadow) || { DETALHE="${PT:+grupo shadow não existe}${EN:+the shadow group does not exist}"; return 0; }
    p="$(awk -F: -v g="$g" '$4 == g {print $1}' /etc/passwd | paste -sd' ')"
    [[ -z "$m" ]] || DETALHE+="${PT:+membros: $m; }${EN:+members: $m; }"
    [[ -z "$p" ]] || DETALHE+="${PT:+grupo principal de: $p}${EN:+main group of: $p}"
    [[ -z "$DETALHE" ]]
}
a_grupo_shadow() {
    local u; while IFS= read -r u; do [[ -z "$u" ]] || { registra membro "$u" shadow && gpasswd -d "$u" shadow >/dev/null || return 1; }; done < <(getent group shadow | cut -d: -f4 | tr ',' '\n')
}
pastas_pessoais() { # "conta<TAB>pasta<TAB>modo<TAB>dono<TAB>grupo" fora do padrão; modo "-" quando não existe
    local u h s m d g
    while IFS=: read -r u _ _ _ _ h s; do
        [[ "$s" != */nologin && "$h" != / ]] && grep -qxF -- "$s" /etc/shells || continue
        if [[ ! -d "$h" ]]; then printf '%s\t%s\t-\t-\t-\n' "$u" "${h:--}"; continue; fi
        IFS=$'\t' read -r m d g < <(stat -Lc $'%a\t%U\t%G' -- "$h")
        (((8#$m & 8#027) == 0)) && [[ "$d" == "$u" ]] || printf '%s\t%s\t%s\t%s\t%s\n' "$u" "$h" "$m" "$d" "$g"
    done </etc/passwd
}
v_pastas_pessoais() { DETALHE="$(pastas_pessoais | awk -F'\t' -v x="${PT:+não existe}${EN:+does not exist}" -v e="${PT:+está}${EN:+is}" -v d="${PT:+de}${EN:+owned by}" '{print ($3 == "-" ? $1 ": " $2 " " x : $1 ": " $2 " " e " " $3 " " d " " $4)}' | paste -sd';')"; [[ -z "$DETALHE" ]]; }
a_pastas_pessoais() {
    local u h m d g alheias="" falhou=0
    while IFS=$'\t' read -r u h m d g; do
        if [[ "$d" != "$u" ]]; then alheias+=" $h ($u)"; falhou=1; continue; fi
        ajusta_modo "$h" 750 "$u" "$g" || falhou=1
    done < <(pastas_pessoais)
    [[ -z "$alheias" ]] || nega HOME_OWNER "${PT:+Pastas que não existem ou são de outra conta:$alheias.}${EN:+Folders that do not exist or belong to another account:$alheias.}" "${PT:+Crie a pasta ou corrija o dono com chown, e aplique de novo.}${EN:+Create the folder or fix the owner with chown, and apply again.}"
    return "$falhou"
}

# --- rsyslog ---
rsyslog_arquivos() { local f; for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do [[ ! -f "$f" ]] || printf '%s\n' "$f"; done; }
rsyslog_texto() { local f; while IFS= read -r f; do sed -E '/^\s*#/d' "$f"; echo; done < <(rsyslog_arquivos); }
rsyslog_grava() { # rsyslog_grava <arquivo>  (conteúdo pela entrada padrão); só fica se o rsyslog aceitar
    local velho=""
    registra reinicia rsyslog.service - || return 1
    if [[ -f "$1" ]]; then velho="$(mktemp)" && cp -a -- "$1" "$velho" || return 1; fi
    escreve "$1" || return 1
    if ! rsyslogd -N1 >/dev/null 2>&1; then
        if [[ -n "$velho" ]]; then cp -a -- "$velho" "$1"; rm -f -- "$velho"; else rm -f -- "$1"; fi
        nega RSYSLOG_REFUSED "${PT:+O rsyslog recusou a mudança em $1, e o arquivo voltou como estava.}${EN:+rsyslog refused the change in $1, and the file was put back as it was.}" "${PT:+Rode sudo rsyslogd -N1: é provável que a configuração já tenha um erro.}${EN:+Run sudo rsyslogd -N1: the configuration probably already has an error.}"; return 1
    fi
    [[ -z "$velho" ]] || rm -f -- "$velho"
    systemctl try-restart rsyslog.service 2>/dev/null || true
}
rsyslog_modos() { rsyslog_texto | sed -nE 's/^\s*\$FileCreateMode\s+([0-7]+).*/\1/p; s/^[^#]*\bfileCreateMode\s*=\s*"?([0-7]+).*/\1/Ip'; }
v_rsyslog_modo() {
    local v n=0
    tem rsyslogd || { DETALHE="${PT:+rsyslog não instalado}${EN:+rsyslog not installed}"; return 2; }
    while IFS= read -r v; do n=1; (((8#$v & ~8#640 & 8#7777) == 0)) || { DETALHE="FileCreateMode $v"; return 1; }; done < <(rsyslog_modos)
    ((n)) || { DETALHE="${PT:+FileCreateMode não definido}${EN:+FileCreateMode not set}"; return 1; }
}
a_rsyslog_modo() {
    local f v
    while IFS= read -r v; do
        (((8#$v & ~8#640 & 8#7777) != 0)) || continue
        while IFS= read -r f; do ! grep -qiE "^[^#]*FileCreateMode[^0-7]*$v\b" "$f" || sed -E "/^\s*#/!s/(FileCreateMode[^0-7]*)$v\b/\10640/I" "$f" | rsyslog_grava "$f" || return 1; done < <(rsyslog_arquivos)
    done < <(rsyslog_modos | sort -u)
    # shellcheck disable=SC2016  # $FileCreateMode é do rsyslog
    [[ -n "$(rsyslog_modos)" ]] || printf '# armor\n$FileCreateMode 0640\n' | rsyslog_grava /etc/rsyslog.d/00-armor.conf
}
readonly RSYSLOG_REDE='^\s*(module\(\s*load="?im(p?tcp|udp)\b|input\(\s*type="?im(p?tcp|udp)\b|\$ModLoad\s+im(p?tcp|udp)\b|\$(InputP?TCPServerRun|UDPServerRun)\b)'
v_rsyslog_remoto() {
    tem rsyslogd || { DETALHE="${PT:+rsyslog não instalado}${EN:+rsyslog not installed}"; return 2; }
    ! grep -qiE "$RSYSLOG_REDE" <<<"$(rsyslog_texto)" || { DETALHE="${PT:+recebe registros pela rede}${EN:+receives logs over the network}"; return 1; }
}
a_rsyslog_remoto() { local f; while IFS= read -r f; do ! grep -qiE "$RSYSLOG_REDE" "$f" || sed -E "s/$RSYSLOG_REDE/# armor: &/I" "$f" | rsyslog_grava "$f" || return 1; done < <(rsyslog_arquivos); }
v_journald_rsyslog() {
    local v
    tem rsyslogd || { DETALHE="${PT:+rsyslog não instalado}${EN:+rsyslog not installed}"; return 2; }
    v="$(ini_valor systemd/journald.conf ForwardToSyslog)"
    [[ "${v,,}" =~ ^(yes|true|on|1)$ ]] || { DETALHE="${PT:+ForwardToSyslog=${v:-não definido}}${EN:+ForwardToSyslog=${v:-not set}}"; return 1; }
}
a_journald_rsyslog() { # um arquivo de nome posterior ao nosso venceria: a linha contrária sai de cena
    local f
    for f in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do
        [[ ! -f "$f" ]] || ! grep -qE '^\s*ForwardToSyslog\s*=' "$f" || edita "$f" 's/^(\s*ForwardToSyslog\s*=.*)/# armor: \1/' || return 1
    done
    a_journald ForwardToSyslog=yes
}

# =============================================================================
# Relatório: um arquivo por dia
# =============================================================================
# Um .xlsx é um zip com XML dentro. Precisa do python3; sem ele, ou se algo falhar, as mesmas linhas saem em CSV.
monta_planilha() { # monta_planilha <linhas.csv> <xlsx> <idioma> <nomes> <evoluiu> <frase> <data> <níveis pendentes> <rótulo|texto...>
    python3 -I - "$@" <<'PLANILHA'
import csv, re, sys, zipfile
from xml.sax.saxutils import escape

origem, destino, idioma, nomes, evoluiu, frase, data, faltam_opcoes = sys.argv[1:9]
sobre = [s.split("|", 1) for s in sys.argv[9:]]
INGLES = idioma != "pt-BR"
NOMES = dict(x.split("\t", 1) for x in nomes.splitlines())  # nomes de resultado, parecer e dicas, no idioma da pessoa


def T(pt, en):
    return en if INGLES else pt


ESTILOS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<numFmts count="2"><numFmt numFmtId="164" formatCode="0.0%"/><numFmt numFmtId="165" formatCode="+0.0%;-0.0%;0.0%"/></numFmts>
<fonts count="15">
<font><sz val="10"/><color rgb="FF141414"/><name val="Arial"/></font>
<font><b/><sz val="20"/><color rgb="FFFFFFFF"/><name val="Arial"/></font>
<font><sz val="10"/><color rgb="FFFFFFFF"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Arial"/></font>
<font><b/><sz val="26"/><color rgb="FF003B5C"/><name val="Arial"/></font>
<font><sz val="9"/><color rgb="FF5F6B73"/><name val="Arial"/></font>
<font><b/><sz val="12"/><color rgb="FF003B5C"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF003B5C"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF2E6B34"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF6B5200"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF8F4700"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FFA3231A"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF4F5B63"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF005A82"/><name val="Arial"/></font>
<font><sz val="9"/><color rgb="FF141414"/><name val="Courier New"/></font>
</fonts>
<fills count="12">
<fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF003B5C"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF0078AC"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFF3F4F4"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFDFF0DF"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFFF3C4"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFDE0B8"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFF7D5D1"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFE6E9EB"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFD6EBF5"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFA9917"/><bgColor indexed="64"/></patternFill></fill>
</fills>
<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>
<border><left style="thin"><color rgb="FFD6D6D6"/></left><right style="thin"><color rgb="FFD6D6D6"/></right><top style="thin"><color rgb="FFD6D6D6"/></top><bottom style="thin"><color rgb="FFD6D6D6"/></bottom><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="29">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top"/></xf>
<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>
<xf numFmtId="0" fontId="2" fillId="2" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>
<xf numFmtId="0" fontId="0" fillId="11" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top"/></xf>
<xf numFmtId="0" fontId="3" fillId="3" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1" indent="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="top" wrapText="1" indent="1"/></xf>
<xf numFmtId="0" fontId="7" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1" indent="1"/></xf>
<xf numFmtId="1" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="164" fontId="7" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="164" fontId="4" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
<xf numFmtId="0" fontId="5" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top"/></xf>
<xf numFmtId="0" fontId="6" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>
<xf numFmtId="0" fontId="8" fillId="5" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="9" fillId="6" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="10" fillId="7" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="11" fillId="8" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="12" fillId="9" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="13" fillId="10" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="14" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1" indent="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="5" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="1" fontId="7" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="164" fontId="7" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="0" fontId="7" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="1" fontId="4" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1" indent="1"/></xf>
<xf numFmtId="0" fontId="3" fillId="3" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="6" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
<xf numFmtId="165" fontId="4" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
</cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>"""
NIVEIS = dict(zip(("baixo", "medio", "alto", "critico"), T(("Baixo", "Médio", "Alto", "Crítico"), ("Low", "Medium", "High", "Critical"))))
ESTILO = {"baixo": 12, "medio": 13, "alto": 14, "critico": 15, "Aplicado": 12, "Restaurado": 17, "Já conforme": 12, "Não aplicado": 14, "Falhou": 15,
          "Corrigir à mão": 13, "Não se aplica": 16, "Conferir à mão": 16, "Uso observado": 15, "Confirmar antes": 14, "Não verificado": 13, "Nenhum sinal": 12,
          "Sem verificação automática": 16, "Sem risco conhecido": 17}
PARECERES = ("Uso observado", "Confirmar antes", "Não verificado", "Sem verificação automática", "Nenhum sinal", "Sem risco conhecido")
# campo: título, largura e, no fim, 1 quando o texto pode passar da altura da linha
COLUNAS = {
    "Hora": (T("Hora", "Time"), 9), "Acao": (T("Ação", "Action"), 11),
    "Numero": (T("Número", "Number"), 13), "Impacto": (T("Impacto", "Impact"), 11), "Resultado": (T("Resultado", "Result"), 16), "Parecer": (T("Parecer", "Assessment"), 18),
    "Controle": (T("Controle", "Control"), 50), "ValorAnterior": (T("Como estava", "Before"), 28), "ValorAtual": (T("Como está", "Now"), 28),
    "ValorRecomendado": (T("Valor recomendado", "Recommended value"), 28), "PorQue": (T("Por quê", "Reason"), 40), "RiscoConhecido": (T("O que pode quebrar", "What may break"), 40),
    "Onde": (T("Onde", "Where"), 46, 1), "Secao": (T("Seção", "Section"), 32, 1), "Justificativa": (T("Por que este controle existe", "Why this control exists"), 70, 1),
    "Evidencia": (T("O que achei", "What was found"), 46), "Recomendacao": (T("O que fazer", "What to do"), 34), "Verificado": (T("Limites do que olhei", "Limits of the check"), 40, 1),
    "NaoVerificado": (T("O que não consegui olhar", "Could not check"), 34)}
CONTROLES = ("Numero", "Impacto", "Resultado", "Controle", "ValorAtual", "ValorRecomendado", "PorQue", "RiscoConhecido", "Onde", "Secao", "Justificativa")
PENDENTES = ("Numero", "Impacto", "Resultado", "Controle", "ValorAtual", "ValorRecomendado", "RiscoConhecido", "PorQue")
MUDANCAS = ("Numero", "Hora", "Acao", "Impacto", "Resultado", "Controle", "ValorAnterior", "ValorAtual", "RiscoConhecido", "PorQue", "Onde")
ANALISE = ("Numero", "Impacto", "Parecer", "Resultado", "Controle", "ValorAnterior", "ValorRecomendado", "RiscoConhecido", "Evidencia", "Recomendacao", "NaoVerificado", "Verificado", "Hora")
ABA = T("Controles", "Controls")
XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PAC = "http://schemas.openxmlformats.org/package/2006"
TIPO = "application/vnd.openxmlformats-officedocument.spreadsheetml"


def cel(ref, estilo, valor=None, formula=""):
    if valor is None:
        return f'<c r="{ref}" s="{estilo}"/>'
    if isinstance(valor, str):  # texto entra sempre como texto, nunca como fórmula
        limpo = escape(re.sub("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", "", valor[:30000]))
        return f'<c r="{ref}" s="{estilo}" t="inlineStr"><is><t xml:space="preserve">{limpo}</t></is></c>'
    return f'<c r="{ref}" s="{estilo}">{f"<f>{escape(formula)}</f>" if formula else ""}<v>{valor}</v></c>'


def linha(n, celulas, altura):
    return f'<row r="{n}" ht="{altura}" customHeight="1">{"".join(celulas)}</row>'


def folha(linhas, larguras, cor, vista, depois, paginas):
    colunas = "".join(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in enumerate(larguras, 1))
    return (f'{XML}<worksheet xmlns="{MAIN}"><sheetPr><tabColor rgb="FF{cor}"/><pageSetUpPr fitToPage="1"/></sheetPr><sheetViews>{vista}</sheetViews><cols>{colunas}</cols>'
            f'<sheetData>{"".join(linhas)}</sheetData>{depois}<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>'
            f'<pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="{paginas}"/></worksheet>')


def tabela(dados, colunas, cor, vazia=T("Nada por aqui.", "Nothing here.")):
    xml = [linha(1, [cel(f"{chr(65 + i)}1", 4, COLUNAS[c][0]) for i, c in enumerate(colunas)], 30)]
    for n, d in enumerate(dados, 2):
        alto, celulas = 1, []
        for i, c in enumerate(colunas):
            _, largura, *corta = COLUNAS[c]
            valor, estilo = d[c], 5 if corta else 25
            if c == "Numero":
                estilo = 6
            elif c in ("Impacto", "Resultado", "Parecer"):
                valor, estilo = (NIVEIS if c == "Impacto" else NOMES)[valor], ESTILO[valor]
            if not corta:
                alto = max(alto, int(len(valor) * 1.15 // largura) + 1)
            celulas.append(cel(f"{chr(65 + i)}{n}", estilo, valor))
        xml.append(linha(n, celulas, 134 if alto > 10 else 13 * alto + 6))
    if not dados:
        xml.append(linha(2, [cel("A2", 10, vazia)], 19))
    vista = ('<sheetView showGridLines="0" workbookViewId="0"><pane xSplit="1" ySplit="1" topLeftCell="B2" activePane="bottomRight" state="frozen"/>'
             '<selection pane="bottomRight" activeCell="B2" sqref="B2"/></sheetView>')
    return folha(xml, [COLUNAS[c][1] for c in colunas], cor, vista, f'<autoFilter ref="A1:{chr(64 + len(colunas))}{len(dados) + 1}"/>', 0)


class Resumo:
    def __init__(self, titulo, sub):
        self.xml, self.unioes = [], []
        for n, estilo, texto, altura in ((1, 1, titulo, 36), (2, 2, sub, 22), (3, 3, None, 4)):
            self.xml.append(linha(n, [cel(f"{c}{n}", estilo, texto if c == "B" else None) for c in "ABCDEFGHI"], altura))

    def add(self, n, celulas, altura):
        self.xml.append(linha(n, celulas, altura))

    def secao(self, n, texto):
        self.add(n, [cel(f"B{n}", 11, texto)], 24)

    def cartoes(self, rotulos, valores):
        self.add(5, [cel(f"{c}5", 10, r) for c, r in zip("BDF", rotulos)], 16)
        self.add(6, [cel(f"{c}6", e, v, f) for c, (e, v, f) in zip("BDF", valores)], 38)
        self.unioes += ["D6:E6", "F6:G6"]

    def larga(self, n, inicio, de, estilo, texto, altura):  # texto que ocupa de <de> até H
        self.unioes.append(f"{de}{n}:H{n}")
        self.add(n, inicio + [cel(f"{c}{n}", estilo, texto if c == de else None) for c in "BCDEFGH" if c >= de], altura)

    def par(self, n, rotulo, estilo_rotulo, texto, estilo):
        self.larga(n, [cel(f"B{n}", estilo_rotulo, rotulo)], "C", estilo, texto, 13 * (int(len(texto) * 1.15 // 92) + 1) + 6)

    def tempo(self, n, estilos, textos, altura):  # uma linha da lista de execuções: B, C a E, F e G, H
        self.unioes += [f"C{n}:E{n}", f"F{n}:G{n}"]
        partes = zip(("B", "CDE", "FG", "H"), estilos, textos)
        self.add(n, [cel(f"{c}{n}", e, t if c == letras[0] else None) for letras, e, t in partes for c in letras], altura)

    def fim(self, extra=""):
        unioes = "".join(f'<mergeCell ref="{u}"/>' for u in self.unioes)
        return folha(self.xml, (2.5, 27, 14, 14, 14, 14, 18, 18, 2.5), "003B5C", '<sheetView showGridLines="0" tabSelected="1" workbookViewId="0"/>',
                     f'<mergeCells count="{len(self.unioes)}">{unioes}</mergeCells>{extra}', 1)


def resumo_do_dia(execucoes, resumos, analisadas, itens):  # a primeira aba, para quem só vai ler uma página
    topo, fim, soma = len(execucoes) + 13, len(itens) + 1, [0, 0, 0]  # as contas ficam abaixo da lista de execuções, que cresce
    total = topo + 5
    # "subiu de 61,0% para 83,5%": o primeiro número é o do começo do dia. Quando ficou igual, há um só
    antes = {}
    for x in resumos if evoluiu else []:
        numeros = re.findall(r"([\d.,]+)%", x["Resultado"])
        antes[x["Impacto"]] = float(numeros[0].replace(",", ".")) / 100 if numeros else 0
    col = "H" if evoluiu else "G"  # sem antes e depois, G e H viram uma coluna só
    r = Resumo(T("Relatório do hardening", "Hardening report"), f'{itens[0]["Maquina"]}  |  {itens[0]["Baseline"]}  |  {data}, {T("até as", "as of")} {execucoes[-1]["Hora"]}')
    r.larga(4, [], "B", 27, frase, 46 if len(frase) > 85 else 30)
    linhas = []
    for n, (nivel, rotulo) in enumerate(NIVEIS.items(), topo + 1):
        res = [i["Resultado"] for i in itens if i["Impacto"] == nivel]
        ok, fora = sum(x in ("Aplicado", "Já conforme") for x in res), sum(x in ("Não se aplica", "Conferir à mão") for x in res)
        soma = [soma[0] + len(res), soma[1] + ok, soma[2] + fora]
        valem = len(res) - fora

        def conta(um, outro, n=n):  # SUMPRODUCT em vez de COUNTIFS: o OpenOffice não tem COUNTIFS
            return f'SUMPRODUCT(({ABA}!$B$2:$B${fim}=$B{n})*(({ABA}!$C$2:$C${fim}="{NOMES[um]}")+({ABA}!$C$2:$C${fim}="{NOMES[outro]}")))'
        celulas = [cel(f"B{n}", ESTILO[nivel], rotulo), cel(f"C{n}", 7, len(res), f"COUNTIF({ABA}!$B$2:$B${fim},$B{n})"), cel(f"D{n}", 7, ok, conta("Aplicado", "Já conforme")),
                   cel(f"E{n}", 7, valem - ok, f"C{n}-D{n}-F{n}"), cel(f"F{n}", 7, fora, conta("Não se aplica", "Conferir à mão"))]
        celulas += [cel(f"G{n}", 8, antes[nivel])] if evoluiu else []
        celulas += [cel(f"{col}{n}", 8, ok / valem if valem else 0, f"IF(C{n}=F{n},0,D{n}/(C{n}-F{n}))")]
        linhas.append((n, celulas + ([] if evoluiu else [cel(f"H{n}", 8)]), 20))
    valem, n = soma[0] - soma[2], total
    geral = soma[1] / valem if valem else 0
    celulas = [cel(f"B{n}", 23, "Total")] + [cel(f"{c}{n}", 21, v, f"SUM({c}{topo + 1}:{c}{topo + 4})") for c, v in zip("CDEF", (soma[0], soma[1], valem - soma[1], soma[2]))]
    celulas += [cel(f"G{n}", 22, antes["todos"])] if evoluiu else []
    celulas += [cel(f"{col}{n}", 22, geral, f"IF(C{n}=F{n},0,D{n}/(C{n}-F{n}))")]
    linhas.append((n, celulas + ([] if evoluiu else [cel(f"H{n}", 22)]), 22))
    if evoluiu:
        r.cartoes(T(("NO COMEÇO DO DIA", "AGORA", "EVOLUÇÃO, EM PONTOS"), ("START OF THE DAY", "NOW", "CHANGE, IN POINTS")),
                  ((9, antes["todos"], f"G{n}"), (9, geral, f"H{n}"), (28, geral - antes["todos"], f"H{n}-G{n}")))
        pontas = T(("Como estava", "Como está"), ("Before", "Now"))
    else:
        r.cartoes(T(("ADESÃO À BASELINE", "CONFORMES", "FALTA ATENDER"), ("BASELINE COMPLIANCE", "COMPLIANT", "STILL MISSING")),
                  ((9, geral, f"G{n}"), (24, soma[1], f"D{n}"), (24, valem - soma[1], f"E{n}")))
        pontas = (T("Adesão", "Compliance"), None)
        r.unioes += [f"G{i}:H{i}" for i in range(topo, total + 1)]

    r.secao(8, T("O que foi feito no dia", "What was done during the day"))
    r.tempo(9, (4, 4, 26, 26), T(("Hora e ação", "O que aconteceu", "Adesão", "Restore volta para"), ("Time and action", "What happened", "Compliance", "Restore goes back to")), 24)
    for n, e in enumerate(execucoes, 10):
        textos = (f'{e["Hora"]}  {e["Acao"]}', e["PorQue"], e["Resultado"], e["Backup"])
        r.tempo(n, (6, 25, 7, 7), textos, 13 * max(int(len(t) * 1.15 // w) + 1 for t, w in zip(textos, (26, 40))) + 8)
    r.larga(topo - 3, [], "B", 20, T("O Check mede a adesão e salva o backup. O Restore volta ao Check anterior ao Apply e desfaz tudo o que foi aplicado depois dele. "
                                     "Para poder desfazer só um nível, rode um Check antes de aplicar cada um.",
                                     "Check measures compliance and saves the backup. Restore goes back to the Check before Apply and undoes everything applied after it. "
                                     "To be able to undo a single level, run Check before applying each one."), 30)

    r.secao(topo - 1, T("Como a máquina está, por nível de impacto", "How the machine is, by impact level"))
    titulos = T(("Controles", "Conformes", "Falta atender", "Fora da conta"), ("Controls", "Compliant", "Still missing", "Not counted")) + pontas
    r.add(topo, [cel(f"B{topo}", 4, T("Impacto", "Impact"))] + [cel(f"{c}{topo}", 26, t) for c, t in zip("CDEFGH", titulos)], 24)
    for x in linhas:
        r.add(*x)
    n = total + 1
    r.larga(n, [], "B", 20, T('Impacto é o risco de quebrar algo ao aplicar. "Fora da conta" é o que não existe nesta máquina ou precisa de conferência à mão.',
                              'Impact is the risk of breaking something when applied. "Not counted" is what does not exist on this machine or needs a manual check.'), 30)

    if analisadas:
        n += 2
        r.secao(n, T("O que pode quebrar, pelo Analyze", "What may break, from Analyze"))
        n += 1
        r.larga(n, [cel(f"B{n}", 4, T("Parecer", "Assessment")), cel(f"C{n}", 26, ABA)], "D", 4, T("O que fazer", "What to do"), 24)
        for p in PARECERES:
            n += 1
            quantos = sum(i["Parecer"] == p for i in analisadas)
            r.larga(n, [cel(f"B{n}", ESTILO[p], NOMES[p]), cel(f"C{n}", 7, quantos, f"COUNTIF('{T('Análise', 'Analysis')}'!$C$2:$C${len(analisadas) + 1},B{n})")], "D", 25, NOMES["dica " + p], 30)
        for p, rotulo, opcao in (("Uso observado", T("Deve quebrar, exclua", "Likely to break, exclude"), "--exclude "), ("Confirmar antes", T("Você decide se exclui", "Your call to exclude"), "")):
            ids = [i["Numero"] for i in analisadas if i["Parecer"] == p and i["Resultado"] != "Aplicado"]  # o que já foi aplicado não precisa mais de sugestão
            if ids:
                n += 1
                r.par(n, rotulo, 6, opcao + ",".join(ids), 18)
        n += 1
        r.larga(n, [], "B", 20, T("Nenhum sinal não é garantia: o que só roda no fim do mês pode não aparecer aqui. Faça o piloto antes de expandir.",
                                  "No sign of use is no guarantee: what only runs at month end may not show up here. Run a pilot before rolling out."), 30)

    n += 2
    r.secao(n, T("O que ainda dá para aplicar", "What can still be applied"))
    n += 1
    if faltam_opcoes:
        r.larga(n, [cel(f"B{n}", 4, T("Impacto", "Impact")), cel(f"C{n}", 26, T("Pendentes", "Pending"))], "D", 4, T("Comando: aplica só os pendentes do nível", "Command: applies only what is pending in the level"), 24)
        for f in faltam_opcoes.split("\n"):
            n += 1
            nivel, quantos, comando = f.split("|", 2)
            r.larga(n, [cel(f"B{n}", ESTILO[nivel], NIVEIS[nivel]), cel(f"C{n}", 7, int(quantos))], "D", 18, comando, 32)
    else:
        r.add(n, [cel(f"B{n}", 19, T("Nada pendente.", "Nothing pending."))], 18)
    n += 2
    r.secao(n, T("Sobre este relatório", "About this report"))
    for nome, texto in sobre:
        n += 1
        r.par(n, nome, 6, texto, 25)
    n += 2
    r.secao(n, T("Como ler o resultado", "How to read the result"))
    for nome, texto in (("Já conforme", T("A máquina já atendia ao controle.", "The machine already met the control.")),
                        ("Aplicado", T("Ajustado hoje pelo ArmorL, e continua valendo na última leitura.", "Adjusted today by ArmorL, and still in effect at the last reading.")),
                        ("Restaurado", T("Voltou ao valor que estava no backup.", "Back to the value saved in the backup.")),
                        ("Não aplicado", T("Ainda não atende. A aba Pendentes diz o motivo.", "Not met yet. The Pending sheet gives the reason.")),
                        ("Falhou", T("Tentei e não ficou. O motivo está na coluna Por quê e no execution.log.", "Tried, but it did not stay. The reason is in the Reason column and in execution.log.")),
                        ("Não se aplica", T("O recurso não existe nesta máquina.", "The feature does not exist on this machine.")),
                        ("Corrigir à mão", T("Não atende, e o ArmorL só aponta. A aba Pendentes diz como resolver.", "Not met, and ArmorL only points it out. The Pending sheet says how to fix it.")),
                        ("Conferir à mão", T("O ArmorL não sabe conferir. A aba Controles diz onde olhar.", "ArmorL cannot check it. The Controls sheet says where to look."))):
        if any(i["Resultado"] == nome for i in itens):
            n += 1
            r.par(n, NOMES[nome], ESTILO[nome], texto, 25)
    return r.fim(f'<conditionalFormatting sqref="{col}{topo + 1}:{col}{total}"><cfRule type="dataBar" priority="1"><dataBar><cfvo type="num" val="0"/><cfvo type="num" val="1"/><color rgb="FF8CC6E0"/></dataBar></cfRule></conditionalFormatting>')


with open(origem, encoding="utf-8", newline="") as f:
    lidas = {}
    for x in csv.DictReader(f, delimiter=";"):
        lidas.setdefault(x["Aba"], []).append(x)
itens, mudancas, analisadas = lidas["Controles"], lidas.get("Mudanças", []), lidas.get("Análise", [])
faltam = [i for nivel in NIVEIS for i in itens if i["Impacto"] == nivel and i["Resultado"] in ("Não aplicado", "Falhou", "Corrigir à mão", "Restaurado")]
abas = {T("Resumo", "Summary"): resumo_do_dia(lidas["Execuções"], lidas["Resumo"], analisadas, itens)}
if mudancas:
    abas[T("Mudanças", "Changes")] = tabela(mudancas, MUDANCAS, "6CB33F")
if analisadas:
    abas[T("Análise", "Analysis")] = tabela(analisadas, ANALISE, "FA9917")
abas[T("Pendentes", "Pending")] = tabela(faltam, PENDENTES, "FA9917", T("Nada pendente.", "Nothing pending."))
abas[ABA] = tabela(itens, CONTROLES, "0078AC")
n = range(1, len(abas) + 1)
partes = {
    "[Content_Types].xml": f'{XML}<Types xmlns="{PAC}/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
    f'<Override PartName="/xl/workbook.xml" ContentType="{TIPO}.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="{TIPO}.styles+xml"/>'
    + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="{TIPO}.worksheet+xml"/>' for i in n) + "</Types>",
    "_rels/.rels": f'{XML}<Relationships xmlns="{PAC}/relationships"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
    "xl/workbook.xml": f'{XML}<workbook xmlns="{MAIN}" xmlns:r="{REL}"><sheets>' + "".join(f'<sheet name="{a}" sheetId="{i}" r:id="rId{i}"/>' for i, a in zip(n, abas)) + "</sheets><definedNames>"
    + "".join(f"<definedName name=\"_xlnm.Print_Titles\" localSheetId=\"{i - 1}\">'{a}'!$1:$1</definedName>" for i, a in zip(n, abas) if i > 1) + '</definedNames><calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>',
    "xl/_rels/workbook.xml.rels": f'{XML}<Relationships xmlns="{PAC}/relationships">' + "".join(f'<Relationship Id="rId{i}" Type="{REL}/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in n)
    + f'<Relationship Id="rId99" Type="{REL}/styles" Target="styles.xml"/></Relationships>',
    "xl/styles.xml": ESTILOS,
    **{f"xl/worksheets/sheet{i}.xml": x for i, x in zip(n, abas.values())},
}
with zipfile.ZipFile(destino, "w", zipfile.ZIP_DEFLATED) as z:
    for nome, texto in partes.items():
        z.writestr(nome, texto)
PLANILHA
}
linha_csv() { # campos entre aspas, separados por ponto e vírgula
    local c saida=""
    for c in "$@"; do c="${c//$'\n'/ }"; saida+="${saida:+;}\"${c//\"/\"\"}\""; done
    printf '%s\n' "$saida"
}
# --- relatório do dia ---
# Cada execução deixa um bloco em historico/<dia>.txt, e o relatório do dia é refeito a partir deles: um .xlsx não
# aceita acréscimo. Situação, resultado e ação ficam em código; títulos e textos vêm da tabela de controles.
#   E  a execução      R  a adesão de cada nível, antes e agora      C  a situação de cada controle
#   M  o que mudou     A  o parecer do Analyze                       F  o fim: bloco sem ele foi cortado e não conta
# Os campos são separados pelo caractere 31, que não aparece em texto: o read juntaria tabulações seguidas.
bloco() { local c saida=""; for c in "$@"; do saida+="${c//[[:cntrl:]]/ }"$'\037'; done; printf '%s\n' "${saida%?}"; }
conta() { if (($1 == 1)); then printf '%s %s' "$1" "$2"; else printf '%s %s' "$1" "$3"; fi; } # conta <número> <um> <vários>
valor_lido() { # valor_lido <situação> <achado>: define LIDO, o que mostrar como valor do controle
    LIDO="${2%; }"; [[ -n "$LIDO" || "$1" != conforme ]] || LIDO="${PT:+conforme o recomendado}${EN:+as recommended}"
}
guarda_execucao() { # guarda_execucao [1 quando parou no meio, sem saber como a máquina ficou]
    local id n antes LIDO ONDE VALOR ok="" tot="" parou="${1:-}"
    NO_HISTORICO=1
    [[ -d "$RAIZ_FIXA/historico" ]] || mkdir -m 700 -- "$RAIZ_FIXA/historico" || return 1
    {
        echo # um bloco anterior cortado não pode emendar com este
        bloco E "$HOSTNAME" "$HORA" "$ACAO" "$ESCOLHIDO" "$DE_FORA" "$DIAS" "${SAIDA[backup]}" "$FOTO_NOVA" "$parou" "${SAIDA[falhas]}"
        if [[ -z "$parou" ]]; then
            for n in todos "${NIVEIS[@]}"; do
                [[ -z "$EVOLUIU" ]] || { adesao "$n" ANTES; ok="$AD_OK"; tot="$AD_TOT"; }
                adesao "$n" SITUACAO; bloco R "$n" "$ok" "$tot" "$AD_OK" "$AD_TOT"
            done
            for id in "${TODOS[@]}"; do bloco C "$id" "${SITUACAO[$id]}" "${ACHADO[$id]}"; done
            for n in "${NIVEIS[@]}"; do for id in "${TODOS[@]}"; do
                [[ "${NIVEL[$id]}" == "$n" && -n "${FEITO[$id]:-}" ]] || continue
                valor_lido "${ANTES[$id]}" "${ACHADO_ANTES[$id]}"; antes="$LIDO"
                valor_lido "${SITUACAO[$id]}" "${ACHADO[$id]}"
                [[ "${FEITO[$id]}" != Aplicado* ]] || { descreve "${TIPO[$id]}" "${ARGS[$id]}"; LIDO="$VALOR"; }
                bloco M "$id" "${FEITO[$id]%%|*}" "$antes" "$LIDO" "${FEITO[$id]#*|}"
            done; done
            for id in "${TODOS[@]}"; do [[ -z "${PARECER[$id]:-}" ]] || bloco A "$id" "${PARECER[$id]}" "${ACHADO[$id]%; }" "${EVIDENCIA[$id]}" "${SEM_LER[$id]}" "${LIMITES[$id]}"; done
        fi
        bloco F
    } >>"$RAIZ_FIXA/historico/$DIA.txt"
}

texto_execucao() { # o que aconteceu, em uma linha; usa as variáveis de le_dia
    local sem_falha="${PT:+nenhuma falha}${EN:+no failures}"
    ((falhas == 0)) || sem_falha="${PT:+$falhas com falha}${EN:+$falhas failed}"
    if [[ -n "$parou" ]]; then printf '%s' "${PT:+Parou no meio. Rode o Check para ver como ficou; para desfazer, use o Restore.}${EN:+Stopped halfway. Run Check to see how it was left; to undo it, use Restore.}"; return 0; fi
    case "$acao" in
        check) if ((nova)); then printf '%s' "${PT:+Foto e backup $foto}${EN:+Snapshot and backup $foto}"; else printf '%s' "${PT:+Nada mudou desde o backup $foto}${EN:+Nothing changed since backup $foto}"; fi ;;
        analyze) printf '%s, %s, %s' "$(conta "$olhados" "${PT:+mudaria}${EN:+would change}" "${PT:+mudariam}${EN:+would change}")" \
            "$(conta "$quebram" "${PT:+deve quebrar algo}${EN:+likely to break something}" "${PT:+devem quebrar algo}${EN:+likely to break something}")" "$duvidas ${PT:+a confirmar}${EN:+to confirm}" ;;
        apply)
            if ((feitos + falhas == 0)); then printf '%s' "${PT:+Nada a aplicar na seleção}${EN:+Nothing to apply in the selection}"; return 0; fi
            printf '%s, %s' "$(conta "$feitos" "${PT:+aplicado}${EN:+applied}" "${PT:+aplicados}${EN:+applied}")" "$sem_falha"
            ((de_fora == 0)) || printf ', %s' "$de_fora ${PT:+de fora}${EN:+left out}"
            ((!nova)) || printf '%s' "${PT:+. Sem Check antes, a foto foi tirada na hora}${EN:+. With no Check before, the snapshot was taken on the spot}" ;;
        restore) printf '%s, %s' "$(conta "$feitos" "${PT:+voltou ao que era}${EN:+went back to what it was}" "${PT:+voltaram ao que eram}${EN:+went back to what they were}")" "$sem_falha" ;;
    esac
}
le_dia() { # le_dia <dia>: enche as variáveis D_* de salva_dia; falha quando nenhuma execução do dia leu a máquina
    local t a b c d e f g h i j n=-1 id pct hora="" acao="" foto="" nova=0 parou="" falhas=0 feitos=0 olhados=0 quebram=0 duvidas=0 de_fora=0
    while IFS=$'\037' read -r t a b c d e f g h i j; do
        case "$t" in
            E)  n=$((n + 1)); hora="$b"; acao="$c"; foto="$g"; nova="${h:-0}"; parou="$i"; falhas="${j:-0}"; feitos=0; olhados=0; quebram=0; duvidas=0; de_fora=0
                D_HORA[n]="$hora"; D_ACAO[n]="${acao^}${d:+ $d}"; D_ADESAO[n]="-"; D_VOLTA[n]="-"
                [[ "$acao" != apply || -z "$foto" ]] || D_VOLTA[n]="$foto"
                [[ "$acao" != analyze ]] || D_DIAS="$f"
                for id in ${e//,/ }; do
                    de_fora=$((de_fora + 1)); D_EXCLUIDO[$id]="$hora"
                    # Vale a última decisão: quem deixou de fora depois não quer mais saber da falha ou da volta de antes
                    [[ "${D_MUDOU[$id]:-Aplicado}" == Aplicado* ]] || unset "D_MUDOU[$id]"
                done ;;
            R)  [[ -n "$a" && "$b$c$d$e" =~ ^[0-9]+$ ]] || continue
                D_INICIO[$a]="${D_INICIO[$a]:-${b:-$d} ${c:-$e}}"; D_FIM[$a]="$d $e"
                [[ "$a" == todos ]] || continue
                texto_adesao "$d" "$e"; [[ "$AD_PCT" != null ]] || continue
                D_ADESAO[n]="$AD_VISTO"
                [[ -n "$b" ]] || continue
                pct="$AD_VISTO"; texto_adesao "$b" "$c"; D_ADESAO[n]="$AD_VISTO → $pct" ;;
            C)  [[ -n "$a" ]] || continue
                D_SITUACAO[$a]="$b"; D_ACHADO[$a]="$c"; D_FOTO="$foto"; D_LEITURA="$hora" ;;
            M)  [[ -n "$a" && -n "$b" && -n "${TIPO[$a]:-}" ]] || continue
                D_MUDOU[$a]="$b"$'\037'"$hora"$'\037'"$e"; D_SOMA[$b]=$((${D_SOMA[$b]:-0} + 1)); [[ "$b" == Falhou ]] || feitos=$((feitos + 1))
                D_MUDANCAS+=("$a"$'\037'"$hora"$'\037'"${acao^}"$'\037'"$b"$'\037'"$c"$'\037'"$d"$'\037'"$e"$'\037'"$foto") ;;
            A)  [[ -n "$a" && -n "${TIPO[$a]:-}" ]] || continue
                D_ANALISE[$a]="$hora"$'\037'"$b"$'\037'"$c"$'\037'"$d"$'\037'"$e"$'\037'"$f"; olhados=$((olhados + 1))
                case "$b" in Uso*) quebram=$((quebram + 1)) ;; Confirmar*) duvidas=$((duvidas + 1)) ;; esac ;;
            F)  D_TEXTO[n]="$(texto_execucao)" ;;
        esac
    done < <(awk -F'\037' -v m="$HOSTNAME" '$1 == "E" {b = ""; vale = ($2 == m)} vale {b = b $0 "\n"} $1 == "F" {if (vale) printf "%s", b; vale = 0}' "$RAIZ_FIXA/historico/$1.txt")
    ((${#D_SITUACAO[@]}))
}

resultados_do_dia() { # define D_RESULTADO e D_PORQUE de cada controle, pela última leitura do dia
    local id res hora porque n
    for id in "${TODOS[@]}"; do
        res=""; hora=""; porque=""; n="${NIVEL[$id]}"
        IFS=$'\037' read -r res hora porque <<<"${D_MUDOU[$id]:-}" || true
        case "${D_SITUACAO[$id]:-}" in
            "") continue ;; # controle que não existia na versão que leu a máquina
            conforme)
                if [[ "$res" == Aplicado ]]; then porque="${PT:+Aplicado às $hora.}${EN:+Applied at $hora.} $porque"
                else res="Já conforme"; porque="${PT:+O controle $id já era atendido.}${EN:+Control $id was already met.}"; fi ;;
            pendente)
                case "$res" in
                    Falhou | Restaurado) porque="$hora: $porque" ;;
                    Aplicado) res="Não aplicado"; porque="${PT:+Foi aplicado às $hora, mas não ficou. Outra ferramenta ou arquivo pode mandar neste item, como Ansible, Landscape ou cloud-init.}${EN:+It was applied at $hora, but it did not stay. Another tool or file may control this item, such as Ansible, Landscape or cloud-init.}" ;;
                    *) res="Não aplicado"
                        if [[ -n "${D_EXCLUIDO[$id]:-}" ]]; then porque="${PT:+Excluído por quem executou às ${D_EXCLUIDO[$id]}, com --exclude ou sem marcar no modo interativo.}${EN:+Excluded by whoever ran it at ${D_EXCLUIDO[$id]}, with --exclude or by not selecting it in interactive mode.}"
                        else porque="${PT:+Pendente: não atende ao valor recomendado (nível $n).}${EN:+Pending: it does not meet the recommended value (${NOMES[$n]} level).}"; fi ;;
                esac ;;
            manual) res="Conferir à mão"; porque="${PT:+O ArmorL não sabe conferir este.}${EN:+ArmorL cannot check this one.} ${MOTIVO[$id]}" ;;
            "a mao") res="Corrigir à mão"; porque="${PT:+O ArmorL confere, mas não corrige sozinho. Como resolver:}${EN:+ArmorL checks it but does not fix it by itself. How to fix:} ${MOTIVO[$id]}" ;;
            *) res="Não se aplica"; porque="${PT:+O recurso não existe nesta máquina.}${EN:+The feature does not exist on this machine.}" ;;
        esac
        D_RESULTADO[$id]="$res"; D_PORQUE[$id]="$porque"
    done
}

# As linhas do relatório, com a coluna Aba dizendo de qual aba é cada uma. "interno" é para montar o Excel; "exibido"
# é o CSV que a pessoa vai abrir, com o nome das colunas, do nível e do resultado no idioma dela.
linhas_do_dia() { # linhas_do_dia <interno|exibido>
    local modo="$1" n id i p a b ONDE VALOR LIDO campos=(Aba Data Hora Maquina Baseline Acao Numero Secao Controle Impacto Resultado Parecer Onde ValorAnterior ValorAtual ValorRecomendado PorQue Evidencia Verificado NaoVerificado Recomendacao RiscoConhecido Justificativa Backup)
    local -A K=()
    emite() { # emite <aba> [controle]: a linha com o que está em K e o que a tabela diz do controle
        local c v valores=()
        K[Aba]="$1"; K[Data]="$D_DIA"; K[Maquina]="$HOSTNAME"; K[Baseline]="$BASELINE"
        if [[ -n "${2:-}" ]]; then
            descreve "${TIPO[$2]}" "${ARGS[$2]}"
            K[Numero]="$2"; K[Secao]="${SECAO[$2]}"; K[Controle]="${TITULO[$2]}"; K[Impacto]="${NIVEL[$2]}"; K[Onde]="$ONDE"; K[ValorRecomendado]="$VALOR"; K[Justificativa]="${JUSTIFICATIVA[$2]}"
            # Sem a_* o motivo da tabela não é risco: é como resolver
            ! declare -F "a_${TIPO[$2]}" >/dev/null || K[RiscoConhecido]="${MOTIVO[$2]}"
            [[ "$1" != Controles || "${K[Resultado]}" != Aplicado ]] || K[ValorAtual]="$VALOR"
        fi
        for c in "${campos[@]}"; do
            v="${K[$c]:-}"
            [[ "$modo" == interno || -z "$v" || " Aba Numero Impacto Resultado Parecer " != *" $c "* ]] || v="${NOMES[$v]:-$v}"
            valores+=("$v")
        done
        linha_csv "${valores[@]}"; K=()
    }
    if [[ "$modo" == interno || -n "$PT" ]]; then (IFS=';'; echo "${campos[*]}")
    else echo 'Sheet;Date;Time;Machine;Baseline;Action;Number;Section;Control;Impact;Result;Assessment;Where;ValueBefore;ValueNow;RecommendedValue;Reason;Evidence;Checked;NotChecked;Recommendation;KnownRisk;Rationale;Backup'; fi
    for n in todos "${NIVEIS[@]}"; do
        read -r a b <<<"${D_FIM[$n]:-0 0}"; texto_adesao "$a" "$b"; K[Resultado]="$AD_TEXTO"
        # shellcheck disable=SC2086 # são dois números separados por espaço
        [[ -z "$D_EVOLUIU" ]] || { texto_evolucao ${D_INICIO[$n]:-0 0} "$a" "$b"; K[Resultado]="$EVOLUCAO"; }
        K[Numero]=RESUMO; K[Controle]="${PT:+Adesão à baseline}${EN:+Baseline compliance}"; K[Impacto]="$n"; emite Resumo
    done
    for i in "${!D_HORA[@]}"; do
        K[Hora]="${D_HORA[$i]}"; K[Acao]="${D_ACAO[$i]}"; K[PorQue]="${D_TEXTO[$i]}"; K[Resultado]="${D_ADESAO[$i]}"; K[Backup]="${D_VOLTA[$i]}"; emite Execuções
    done
    for i in "${D_MUDANCAS[@]}"; do
        IFS=$'\037' read -r id 'K[Hora]' 'K[Acao]' 'K[Resultado]' 'K[ValorAnterior]' 'K[ValorAtual]' 'K[PorQue]' 'K[Backup]' <<<"$i"
        emite Mudanças "$id"
    done
    for p in "Uso observado" "Confirmar antes" "Não verificado" "Sem verificação automática" "Nenhum sinal" "Sem risco conhecido"; do
        for id in "${TODOS[@]}"; do
            [[ "${D_ANALISE[$id]:-}" == *$'\037'"$p"$'\037'* ]] || continue
            IFS=$'\037' read -r 'K[Hora]' 'K[Parecer]' 'K[ValorAnterior]' 'K[Evidencia]' 'K[NaoVerificado]' 'K[Verificado]' <<<"${D_ANALISE[$id]}"
            K[Resultado]="${D_RESULTADO[$id]:-}"; K[Recomendacao]="${DICAS[$p]}"; emite Análise "$id"
        done
    done
    for id in "${TODOS[@]}"; do
        [[ -n "${D_RESULTADO[$id]:-}" ]] || continue
        valor_lido "${D_SITUACAO[$id]}" "${D_ACHADO[$id]}"
        K[Hora]="$D_LEITURA"; K[Resultado]="${D_RESULTADO[$id]}"; K[ValorAtual]="$LIDO"; K[PorQue]="${D_PORQUE[$id]}"; K[Backup]="$D_FOTO"; emite Controles "$id"
    done
}

troca_arquivo() { # troca_arquivo <novo> <destino>: de uma vez só, e quem está com o antigo aberto continua com ele inteiro
    local ao_lado; ao_lado="$(mktemp -- "$2.XXXXXX")" || return 1
    if cat -- "$1" >"$ao_lado" && mv -fT -- "$ao_lado" "$2"; then return 0; fi
    unlink "$ao_lado"; return 1
}
soma_na_frase() { # soma_na_frase <quantos> <um> <vários>: "6 controles aplicados, 3 restaurados", em partes
    if (($1 == 0)); then return 0; fi
    if [[ -n "$partes" ]]; then partes+=", $(conta "$@")"; else partes="$(conta "$1" "${PT:+controle}${EN:+control} $2" "${PT:+controles}${EN:+controls} $3")"; fi
}
salva_dia() { # salva_dia <dia>: refaz o relatório de um dia e define ARQUIVO_DIA. Devolve 2 quando não há o que mostrar
    local D_DIA="$1" D_DIAS="" D_FOTO="" D_LEITURA="" D_EVOLUIU="" D_HORA=() D_ACAO=() D_TEXTO=() D_ADESAO=() D_VOLTA=() D_MUDANCAS=()
    local -A D_SITUACAO=() D_ACHADO=() D_RESULTADO=() D_PORQUE=() D_INICIO=() D_FIM=() D_MUDOU=() D_EXCLUIDO=() D_ANALISE=() D_SOMA=()
    local id n q k r data frase partes="" restam="" nomes="" erro="" novo="$TRABALHO/relatorio" nome="$HOSTNAME-${1:8:2}-${1:5:2}-${1:0:4}" sobre=()
    local codigo=XLSX_FAILED motivo="${PT:+Não consegui montar o Excel.}${EN:+Could not build the Excel file.}" solucao="${PT:+O CSV tem as mesmas linhas. Se repetir, abra uma issue no projeto com este erro.}${EN:+The CSV has the same rows. If it repeats, open an issue in the project with this error.}"
    le_dia "$1" || return 2
    resultados_do_dia
    data="${PT:+${1:8:2}/${1:5:2}/${1:0:4}}${EN:+$1}"
    # shellcheck disable=SC2086 # são dois números separados por espaço, duas vezes
    texto_evolucao ${D_INICIO[todos]:-0 0} ${D_FIM[todos]:-0 0}
    if ((${#D_MUDANCAS[@]})) || [[ "$AD_ANTES" != "$AD_PCT" ]]; then
        D_EVOLUIU=1
        soma_na_frase "${D_SOMA[Aplicado]:-0}" "${PT:+aplicado}${EN:+applied}" "${PT:+aplicados}${EN:+applied}"
        soma_na_frase "${D_SOMA[Falhou]:-0}" "${PT:+com falha}${EN:+failed}" "${PT:+com falha}${EN:+failed}"
        soma_na_frase "${D_SOMA[Restaurado]:-0}" "${PT:+restaurado}${EN:+restored}" "${PT:+restaurados}${EN:+restored}"
        frase="${PT:+Em $data: ${partes:+$partes. }A adesão à baseline $EVOLUCAO.}${EN:+On $data: ${partes:+$partes. }Baseline compliance $EVOLUCAO.}"
    else frase="${PT:+Foto da máquina em $data: a adesão à baseline é de $AD_TEXTO.}${EN:+Snapshot of the machine on $data: baseline compliance is $AD_TEXTO.}"; fi
    for n in "${NIVEIS[@]}"; do
        q=0; for id in "${TODOS[@]}"; do [[ "${NIVEL[$id]}" != "$n" || "${D_SITUACAO[$id]:-}" != pendente ]] || q=$((q + 1)); done
        ((q == 0)) || restam+="${restam:+$'\n'}$n|$q|$(comando) --action apply --level ${NIVEL_INGLES[$n]}"
    done
    sobre=("${PT:+Máquina}${EN:+Machine}|$HOSTNAME, $SISTEMA" "Baseline|${PT:+Hardening customizado, com base no CIS}${EN:+Customized hardening, based on CIS}")
    [[ -z "$D_DIAS" ]] || sobre+=("${PT:+Logs do Analyze|últimos $D_DIAS dia(s)}${EN:+Analyze logs|last $D_DIAS day(s)}")
    sobre+=("${PT:+Versão|ArmorL $VERSAO, em homologação: uso em produção ainda não validado}${EN:+Version|ArmorL $VERSAO, under testing: not validated for production use yet}")

    for k in "${!NOMES[@]}"; do nomes+="$k"$'\t'"${NOMES[$k]}"$'\n'; done
    for k in "${!DICAS[@]}"; do nomes+="dica $k"$'\t'"${DICAS[$k]}"$'\n'; done
    linhas_do_dia interno >"$TRABALHO/linhas.csv" || return 1
    if ! tem python3; then
        codigo=PYTHON_MISSING; erro="python3"
        motivo="${PT:+Sem o python3 não monto o Excel.}${EN:+Without python3 the Excel file cannot be built.}"; solucao="${PT:+Instale com sudo apt install python3.}${EN:+Install it with sudo apt install python3.}"
    elif erro="$(monta_planilha "$TRABALHO/linhas.csv" "$novo" "$IDIOMA" "$nomes" "$D_EVOLUIU" "$frase" "$data" "$restam" "${sobre[@]}" 2>&1)"; then erro=""
    else erro="${erro##*$'\n'}"; erro="${erro:-python3}"; fi
    if [[ -z "$erro" ]]; then nome+=".xlsx"
    else
        nome+=".csv"
        { printf '\xef\xbb\xbf'; linhas_do_dia exibido; } >"$novo" || return 1 # o Excel precisa dessa marca para mostrar os acentos
    fi
    ARQUIVO_DIA="$RAIZ_FIXA/$nome"
    troca_arquivo "$novo" "$ARQUIVO_DIA" || return 1
    troca_arquivo "$novo" "$RAIZ_TMP/$nome" || true
    if [[ -z "$erro" ]]; then # o CSV de uma tentativa anterior do mesmo dia ficou para trás
        for r in "$RAIZ_FIXA" "$RAIZ_TMP"; do [[ ! -f "$r/${nome%.xlsx}.csv" ]] || unlink "$r/${nome%.xlsx}.csv"; done
        return 0
    fi
    log_warn "$motivo ${PT:+O relatório saiu em CSV.}${EN:+The report was saved as CSV.} $solucao ($erro)"
    registro REPORT aviso "$motivo ${PT:+O relatório saiu em CSV.}${EN:+The report was saved as CSV.}" result failure error "$codigo" reason "$motivo" fix "$solucao" where salva_dia detail "$erro"
}
limpa_historico() { # dia que já passou: se o relatório dele ficou para trás, atualiza. Depois o histórico sai
    local f dia doc rc ARQUIVO_DIA
    for f in "$RAIZ_FIXA"/historico/*.txt; do
        dia="${f##*/}"; dia="${dia%.txt}"
        [[ "$dia" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ && "$dia" < "$DIA" ]] || continue
        doc="$RAIZ_FIXA/$HOSTNAME-${dia:8:2}-${dia:5:2}-${dia:0:4}"; rc=0
        [[ ! ("$f" -nt "$doc.xlsx" && "$f" -nt "$doc.csv") ]] || salva_dia "$dia" || rc=$?
        ((rc == 1)) || unlink "$f"
    done
}
fecha_relatorio() { # guarda a execução e atualiza o relatório. Problema aqui não pode fazer uma aplicação certa parecer que falhou
    local rc=0 guardou=1 CODIGO PORQUE SOLUCAO DETALHE_ERRO ARQUIVO_DIA="" texto
    { guarda_execucao || guardou=0; limpa_historico || true; salva_dia "$DIA" || rc=$?; } 2>"$TRABALHO/erro"
    if ((guardou && rc == 0)); then
        SAIDA[relatorio]="$ARQUIVO_DIA"; echo "${PT:+Relatório do dia:}${EN:+Report of the day:} $ARQUIVO_DIA"; return 0
    fi
    explica "$(<"$TRABALHO/erro")"
    [[ "$CODIGO" != APPLY_FAILED && "$CODIGO" != NOT_FOUND ]] || { CODIGO=REPORT_NOT_SAVED; PORQUE="${PT:+O sistema não deixou gravar o arquivo.}${EN:+The system did not let the file be written.}"; }
    texto="${PT:+O relatório do dia não foi atualizado.}${EN:+The report of the day was not updated.} $PORQUE"
    if ((guardou)); then SOLUCAO="${PT:+Nada se perdeu: esta execução está guardada e entra no relatório na próxima vez que o ArmorL rodar.}${EN:+Nothing was lost: this run is saved and will be added to the report the next time ArmorL runs.}"
    else SOLUCAO="${PT:+Esta execução ficou só no execution.log. Veja se $RAIZ_FIXA tem espaço e aceita gravação.}${EN:+This run is only in execution.log. Check whether $RAIZ_FIXA has space and accepts writes.}"; fi
    log_warn "$texto $SOLUCAO${DETALHE_ERRO:+ ($DETALHE_ERRO)}"
    MENSAGENS+=("$CODIGO: $texto $SOLUCAO")
    registro REPORT aviso "$texto" result failure error "$CODIGO" reason "$PORQUE" fix "$SOLUCAO" where fecha_relatorio detail "$DETALHE_ERRO"
}

# =============================================================================
# Análise: quem, nesta máquina, usa o que o controle muda. Só leitura.
# Cada s_* imprime uma linha por achado: "forte|texto" quando alguém usa ou deixou assim de propósito,
# "indicio|texto" quando só pode usar, "nota|texto" para um limite do que deu para ver.
# Código diferente de 0 quer dizer que não conseguiu olhar, e nunca vira "nada encontrado".
# =============================================================================
junta() { # junta <máximo>: linhas da entrada, sem repetir, separadas por vírgula
    awk -v m="$1" -v e="${PT:+e mais}${EN:+and more:}" 'NF && !v[$0]++ {n++; if (n <= m) s = s (s ? ", " : "") $0} END {if (n > m) s = s " " e " " (n - m); print s}'
}
achou() { [[ -z "$3" ]] || printf '%s|%s%s\n' "$1" "$2" "${3//|//}"; } # achou <peso> <texto> <lista>; lista vazia não é achado

registros() { # registros <identificador...>: mensagens dos últimos --days, do journal ou do auth.log
    local i ids=() primeiro="" achei=1
    for i in "$@"; do ids+=(-t "$i"); done
    ! tem journalctl || primeiro="$(journalctl -q --no-pager -o short-unix 2>/dev/null | head -n1 | cut -d. -f1 || true)"
    if [[ "$primeiro" =~ ^[0-9]+$ ]]; then
        achei=0
        ((primeiro < $(date +%s) - DIAS * 86400)) || echo "@desde $(date -d "@$primeiro" "${PT:++%d/%m %H:%M}${EN:++%F %H:%M}")"
        journalctl -q --no-pager -o cat --since "-${DIAS} days" "${ids[@]}" 2>/dev/null || true
    fi
    if ((achei)) && [[ -r /var/log/auth.log ]]; then achei=0; echo "@desde ${PT:+o começo do auth.log atual}${EN:+the start of the current auth.log}"; cat /var/log/auth.log; fi
    return "$achei"
}
do_log() { # do_log <texto> <expressão do sed que extrai quem> <identificador...>
    local texto="$1" expr="$2" linhas
    shift 2
    linhas="$(registros "$@")" || { echo "${PT:+sem journal nem auth.log para consultar}${EN:+no journal or auth.log to look at}"; return 1; }
    achou forte "$texto" "$(sed -nE "$expr" <<<"$linhas" | junta 5)"
    ! grep -q '^@desde ' <<<"$linhas" || echo "nota|${PT:+o log só cobre desde}${EN:+the log only goes back to} $(sed -n 's/^@desde //p' <<<"$linhas" | head -n1)"
}

s_servico() {
    local u e
    for u in $1; do
        existe_unidade "$u" || continue
        e="$(estado_unidade "$u")"
        case "$e" in *" active") echo "forte|${PT:+$u está em execução}${EN:+$u is running}" ;; enabled*) echo "indicio|${PT:+$u está habilitado, mas parado agora}${EN:+$u is enabled, but stopped now}" ;; esac
    done
}
s_modulo() {
    local d="/sys/module/${1//-/_}" n=0
    [[ -d "$d" ]] || return 0
    [[ ! -r "$d/refcnt" ]] || n="$(<"$d/refcnt")"
    if ((n > 0)); then echo "forte|${PT:+o módulo $1 está em uso agora}${EN:+the $1 module is in use now}"; else echo "indicio|${PT:+o módulo $1 está carregado, sem uso agora}${EN:+the $1 module is loaded, not in use now}"; fi
}
s_noexec() { # <ponto> noexec
    local ponto="${1% *}" p
    achou forte "${PT:+programa rodando a partir de $ponto: }${EN:+program running from $ponto: }" "$(for p in /proc/[0-9]*/exe; do readlink -- "$p" 2>/dev/null || true; done | grep "^$ponto/" | junta 5)"
    achou indicio "${PT:+há executável em $ponto: }${EN:+there are executables in $ponto: }" "$(timeout 20 find "$ponto" -xdev -path "$RAIZ_TMP" -prune -o -type f -perm /111 -size +0 -print 2>/dev/null | junta 5)"
}
interfaces_vpn() { local i; for i in /sys/class/net/{tun,tap,wg,ppp,tailscale,zt}*; do [[ ! -e "$i" ]] || echo "${i##*/}"; done; }
s_roteamento() {
    local FORCAR_ROTEAMENTO=0 k
    if roteador_em_uso; then echo "forte|${DETALHE%%;*}"; fi
    for k in net/ipv4/ip_forward net/ipv6/conf/all/forwarding; do
        [[ "$(cat "/proc/sys/$k" 2>/dev/null)" != 1 ]] || echo "forte|${PT:+a máquina encaminha pacotes hoje (${k//\//.}=1)}${EN:+the machine forwards packets today (${k//\//.}=1)}"
    done
    achou indicio "${PT:+interface de VPN: }${EN:+VPN interface: }" "$(interfaces_vpn | junta 5)"
}
s_rota() {
    tem ip || { echo "${PT:+comando ip não encontrado}${EN:+ip command not found}"; return 1; }
    local n; n="$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | sort -u | junta 5)"
    [[ "$n" != *,* ]] || echo "indicio|${PT:+a máquina sai por mais de uma interface: $n}${EN:+the machine goes out through more than one interface: $n}"
    achou indicio "${PT:+interface de VPN: }${EN:+VPN interface: }" "$(interfaces_vpn | junta 5)"
}
s_anuncio_ipv6() {
    tem ip || { echo "${PT:+comando ip não encontrado}${EN:+ip command not found}"; return 1; }
    local dev
    # O NetworkManager trata o anúncio sozinho e deixa accept_ra em 0: aí o controle não muda nada
    while read -r dev; do
        [[ "$(cat "/proc/sys/net/ipv6/conf/$dev/accept_ra" 2>/dev/null)" == 0 ]] || echo "forte|${PT:+a rota IPv6 de $dev vem do anúncio do roteador}${EN:+the IPv6 route of $dev comes from router advertisement}"
    done < <(ip -6 route show default proto ra | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | sort -u)
}
s_ldap() {
    achou forte "${PT:+usado em: }${EN:+used in: }" "$(timeout 30 grep -rIlE '\bldap(search|modify|add|delete|passwd|whoami|compare)\b' /etc/cron* /etc/systemd/system /var/spool/cron /usr/local/bin /usr/local/sbin 2>/dev/null | junta 5)"
    echo "nota|${PT:+só procurei em cron, systemd e /usr/local}${EN:+only searched cron, systemd and /usr/local}"
}
s_cron() { achou forte "${PT:+têm crontab própria e não poderão mais editá-la: }${EN:+have their own crontab and will no longer be able to edit it: }" "$(find /var/spool/cron/crontabs -type f ! -name root -printf '%f\n' 2>/dev/null | junta 5)"; }
s_at() { achou forte "${PT:+têm tarefa no at: }${EN:+have a job in at: }" "$({ ! tem atq || atq 2>/dev/null; } | awk '$NF != "root" {print $NF}' | junta 5)"; }
s_portas() {
    tem ss || { echo "${PT:+comando ss não encontrado}${EN:+ss command not found}"; return 1; }
    local regras ssh
    regras="$({ ! tem ufw || ufw status 2>/dev/null; } | awk '/ALLOW/ {sub("/tcp", "", $1); print $1}')"
    ssh="$(! tem sshd || sshd_atual | awk '$1 == "port" {print $2}')" # essas o ArmorL libera antes
    achou forte "${PT:+recebem conexão e seriam barradas: }${EN:+receive connections and would be blocked: }" "$(ss -Hltnp | awk -v sem="${PT:+programa não identificado}${EN:+unidentified program}" '{n = split($4, a, ":"); end = substr($4, 1, length($4) - length(a[n]) - 1)
        if (end ~ /^127\./ || end == "[::1]" || end ~ /%lo$/) next
        nome = sem; if (match($0, /\(\("[^"]+/)) nome = substr($0, RSTART + 3, RLENGTH - 3); print a[n], nome}' |
        while read -r porta nome; do grep -qxF -- "$porta" <<<"$regras"$'\n'"$ssh" || echo "$porta ($nome)"; done | sort -nu | junta 10)"
    echo "nota|${PT:+não olhei portas UDP}${EN:+UDP ports were not checked}"
}
s_ssh_root() { do_log "${PT:+root entra por SSH a partir de }${EN:+root signs in over SSH from }" 's/^.*Accepted [^ ]+ for root from ([^ ]+).*/\1/p' sshd sshd-session; }
s_ssh_kerberos() { do_log "${PT:+entram por SSH com Kerberos: }${EN:+sign in over SSH with Kerberos: }" 's/^.*Accepted gssapi[^ ]* for ([^ ]+).*/\1/p' sshd sshd-session; }
s_ssh_tunel() {
    tem ss || { echo "${PT:+comando ss não encontrado}${EN:+ss command not found}"; return 1; }
    achou forte "${PT:+túnel ou X11 aberto agora pelo SSH, porta }${EN:+tunnel or X11 open now over SSH, port }" "$(ss -Hltnp | awk '/"sshd/ && $4 ~ /^(127\.|\[::1\])/ {n = split($4, a, ":"); print a[n]}' | junta 5)"
    echo "nota|${PT:+só vejo túnel aberto neste momento}${EN:+only tunnels open at this moment can be seen}"
}
s_su() { do_log "${PT:+usam su: }${EN:+use su: }" 's/^.*pam_unix\(su(-l)?:session\): session opened for user .* by ([^ (]+)\(uid=[1-9][0-9]*\).*/\2/p' su su-l; }
s_sem_senha() { achou forte "${PT:+conta sem senha, que deixa de entrar: }${EN:+account without password, which will no longer sign in: }" "$(awk -F: '$2 == "" {print $1}' /etc/shadow | junta 5)"; }
s_contas_servico() {
    achou indicio "${PT:+contas de sistema com terminal e programa rodando: }${EN:+system accounts with a shell and a running program: }" "$(servico_com_terminal | cut -f1 | while IFS= read -r u; do ! ps -o pid= -u "$u" >/dev/null 2>&1 || printf '%s\n' "$u"; done | junta 5)"
}
s_escrita() {
    achou indicio "${PT:+gravado nos últimos $DIAS dias: }${EN:+written in the last $DIAS days: }" "$(gravaveis_por_todos | xargs -0 -r -I{} find {} -maxdepth 0 -mtime "-$DIAS" 2>/dev/null | junta 5)"
}

sinal_de() { # sinal_de <id>: define SINAL com o nome da função s_* que procura o uso, ou vazio
    case "${TIPO[$1]} ${ARGS[$1]}" in
        "servico_desligado "*) SINAL=servico ;;
        "modulo "*) SINAL=modulo ;;
        "montagem "*" noexec") SINAL=noexec ;;
        "roteamento "* | "ufw_padrao DEFAULT_FORWARD_POLICY"*) SINAL=roteamento ;;
        "sysctl "*.rp_filter=*) SINAL=rota ;;
        "sysctl "*.accept_ra=*) SINAL=anuncio_ipv6 ;;
        "pacote_remove ldap-utils") SINAL=ldap ;;
        "lista_permitidos /etc/cron"*) SINAL=cron ;;
        "lista_permitidos /etc/at"*) SINAL="at" ;;
        "ufw_ligado "* | "ufw_padrao DEFAULT_INPUT_POLICY"*) SINAL=portas ;;
        "sshd PermitRootLogin"*) SINAL=ssh_root ;;
        "sshd GSSAPIAuthentication"*) SINAL=ssh_kerberos ;;
        "sshd DisableForwarding"*) SINAL=ssh_tunel ;;
        "su_restrito "*) SINAL=su ;;
        "pam_sem_nullok "* | "senha_vazia todos") SINAL=sem_senha ;;
        "servico_sem_terminal "*) SINAL=contas_servico ;;
        "escrita_mundial "*) SINAL=escrita ;;
        *) SINAL="" ;;
    esac
}

declare -rA DICAS=(
    ["Uso observado"]="${PT:+Exclua por enquanto, resolva a dependência e aplique depois.}${EN:+Exclude it for now, solve the dependency and apply it later.}"
    ["Confirmar antes"]="${PT:+Pergunte a quem usa. Se depender disso, exclua.}${EN:+Ask whoever uses it. If they depend on it, exclude it.}"
    ["Não verificado"]="${PT:+Não consegui olhar. Trate como risco em aberto.}${EN:+It could not be checked. Treat it as an open risk.}"
    ["Nenhum sinal"]="${PT:+Nada nesta máquina, no que deu para ver. O piloto confirma.}${EN:+Nothing on this machine, as far as could be seen. The pilot confirms it.}"
    ["Sem verificação automática"]="${PT:+O script não sabe verificar. Leia o risco conhecido e decida.}${EN:+The script cannot check it. Read the known risk and decide.}"
    ["Sem risco conhecido"]="${PT:+Pode aplicar.}${EN:+It can be applied.}")
analisa() { # o que pode quebrar: um parecer por controle pendente e as listas para --exclude; quem decide é o analista
    local id chave rc n q SINAL="" usados="" duvidas="" ids=() qtd_usados=0 qtd_duvidas=0
    local -A cod=() saiu=()
    for id in "${IDS[@]}"; do [[ "${SITUACAO[$id]}" != pendente ]] || ids+=("$id"); done
    printf '\n%s\n' "${PT:+O que pode quebrar: procurando quem depende dos ${#ids[@]} controle(s) acima. Só leitura; logs dos últimos $DIAS dia(s).}${EN:+What may break: looking for whoever depends on the ${#ids[@]} control(s) above. Read-only; logs from the last $DIAS day(s).}"
    for id in "${ids[@]}"; do
        EVIDENCIA[$id]=""; SEM_LER[$id]=""; LIMITES[$id]=""
        sinal_de "$id"
        if [[ -z "$SINAL" ]]; then
            PARECER[$id]="Sem verificação automática"; [[ -n "${MOTIVO[$id]}" ]] || PARECER[$id]="Sem risco conhecido"
            continue
        fi
        chave="$SINAL"; case "$SINAL" in servico | modulo | noexec) chave+=" ${ARGS[$id]}" ;; esac
        if [[ -z "${cod[$chave]:-}" ]]; then
            rc=0; saiu[$chave]="$("s_$SINAL" "${ARGS[$id]}")" || rc=$?
            cod[$chave]="$rc"
        fi
        if [[ "${cod[$chave]}" != 0 ]]; then
            PARECER[$id]="Não verificado"; SEM_LER[$id]="${saiu[$chave]:-${PT:+a consulta devolveu erro}${EN:+the query returned an error}}"
            registro ANALYZE aviso "${PT:+Não consegui verificar $id: ${SEM_LER[$id]}}${EN:+Could not check $id: ${SEM_LER[$id]}}" control "$id" result unreadable
            continue
        fi
        EVIDENCIA[$id]="$(sed -nE 's/^(forte|indicio)\|//p' <<<"${saiu[$chave]}" | paste -sd'|' | sed 's/|/ | /g')"
        LIMITES[$id]="$(sed -n 's/^nota|//p' <<<"${saiu[$chave]}")"
        if grep -q '^forte|' <<<"${saiu[$chave]}"; then PARECER[$id]="Uso observado"; usados+="${usados:+,}$id"; qtd_usados=$((qtd_usados + 1))
        elif grep -q '^indicio|' <<<"${saiu[$chave]}"; then PARECER[$id]="Confirmar antes"; duvidas+="${duvidas:+,}$id"; qtd_duvidas=$((qtd_duvidas + 1))
        else PARECER[$id]="Nenhum sinal"; fi
    done

    SAIDA[excluir]="$usados"; SAIDA[confirmar]="$duvidas"
    if [[ -n "$APONTADOS" ]]; then # o último texto de cada controle é o que vale
        for id in "${ids[@]}"; do printf '%s\t%s\n' "$id" "$(case "${PARECER[$id]}" in Uso*) echo "deve quebrar" ;; Confirmar*) echo "confirme antes" ;; esac)"; done >>"$APONTADOS"
    fi
    registro ANALYZE info "${PT:+${#ids[@]} controle(s) analisado(s): $qtd_usados deve(m) quebrar algo, $qtd_duvidas a confirmar}${EN:+${#ids[@]} control(s) analyzed: $qtd_usados likely to break something, $qtd_duvidas to confirm}" should_break "$usados" confirm "$duvidas"

    for n in "Uso observado" "Confirmar antes" "Não verificado"; do
        q=0
        for id in "${ids[@]}"; do
            [[ "${PARECER[$id]}" == "$n" ]] || continue
            ((q++)) || case "$n" in
                Uso*) printf '\n%s%s%s\n' "$C_VERM" "${PT:+Uso observado: estes devem quebrar algo}${EN:+Usage found: these are likely to break something}" "$C_0" ;;
                Conf*) printf '\n%s%s%s\n' "$C_AMAR" "${PT:+Indício: confirme com quem usa}${EN:+Sign of use: confirm with whoever uses it}" "$C_0" ;;
                *) printf '\n%s%s%s\n' "$C_AMAR" "${PT:+Não consegui verificar}${EN:+Could not check}" "$C_0" ;;
            esac
            printf '%s  [%s] %s %s%s\n        %s\n' "$(cor_nivel "${NIVEL[$id]}")" "${NOMES[${NIVEL[$id]}]}" "$id" "${TITULO[$id]}" "$C_0" "${EVIDENCIA[$id]:-${SEM_LER[$id]}}"
            [[ -z "${MOTIVO[$id]}" ]] || printf '        %s%s %s%s\n' "$C_FRACO" "${PT:+Risco:}${EN:+Risk:}" "${MOTIVO[$id]}" "$C_0"
        done
    done
    echo
    for n in "Uso observado" "Confirmar antes" "Não verificado" "Nenhum sinal" "Sem verificação automática" "Sem risco conhecido"; do
        q=0; for id in "${ids[@]}"; do [[ "${PARECER[$id]}" != "$n" ]] || q=$((q + 1)); done
        printf '  %4d  %s\n' "$q" "${NOMES[$n]}"
    done
    echo
    if ((INTERATIVO)); then
        [[ -z "$usados" ]] || echo "${PT:+Deve quebrar:  }${EN:+Likely to break: }${usados//,/, }"
        [[ -z "$duvidas" ]] || echo "${PT:+Você decide:   }${EN:+Your call:       }${duvidas//,/, }"
        [[ -z "$usados$duvidas" ]] || echo "  ${PT:+Veja acima o motivo de cada um. No Apply eles aparecem identificados na lista, para você deixar sem marca.}${EN:+The reason for each one is above. In Apply they are flagged in the list, so you can leave them unselected.}"
    else
        [[ -z "$usados" ]] || echo "${PT:+Deve quebrar, exclua:   }${EN:+Likely to break, exclude: }--exclude $usados"
        [[ -z "$duvidas" ]] || printf '%s\n' "${PT:+Você decide se exclui:  }${EN:+Your call to exclude:     }$duvidas" "  ${PT:+Veja acima o motivo de cada um. Para não aplicar, inclua o número no --exclude. O que não estiver lá será aplicado.}${EN:+The reason for each one is above. To keep one from being applied, add its number to --exclude. Whatever is not there will be applied.}"
    fi
    echo "${PT:+Nenhum sinal não é garantia: o que só roda no fim do mês pode não aparecer aqui. Faça o piloto antes de expandir.}${EN:+No sign of use is no guarantee: what only runs at month end may not show up here. Run a pilot before rolling out.}"
}

# =============================================================================
# Fluxo
# =============================================================================
le_catalogo() { # os controles estão numa tabela no fim deste arquivo
    local id n t a tp te mp me sp se jp je
    while IFS=$'\t' read -r id n t a tp te mp me sp se jp je; do
        [[ "$id" == '#:'* ]] || continue
        id="${id#\#:}"
        IDS+=("$id"); NIVEL[$id]="$n"; TIPO[$id]="$t"; ARGS[$id]="${a#-}"
        TITULO[$id]="${PT:+$tp}${EN:+$te}"; MOTIVO[$id]="${PT:+${mp#-}}${EN:+${me#-}}"; SECAO[$id]="${PT:+$sp}${EN:+$se}"; JUSTIFICATIVA[$id]="${PT:+${jp#-}}${EN:+${je#-}}"
    done < <(sed '1,/^#__CONTROLES__$/d' "$ARQUIVO" 2>/dev/null)
    ((${#IDS[@]})) || {
        falha ERROR "" FILE_INCOMPLETE "${PT:+A tabela de controles, no fim do ArmorL.sh, não está neste arquivo.}${EN:+The table of controls, at the end of ArmorL.sh, is not in this file.}" "${PT:+Baixe o ArmorL.sh de novo, inteiro, e rode a partir do arquivo salvo.}${EN:+Download the whole ArmorL.sh again and run it from the saved file.}" "$ARQUIVO"
        return 1
    }
    TODOS=("${IDS[@]}")
}

filtra() { # reduz IDS ao que foi pedido em --level, --control e --exclude
    local id novo=()
    for id in ${SO_IDS//,/ } ${FORA//,/ }; do
        [[ -n "${TIPO[$id]:-}" ]] || { recusa UNKNOWN_CONTROL "${PT:+O controle $id não existe.}${EN:+Control $id does not exist.}" "${PT:+Confira o número no relatório do Check.}${EN:+Check the number in the Check report.}"; return 1; }
    done
    for id in "${IDS[@]}"; do
        [[ -z "$SO_NIVEIS" || ",$SO_NIVEIS," == *",${NIVEL[$id]},"* ]] || continue
        [[ -z "$SO_IDS" || ",$SO_IDS," == *",$id,"* ]] || continue
        [[ ",$FORA," != *",$id,"* ]] || continue
        novo+=("$id")
    done
    IDS=("${novo[@]}")
}

avalia() { # avalia <ids...>
    local id rc
    for id in "$@"; do
        DETALHE=""; rc=0
        modo_inativa=0; [[ "${ARGS[$id]}" != inativa* ]] || modo_inativa=1
        "v_${TIPO[$id]}" "${ARGS[$id]}" || rc=$?
        case "$rc" in 0) SITUACAO[$id]="conforme" ;; 1) SITUACAO[$id]="pendente" ;; 2) SITUACAO[$id]="nao se aplica" ;; 3) SITUACAO[$id]="manual" ;; *) SITUACAO[$id]="pendente"; DETALHE="${PT:+verificação falhou (código $rc)}${EN:+check failed (code $rc)}" ;; esac
        ACHADO[$id]="$DETALHE"
        # Sem a_* o ArmorL só aponta: está fora do recomendado, mas quem corrige é uma pessoa
        [[ "${SITUACAO[$id]}" != pendente ]] || declare -F "a_${TIPO[$id]}" >/dev/null || SITUACAO[$id]="a mao"
    done
}
fotografa() { # guarda a situação de agora como o "antes" desta execução
    local id
    avalia "${TODOS[@]}"
    for id in "${TODOS[@]}"; do ANTES[$id]="${SITUACAO[$id]}"; ACHADO_ANTES[$id]="${ACHADO[$id]}"; done
}

texto_adesao() { # texto_adesao <conformes> <aplicáveis>: define AD_PCT (null quando não há o que contar), AD_VISTO ("61,0%") e AD_TEXTO
    local dec
    AD_OK="$1"; AD_TOT="$2"
    if (($2 == 0)); then AD_PCT=null; AD_VISTO="-"; AD_TEXTO="${PT:+nenhum controle se aplica}${EN:+no control applies}"; return 0; fi
    dec=$(((2000 * $1 + $2) / (2 * $2))); AD_PCT="$((dec / 10)).$((dec % 10))"
    AD_VISTO="${PT:+${AD_PCT/./,}}${EN:+$AD_PCT}%"
    AD_TEXTO="$AD_VISTO ${PT:+($1 de $2 aplicáveis)}${EN:+($1 of $2 applicable)}"
}
# Conta tudo o que se aplica e o script sabe verificar, inclusive o que só se corrige à mão.
adesao() { # adesao <nível|todos> <ANTES|SITUACAO>: define AD_* como texto_adesao
    local id ok=0 tot=0
    local -n mapa="$2"
    for id in "${TODOS[@]}"; do
        [[ "$1" == todos || "${NIVEL[$id]}" == "$1" ]] || continue
        case "${mapa[$id]}" in conforme) ok=$((ok + 1)); tot=$((tot + 1)) ;; pendente | "a mao") tot=$((tot + 1)) ;; esac
    done
    texto_adesao "$ok" "$tot"
}
texto_evolucao() { # texto_evolucao <conformes e aplicáveis antes> <conformes e aplicáveis agora>: define EVOLUCAO e AD_ANTES
    local de
    texto_adesao "$1" "$2"; AD_ANTES="$AD_PCT"; de="$AD_VISTO"
    texto_adesao "$3" "$4"; EVOLUCAO="${PT:+é de $AD_TEXTO}${EN:+is $AD_TEXTO}"
    [[ "$AD_ANTES" != null && "$AD_PCT" != null ]] || return 0
    if ((10#${AD_PCT/./} > 10#${AD_ANTES/./})); then EVOLUCAO="${PT:+subiu de $de para $AD_TEXTO}${EN:+rose from $de to $AD_TEXTO}"
    elif ((10#${AD_PCT/./} < 10#${AD_ANTES/./})); then EVOLUCAO="${PT:+caiu de $de para $AD_TEXTO}${EN:+went down from $de to $AD_TEXTO}"
    else EVOLUCAO="${PT:+ficou igual, em $AD_TEXTO}${EN:+stayed the same, at $AD_TEXTO}"; fi
}
evolucao() { # evolucao <nível|todos>: "subiu de 61,0% para 83,5% (200 de 240 aplicáveis)", desta execução
    local ok tot
    adesao "$1" ANTES; ok="$AD_OK"; tot="$AD_TOT"
    adesao "$1" SITUACAO; texto_evolucao "$ok" "$tot" "$AD_OK" "$AD_TOT"
}

resumo() {
    local n id t ok p o m maos=()
    printf '\n  %-9s %6s %9s %9s %7s %7s\n' "${PT:+Impacto}${EN:+Impact}" Total "${PT:+Conforme}${EN:+Compliant}" "${PT:+Pendente}${EN:+Pending}" "${PT:+Manual}${EN:+Manual}" "${PT:+Outros}${EN:+Others}"
    for n in "${NIVEIS[@]}"; do
        t=0; ok=0; p=0; o=0; m=0
        for id in "${TODOS[@]}"; do
            [[ "${NIVEL[$id]}" == "$n" ]] || continue
            t=$((t + 1))
            case "${SITUACAO[$id]}" in conforme) ok=$((ok + 1)) ;; pendente) p=$((p + 1)) ;; "a mao") m=$((m + 1)); maos+=("$id") ;; *) o=$((o + 1)) ;; esac
        done
        printf '%s  %-9s %6d %9d %9d %7d %7d%s\n' "$(cor_nivel "$n")" "${NOMES[$n]}" "$t" "$ok" "$p" "$m" "$o" "$C_0"
    done
    adesao todos SITUACAO; SAIDA[adesao]="$AD_PCT"
    echo "  ${PT:+Adesão à baseline:}${EN:+Baseline compliance:} $AD_TEXTO"
    SAIDA[corrigir_a_mao]=${#maos[@]}
    ((${#maos[@]})) || return 0
    printf '\n%s\n' "${PT:+${#maos[@]} controle(s) o ArmorL só aponta. Quem corrige é você:}${EN:+${#maos[@]} control(s) ArmorL only points out. These are up to you:}"
    for id in "${maos[@]}"; do printf '%s  [%s] %s %s%s\n        %s%s %s%s\n        %s\n' "$(cor_nivel "${NIVEL[$id]}")" "${NOMES[${NIVEL[$id]}]}" "$id" "${TITULO[$id]}" "$C_0" "$C_FRACO" "${PT:+Achei:}${EN:+Found:}" "${ACHADO[$id]:0:300}" "$C_0" "${MOTIVO[$id]}"; done
}

comando() { printf 'sudo bash %q' "$ARQUIVO"; }

falta_no_nivel() { # falta_no_nivel <nível>: define FALTA (números dos controles) e SOBRA
    # Com 90% do nível conforme, o resto é sobra (exceções de uma rodada anterior) e não segura a subida
    local id ok=0
    FALTA=(); SOBRA=0
    for id in "${TODOS[@]}"; do
        [[ "${NIVEL[$id]}" == "$1" ]] || continue
        case "${SITUACAO[$id]}" in conforme) ok=$((ok + 1)) ;; pendente) [[ ",$FORA," == *",$id,"* ]] || FALTA+=("$id") ;; esac
    done
    ((ok < 9 * ${#FALTA[@]})) || SOBRA=1
}
proximo_nivel() { # define PROXIMO e PROXIMO_N, olhando a máquina toda
    local n
    PROXIMO=""; PROXIMO_N=0
    for n in "${NIVEIS[@]}"; do
        falta_no_nivel "$n"
        ((${#FALTA[@]} == 0 || SOBRA)) || { PROXIMO="$n"; PROXIMO_N=${#FALTA[@]}; return 0; }
    done
}
mostra_proximo() {
    local n lista algo=0
    for n in "${NIVEIS[@]}"; do
        falta_no_nivel "$n"
        ((${#FALTA[@]})) || continue
        algo=1; ((SOBRA)) || continue
        printf -v lista '%s, ' "${FALTA[@]}"; lista="${lista%, }"
        printf '\n%s%s%s\n' "$(cor_nivel "$n")" "${PT:+Ficou de fora no nível $n, ${#FALTA[@]}: $lista}${EN:+Left out in the ${NOMES[$n]} level, ${#FALTA[@]}: $lista}" "$C_0"
        if ((INTERATIVO)); then echo "  ${PT:+Para aplicar só o que falta: volte ao início, Apply, nível ${NIVEL_INGLES[$n]^}}${EN:+To apply only what is missing: go back to the start, Apply, ${NIVEL_INGLES[$n]^} level}"
        else echo "  ${PT:+Para aplicar só o que falta:}${EN:+To apply only what is missing:} $(comando) --action apply --level ${NIVEL_INGLES[$n]}"; fi
    done
    proximo_nivel; SAIDA[proximo_nivel]="${PROXIMO:+${NIVEL_INGLES[$PROXIMO]}}"
    ((algo)) || { log_ok "${PT:+Nada mais a aplicar por aqui.}${EN:+Nothing else to apply here.}"; return 0; }
    [[ -z "$PROXIMO" ]] || printf '\n%s\n' "${PT:+Próximo nível: $PROXIMO, $PROXIMO_N pendente(s). Antes de subir, use a máquina alguns dias sem reclamação e rode o Analyze.}${EN:+Next level: ${NOMES[$PROXIMO]}, $PROXIMO_N pending. Before moving up, use the machine for a few days without complaints and run Analyze.}"
}

mostra_pendentes() { # o que mudaria: o valor de hoje e o novo
    local n id ONDE VALOR estava
    for n in "${NIVEIS[@]}"; do
        for id in "${IDS[@]}"; do
            [[ "${NIVEL[$id]}" == "$n" && "${SITUACAO[$id]}" == pendente ]] || continue
            printf '%s  [%s] %s %s%s\n' "$(cor_nivel "$n")" "${NOMES[$n]}" "$id" "${TITULO[$id]}" "$C_0"
            [[ -z "${MOTIVO[$id]}" ]] || printf '        %s %s\n' "${PT:+Atenção:}${EN:+Caution:}" "${MOTIVO[$id]}"
            descreve "${TIPO[$id]}" "${ARGS[$id]}"; estava="${ACHADO[$id]%; }"; estava="${estava:0:300}"
            printf '        %s%s -> %s%s\n' "$C_FRACO" "${estava:-$ONDE}" "$VALOR" "$C_0"
        done
    done
}

descreve() { # define ONDE e VALOR a partir do tipo e dos argumentos do catálogo
    local a="$2" arq chave v _x
    ONDE="${1//_/ }"; VALOR="${a:-${PT:+ativado}${EN:+on}}"
    case "$1" in
        sysctl | roteamento) ONDE="${a%%=*}"; VALOR="${a#*=}"; VALOR="${VALOR%%/*}" ;;
        conf) IFS='|' read -r arq chave v _x <<<"$a"; ONDE="$arq: $chave"; VALOR="${v:-${PT:+ligado}${EN:+on}}" ;;
        permissao | pasta) read -r arq chave v _x <<<"$a"; ONDE="$arq"; VALOR="${PT:+modo $chave ou mais restrito, dono $v, grupo ${_x//,/ ou }}${EN:+mode $chave or stricter, owner $v, group ${_x//,/ or }}" ;;
        montagem) ONDE="${a% *}"; VALOR="${PT:+opção ${a#* }}${EN:+option ${a#* }}" ;;
        modulo) ONDE="${PT:+módulo $a}${EN:+module $a}"; VALOR="${PT:+bloqueado}${EN:+blocked}" ;;
        pacote_remove) ONDE="${PT:+pacote $a}${EN:+package $a}"; VALOR="${PT:+removido}${EN:+removed}" ;;
        pacote_instala) ONDE="${PT:+pacote $a}${EN:+package $a}"; VALOR="${PT:+instalado}${EN:+installed}" ;;
        servico_desligado) ONDE="${PT:+serviço $a}${EN:+service $a}"; VALOR="${PT:+desligado}${EN:+off}" ;;
        servico_ligado) ONDE="${PT:+serviço ${a%!}}${EN:+service ${a%!}}"; VALOR="${PT:+ligado}${EN:+on}" ;;
        sshd) ONDE="sshd: ${a%% *}"; VALOR="${a#* }" ;;
        sshd_sem) ONDE="sshd: ${a%% *}"; VALOR="${PT:+sem ${a#* }}${EN:+without ${a#* }}" ;;
        pam) read -r _ arq chave <<<"$a"; ONDE="/etc/pam.d/$arq"; VALOR="${PT:+$chave ativado}${EN:+$chave on}" ;;
        ufw_ligado) ONDE="ufw"; VALOR="${PT:+ligado}${EN:+on}" ;;
        ufw_padrao) ONDE="ufw: ${a#* }"; VALOR="${PT:+negar}${EN:+deny}" ;;
        particao) ONDE="$a"; VALOR="${PT:+montado à parte}${EN:+mounted separately}" ;;
        repositorio_https) ONDE="$a"; VALOR="${PT:+só endereços https}${EN:+https addresses only}" ;;
        apparmor_partida) ONDE="${PT:+linha de boot}${EN:+boot line}"; VALOR="${PT:+AppArmor ligado}${EN:+AppArmor on}" ;;
        timesyncd_servidor) ONDE="/etc/systemd/timesyncd.conf"; VALOR="${PT:+servidor de hora definido}${EN:+time server set}" ;;
        chrony_servidor) ONDE="/etc/chrony"; VALOR="${PT:+servidor de hora definido}${EN:+time server set}" ;;
        ssh_quem_entra) ONDE="${PT:+sshd: AllowUsers ou AllowGroups}${EN:+sshd: AllowUsers or AllowGroups}"; VALOR="${PT:+lista de quem pode entrar}${EN:+list of who can sign in}" ;;
        uid_zero) ONDE="/etc/passwd"; VALOR="${PT:+só o root com UID 0}${EN:+only root with UID 0}" ;;
        gid_zero) ONDE="/etc/passwd"; VALOR="${PT:+só o root com grupo principal 0}${EN:+only root with main group 0}" ;;
        grupo_zero) ONDE="/etc/group"; VALOR="${PT:+só o grupo root com GID 0}${EN:+only the root group with GID 0}" ;;
        grupo_existe) ONDE="/etc/passwd"; VALOR="${PT:+todo grupo principal existe em /etc/group}${EN:+every main group exists in /etc/group}" ;;
        sem_repetir) ONDE="${PT:+${a% *}, coluna ${a#* }}${EN:+${a% *}, column ${a#* }}"; VALOR="${PT:+sem repetição}${EN:+no duplicates}" ;;
        root_path) ONDE="${PT:+PATH do root}${EN:+PATH of root}"; VALOR="${PT:+só pastas do root que mais ninguém grava}${EN:+only root folders nobody else can write to}" ;;
        apt_opcao) ONDE="apt: $a"; VALOR="0" ;;
        pacote_atual) ONDE="${PT:+pacote $a}${EN:+package $a}"; VALOR="${PT:+versão mais nova dos repositórios}${EN:+newest version in the repositories}" ;;
        motd_sistema) ONDE="/etc/update-motd.d"; VALOR="${PT:+sem mostrar o sistema}${EN:+without showing the system}" ;;
        xdmcp) ONDE="/etc/gdm3/custom.conf: [xdmcp]"; VALOR="${PT:+desligado}${EN:+off}" ;;
        correio_local) ONDE="${PT:+servidor de correio}${EN:+mail server}"; VALOR="${PT:+atende só a própria máquina}${EN:+serves only this machine}" ;;
        relogio_unico) ONDE="${PT:+serviços de hora}${EN:+time services}"; VALOR="${PT:+um só ligado}${EN:+only one on}" ;;
        timesyncd_ligado) ONDE="${PT:+serviço systemd-timesyncd.service}${EN:+service systemd-timesyncd.service}"; VALOR="${PT:+ligado}${EN:+on}" ;;
        sudo_instalado) ONDE="${PT:+pacote sudo}${EN:+package sudo}"; VALOR="${PT:+instalado}${EN:+installed}" ;;
        sudo_pty) ONDE="sudoers: use_pty"; VALOR="${PT:+ligado}${EN:+on}" ;;
        sudo_log) ONDE="${PT:+registro do sudo}${EN:+sudo log}"; VALOR="${PT:+gravado em disco}${EN:+written to disk}" ;;
        sudo_senha) ONDE="sudoers: !authenticate"; VALOR="${PT:+ausente}${EN:+absent}" ;;
        sudo_tempo) ONDE="sudoers: timestamp_timeout"; VALOR="${PT:+de 0 a $a minutos}${EN:+0 to $a minutes}" ;;
        pam_sem_remember) ONDE="/etc/pam.d/common-password: pam_unix"; VALOR="${PT:+sem remember}${EN:+without remember}" ;;
        pam_senha_aprovada) ONDE="/etc/pam.d/common-password: pam_unix"; VALOR="use_authtok" ;;
        troca_no_futuro) ONDE="/etc/shadow"; VALOR="${PT:+data de troca até hoje}${EN:+change date up to today}" ;;
        senha_vazia) ONDE="/etc/shadow"; VALOR="${PT:+com senha ou trancada}${EN:+with a password or locked}" ;;
        umask_root) ONDE="${PT:+/root/.profile e /root/.bashrc}${EN:+/root/.profile and /root/.bashrc}"; VALOR="${PT:+027 ou mais restrito}${EN:+027 or stricter}" ;;
        servico_sem_terminal) ONDE="${PT:+/etc/passwd: contas de sistema}${EN:+/etc/passwd: system accounts}"; VALOR="${PT:+shell nologin}${EN:+nologin shell}" ;;
        sem_terminal_trancada) ONDE="${PT:+/etc/shadow: contas sem terminal}${EN:+/etc/shadow: accounts without a shell}"; VALOR="${PT:+trancadas}${EN:+locked}" ;;
        senha_no_shadow) ONDE="/etc/passwd"; VALOR="${PT:+senhas só no /etc/shadow}${EN:+passwords only in /etc/shadow}" ;;
        grupo_shadow) ONDE="/etc/group: shadow"; VALOR="${PT:+vazio}${EN:+empty}" ;;
        pastas_pessoais) ONDE="${PT:+pastas pessoais}${EN:+home folders}"; VALOR="${PT:+existem, são do dono e estão em 750 ou mais restrito}${EN:+exist, belong to their owner and are 750 or stricter}" ;;
        rsyslog_modo) ONDE="rsyslog: FileCreateMode"; VALOR="${PT:+0640 ou mais restrito}${EN:+0640 or stricter}" ;;
        rsyslog_remoto) ONDE="${PT:+rsyslog: imtcp e imudp}${EN:+rsyslog: imtcp and imudp}"; VALOR="${PT:+desligados}${EN:+off}" ;;
        journald_rsyslog) ONDE="journald: ForwardToSyslog"; VALOR="yes" ;;
        manual) ONDE="${PT:+conferência à mão}${EN:+manual check}"; VALOR="${PT:+veja por que este controle existe}${EN:+see why this control exists}" ;;
        apport) ONDE="apport"; VALOR="${PT:+desligado}${EN:+off}" ;;
        limite_core) ONDE="/etc/security/limits.d"; VALOR="* hard core 0" ;;
        coredump) ONDE="coredump.conf: ${a%%=*}"; VALOR="${a#*=}" ;;
        texto_sem_sistema) ONDE="$a"; VALOR="${PT:+sem mostrar o sistema}${EN:+without showing the system}" ;;
        motd_dinamico) ONDE="/run/motd.dynamic"; VALOR="${PT:+modo 644 ou mais restrito, dono root, grupo root}${EN:+mode 644 or stricter, owner root, group root}" ;;
        chrony_usuario) ONDE="/etc/chrony: user"; VALOR="_chrony" ;;
        lista_permitidos) ONDE="${a%% *}"; VALOR="${PT:+existe, modo 640 ou mais restrito, dono root}${EN:+exists, mode 640 or stricter, owner root}" ;;
        su_restrito) ONDE="/etc/pam.d/su: pam_wheel"; VALOR="${PT:+só o grupo $a usa su}${EN:+only the $a group uses su}" ;;
        pam_faillock) ONDE="${PT:+/etc/pam.d/common-auth e common-account}${EN:+/etc/pam.d/common-auth and common-account}"; VALOR="${PT:+pam_faillock ligado}${EN:+pam_faillock on}" ;;
        pam_historico) ONDE="/etc/pam.d/common-password"; VALOR="${PT:+pam_pwhistory ligado}${EN:+pam_pwhistory on}" ;;
        pam_sem_nullok) ONDE="/etc/pam.d/common-*: pam_unix"; VALOR="${PT:+sem nullok}${EN:+without nullok}" ;;
        tmout) ONDE="/etc/profile.d: TMOUT"; VALOR="${PT:+de 1 a $a segundos}${EN:+1 to $a seconds}" ;;
        umask) ONDE="${PT:+/etc/login.defs e /etc/profile.d: umask}${EN:+/etc/login.defs and /etc/profile.d: umask}"; VALOR="${PT:+$a ou mais restrito}${EN:+$a or stricter}" ;;
        journald) ONDE="journald.conf"; VALOR="${a// /, }" ;;
        logs) ONDE="/var/log"; VALOR="${PT:+sem permissão larga}${EN:+without loose permissions}" ;;
        aide) ONDE="${PT:+pacote aide}${EN:+package aide}"; VALOR="${PT:+instalado, com a base criada}${EN:+installed, with the database created}" ;;
        escrita_mundial) ONDE="${PT:+arquivos e pastas do sistema}${EN:+files and folders of the system}"; VALOR="${PT:+nenhum gravável por todos}${EN:+none world-writable}" ;;
        arquivos_ponto) ONDE="${PT:+arquivos ocultos das pastas pessoais}${EN:+hidden files in the home folders}"; VALOR="${PT:+sem permissão larga}${EN:+without loose permissions}" ;;
        pastas_ponto) ONDE="${PT:+pastas ocultas das pastas pessoais}${EN:+hidden folders in the home folders}"; VALOR="${PT:+sem permissão larga}${EN:+without loose permissions}" ;;
        validade_senha)
            if [[ "$a" == max* ]]; then ONDE="${PT:+/etc/login.defs e /etc/shadow: validade}${EN:+/etc/login.defs and /etc/shadow: expiry}"; else ONDE="${PT:+/etc/default/useradd e /etc/shadow: conta parada}${EN:+/etc/default/useradd and /etc/shadow: idle account}"; fi
            VALOR="${PT:+até ${a#* } dias}${EN:+up to ${a#* } days}" ;;
        gdm)
            ONDE="/etc/dconf/db/local.d"
            case "$a" in
                banner) VALOR="${PT:+aviso na tela de entrada}${EN:+notice on the sign-in screen}" ;;
                lista) VALOR="${PT:+sem a lista de usuários}${EN:+without the user list}" ;;
                bloqueio) VALOR="${PT:+tela trancada por inatividade}${EN:+screen locked when idle}" ;;
                autorun) VALOR="${PT:+mídia não abre sozinha}${EN:+media does not open by itself}" ;;
            esac ;;
    esac
}

pergunta() { # pergunta <texto> <resposta exata que confirma>
    local r=""
    ((ASSUME_SIM)) && return 0
    read -r -p "$1 $2: " r || true
    [[ "$r" == "$2" ]]
}

aviso_full() { # aviso_full <ids pendentes...>
    local n id q partes=""
    for n in "${NIVEIS[@]}"; do q=0; for id in "$@"; do [[ "${NIVEL[$id]}" != "$n" ]] || q=$((q + 1)); done; partes+="${partes:+, }$q ${NOMES[$n]}"; done
    printf '\n%s%s%s\n' "$C_VERM" "${PT:+ATENÇÃO: MODO FULL}${EN:+CAUTION: FULL MODE}" "$C_0"
    echo "${PT:+Aplica de uma vez todo o catálogo: $# controle(s) ($partes).}${EN:+Applies the whole catalog at once: $# control(s) ($partes).}"
    echo "${PT:+O impacto pode ser muito grande: parar serviços, cortar a rede, impedir login e acesso remoto.}${EN:+The impact can be very large: stopped services, network cut off, sign-in and remote access blocked.}"
    for id in "$@"; do [[ "${NIVEL[$id]}" != critico || -z "${MOTIVO[$id]}" ]] || printf '  - %s\n' "${MOTIVO[$id]}"; done | sort -u
    echo "${PT:+Só siga com janela combinada, backup completo ou snapshot e outro meio de entrar na máquina.}${EN:+Go ahead only with an agreed maintenance window, a full backup or snapshot, and another way into the machine.}"
    echo "${PT:+O caminho recomendado é um nível por vez: baixo, medio, alto e critico.}${EN:+The recommended path is one level at a time: low, medium, high and critical.}"
}

opcoes_da_escolha() { # define OPCOES: o que foi escolhido na tela, em parâmetros
    local n id marcados todos niveis="" fora="" sim="" criticos=0 qtd_fora=0 qtd_sim=0 aspa="'\\''"
    for n in ${SO_NIVEIS//,/ }; do
        marcados=0; todos=0
        for id in "${TODOS[@]}"; do
            [[ "${NIVEL[$id]}" == "$n" && "${SITUACAO[$id]}" == pendente ]] || continue
            todos=$((todos + 1))
            [[ ",$FORA," != *",$id,"* ]] || continue
            marcados=$((marcados + 1)); qtd_sim=$((qtd_sim + 1)); sim+="${sim:+,}$id"
            [[ "$n" != critico ]] || criticos=1
        done
        # Nível em que nada foi marcado sai do comando: melhor que listar cada controle dele em --exclude
        ((FULL || marcados || todos == 0)) || continue
        niveis+="${niveis:+,}${NIVEL_INGLES[$n]}"
        for id in "${TODOS[@]}"; do [[ "${NIVEL[$id]}" != "$n" || ",$FORA," != *",$id,"* ]] || { fora+="${fora:+,}$id"; qtd_fora=$((qtd_fora + 1)); }; done
    done
    if ((FULL)); then OPCOES="--full"
    elif ((qtd_sim < qtd_fora)); then OPCOES="--control $sim"; fora=""
    else OPCOES="--level $niveis"; fi
    [[ -z "$fora" ]] || OPCOES+=" --exclude $fora"
    ((!FULL && !criticos)) || OPCOES+=" --accept-risk"
    # O que foi passado ao abrir o script também muda o resultado, e precisa ir junto
    [[ "$AVISO" == "$AVISO_PADRAO" ]] || OPCOES+=" --banner '${AVISO//\'/$aspa}'"
    ((!FORCAR_ROTEAMENTO)) || OPCOES+=" --force-routing"
    [[ "$IDIOMA_PEDIDO" == auto ]] || OPCOES+=" --language $IDIOMA"
    OPCOES="--action apply $OPCOES --silent"
}
mostra_comando() {
    local OPCOES
    opcoes_da_escolha
    printf '\n%s%s%s\n\n%s %s\n\n' "$C_AZUL" "${PT:+Esta escolha em um comando só, para automação:}${EN:+This selection as a single command, for automation:}" "$C_0" "$(comando)" "$OPCOES"
    local quem="--silent"; [[ "$OPCOES" != *" --accept-risk "* ]] || quem+="${PT:+ e }${EN:+ and }--accept-risk"
    echo "  ${PT:+Ele não pergunta nada: quem usa $quem já aceita o aviso abaixo.}${EN:+It asks nothing: whoever uses $quem already accepts the disclaimer below.}"
    [[ "$OPCOES" == *" --control "* ]] || echo "  ${PT:+Em outra máquina, ele aplica também o que lá estiver pendente e aqui já está certo ou não se aplica.}${EN:+On another machine, it also applies what is pending there and is already right, or not applicable, here.}"
}

aplica() {
    local id n menor="" pend=() criticos=0 certos=0 falhas=0 palavra=APPLY niveis texto nivel
    local CODIGO PORQUE SOLUCAO DETALHE_ERRO ONDE_ERRO
    local -A tropecos=()
    for id in "${IDS[@]}"; do
        [[ "${SITUACAO[$id]}" == pendente ]] || continue
        pend+=("$id"); [[ "${NIVEL[$id]}" != critico ]] || criticos=$((criticos + 1))
    done
    if ((${#pend[@]} == 0)); then
        for id in "${IDS[@]}"; do [[ "${SITUACAO[$id]}" != "a mao" ]] || falhas=$((falhas + 1)); done
        if ((falhas)); then log_warn "${PT:+Nada a mudar: do que você pediu, $falhas só se corrige à mão. A lista está acima.}${EN:+Nothing to change: of what you asked for, $falhas can only be fixed manually. The list is above.}"; else log_ok "${PT:+Nada a mudar.}${EN:+Nothing to change.}"; fi
        fecha_relatorio
        return 0
    fi
    if ((FULL)); then
        palavra="ACCEPT RISK"; aviso_full "${pend[@]}"
    else
        for n in "${NIVEIS[@]}"; do for id in "${pend[@]}"; do [[ "${NIVEL[$id]}" != "$n" || -n "$menor" ]] || menor="$n"; done; done
        proximo_nivel
        # Só avisa de nível que ficou para trás. O próximo pode ser um acima, quando quase tudo deste foi deixado de fora
        [[ "${NIVEIS[*]}" != *"$PROXIMO"*" $menor"* || -z "$PROXIMO" ]] || log_warn "${PT:+O nível $PROXIMO ainda tem $PROXIMO_N pendente(s). O caminho gradual é terminar um nível, observar e só então subir.}${EN:+The ${NOMES[$PROXIMO]} level still has $PROXIMO_N pending. The gradual path is to finish one level, watch it, and only then move up.}"
    fi
    if ((ASSUME_SIM && !ACEITO_RISCO && (FULL || criticos))); then
        recusa RISK_NOT_ACCEPTED "${PT:+Há controle crítico na seleção, e sem perguntas ele exige o aceite do risco. Nada foi alterado.}${EN:+There is a critical control in the selection, and without questions it requires accepting the risk. Nothing was changed.}" "${PT:+Leia o risco de cada um no Analyze e, se concordar, acrescente --accept-risk.}${EN:+Read the risk of each one in Analyze and, if you agree, add --accept-risk.}"
        return 2
    fi
    if ((criticos && !FULL)); then palavra=CRITICAL; log_warn "${PT:+$criticos controle(s) crítico(s): podem cortar a rede ou trancar o acesso. Mantenha uma sessão root aberta.}${EN:+$criticos critical control(s): they may cut off the network or lock you out. Keep a root session open.}"; fi
    for id in "${pend[@]}"; do [[ "${NIVEL[$id]}" == baixo ]] || { log_info "${PT:+Para saber o que pode quebrar nesta máquina, rode antes o Analyze.}${EN:+To know what may break on this machine, run Analyze first.}"; break; }; done
    mostra_volta
    mostra_ponto
    ((!INTERATIVO)) || mostra_comando
    mostra_aviso
    echo
    for id in "${IDS[@]}"; do [[ "${SITUACAO[$id]}" != conforme ]] || certos=$((certos + 1)); done
    if ((certos)); then
        if ((${#pend[@]} == 1)); then texto="${PT:+Só 1 pendente entra.}${EN:+Only 1 pending goes in.}"; else texto="${PT:+Só os ${#pend[@]} pendentes entram.}${EN:+Only the ${#pend[@]} pending go in.}"; fi
        echo "${PT:+$certos já estão certos e não serão tocados.}${EN:+$certos already right and will not be touched.} $texto"
    fi
    n="$palavra"; ((!ASSUME_SIM)) || n="$( ((SILENCIOSO)) && echo --silent || echo --yes)"
    if ! pergunta "${PT:+Para aceitar o aviso e aplicar ${#pend[@]} controle(s), digite}${EN:+To accept the disclaimer and apply ${#pend[@]} control(s), type}" "$palavra"; then
        registro DISCLAIMER marco "${PT:+Aviso de responsabilidade não aceito por quem executou.}${EN:+Disclaimer not accepted by whoever ran it.} ${RESPONSABILIDADE[*]}" result declined by "$n"
        echo "${PT:+Cancelado. Nada foi alterado.}${EN:+Cancelled. Nothing was changed.}"; CANCELADO=1; return 0
    fi
    registro DISCLAIMER marco "${PT:+Aviso de responsabilidade aceito por quem executou.}${EN:+Disclaimer accepted by whoever ran it.} ${RESPONSABILIDADE[*]}" result accepted by "$n" accept_risk "$( ((ACEITO_RISCO)) && echo true || echo false)"

    niveis="$(for id in "${pend[@]}"; do echo "${NIVEL[$id]}"; done | sort -u | paste -sd,)"
    abre_aplicacao "$niveis" "${#pend[@]}" || { falha ERROR "" BACKUP_FAILED "${PT:+Não consegui gravar o backup. Nada foi alterado.}${EN:+Could not write the backup. Nothing was changed.}" "${PT:+Veja se $RAIZ_FIXA e $RAIZ_TMP têm espaço e aceitam gravação.}${EN:+Check whether $RAIZ_FIXA and $RAIZ_TMP have space and accept writes.}" "$RAIZ_FIXA/$FOTO"; return 1; }
    ((!FOTO_NOVA)) || log_warn "${PT:+Não havia um Check antes: tirei a foto da máquina e salvei o backup em $RAIZ_FIXA/$FOTO}${EN:+There was no Check before: the snapshot was taken and the backup was saved to $RAIZ_FIXA/$FOTO}"
    SAIDA[backup]="$FOTO"; SAIDA[mudou]=true; SAIDA[reiniciar]=true
    registro BACKUP info "${PT:+O que cada controle muda será anotado antes em $BK_FIXO e $BK_TMP}${EN:+What each control changes will be written first to $BK_FIXO and $BK_TMP}" result success backup "$FOTO"
    log_info "${PT:+Aplicando ${#pend[@]} controle(s). Pode levar alguns minutos.}${EN:+Applying ${#pend[@]} control(s). It may take a few minutes.}"
    for id in "${pend[@]}"; do
        nivel="${NIVEL_INGLES[${NIVEL[$id]}]^}"; texto="${ACHADO[$id]:-${PT:+sem detalhe}${EN:+no detail}}"
        # Uma linha antes e outra depois: se a máquina cair no meio, o registro mostra em qual controle foi
        registro CONTROL info "${PT:+Aplicando $id ${TITULO[$id]}. Estava: $texto}${EN:+Applying $id ${TITULO[$id]}. It was: $texto}" control "$id" level "$nivel" result started
        DETALHE=""
        "a_${TIPO[$id]}" "${ARGS[$id]}" 2>"$TRABALHO/erro" || { explica "$(<"$TRABALHO/erro")"; tropecos[$id]="$CODIGO"$'\t'"$PORQUE"$'\t'"$SOLUCAO"$'\t'"$DETALHE_ERRO"; }
    done
    # Mexer em ip_forward faz o kernel repor outros valores: reaplica o arquivo inteiro
    [[ ! -f "$SYSCTL_ARMOR" ]] || sysctl -q -p "$SYSCTL_ARMOR" >/dev/null 2>&1 || true

    avalia "${TODOS[@]}" # relê a máquina toda: só conta o que, lido de volta do sistema, está conforme
    for id in "${pend[@]}"; do
        nivel="${NIVEL_INGLES[${NIVEL[$id]}]^}"
        case "${SITUACAO[$id]}" in
            conforme) FEITO[$id]="Aplicado|${PT:+Não atendia, e foi ajustado para o recomendado.}${EN:+It was not met, and it was set to the recommended value.}"
                registro CONTROL info "${PT:+Aplicado}${EN:+Applied} $id ${TITULO[$id]}" control "$id" level "$nivel" result success; continue ;;
            "nao se aplica") registro CONTROL info "${PT:+$id deixou de se aplicar: outro controle retirou o recurso}${EN:+$id no longer applies: another control removed the feature}" control "$id" level "$nivel" result not_applicable; continue ;;
        esac
        falhas=$((falhas + 1)); ONDE_ERRO="a_${TIPO[$id]}"
        if [[ -n "${tropecos[$id]:-}" ]]; then IFS=$'\t' read -r CODIGO PORQUE SOLUCAO DETALHE_ERRO <<<"${tropecos[$id]}"
        else
            CODIGO=NOT_PERSISTED; DETALHE_ERRO=""; PORQUE="${PT:+A mudança foi feita, mas não ficou.}${EN:+The change was made, but it did not stay.}"
            SOLUCAO="${PT:+Outra ferramenta ou arquivo manda neste item, como Ansible, Landscape ou cloud-init. Veja no detalhe onde ele está definido.}${EN:+Another tool or file controls this item, such as Ansible, Landscape or cloud-init. See in the detail where it is set.}"
        fi
        falha CONTROL "$id ${TITULO[$id]}" "$CODIGO" "$PORQUE" "$SOLUCAO" "${DETALHE_ERRO:-${ACHADO[$id]%; }}" control "$id" level "$nivel"
        FEITO[$id]="Falhou|$PORQUE $SOLUCAO"
    done
    SAIDA[aplicados]=$((${#FEITO[@]} - falhas)); SAIDA[falhas]=$falhas
    printf '\n%s\n' "${PT:+${SAIDA[aplicados]} controle(s) aplicado(s), $falhas com falha.}${EN:+${SAIDA[aplicados]} control(s) applied, $falhas failed.}"
    EVOLUIU=1; evolucao todos; SAIDA[adesao_antes]="$AD_ANTES"; SAIDA[adesao]="$AD_PCT"
    echo "${PT:+Adesão à baseline:}${EN:+Baseline compliance:} $EVOLUCAO."
    fecha_relatorio
    echo; echo "${PT:+Reinicie quando puder e confira se tudo sobe.}${EN:+Restart when you can and check that everything comes up.}"
    log_warn "${PT:+Depois de reiniciar, rode o Check: ele confere o que ficou e salva o backup deste ponto. Sem ele, o Restore desfaz o próximo nível junto com este.}${EN:+After restarting, run Check: it verifies what stayed and saves the backup of this point. Without it, Restore undoes the next level together with this one.}"
    mostra_proximo
    echo "${PT:+Para desfazer:}${EN:+To undo:} $(comando) --action restore --backup $FOTO"
    ((falhas == 0))
}

nome_item() { # nome_item <campos do manifesto...>: o item em palavras, para a tela e o registro
    local tipo="$1"; shift
    case "$tipo" in
        arquivo) tipo="${PT:+arquivo}${EN:+file}" ;;
        ausente) tipo="${PT:+arquivo criado}${EN:+created file}" ;;
        pasta) tipo="${PT:+pasta criada}${EN:+created folder}" ;;
        modo) tipo="${PT:+permissão}${EN:+permissions}" ;;
        modo_usuario) tipo="${PT:+permissão}${EN:+permissions}" ;;
        servico) tipo="${PT:+serviço}${EN:+service}" ;;
        pacote) tipo="${PT:+pacote}${EN:+package}" ;;
        chage) tipo="${PT:+validade da senha}${EN:+password expiry}" ;;
        chage_data) tipo="${PT:+data da senha}${EN:+password date}" ;;
        tranca) tipo="${PT:+conta trancada}${EN:+locked account}" ;;
        shell) tipo="${PT:+terminal da conta}${EN:+account shell}" ;;
        membro) tipo="${PT:+membro de grupo}${EN:+group member}" ;;
        reinicia) tipo="${PT:+reinício do serviço}${EN:+service restart}" ;;
        grupo) tipo="${PT:+grupo criado}${EN:+created group}" ;;
        montagem) tipo="${PT:+montagem}${EN:+mount}" ;;
    esac
    case "${2:-}" in presente | ausente | vazia | inativo | -) set -- "$1" ;; esac
    printf '%s' "$tipo $*"
}
volta_item() { # <pasta do backup> <campos do manifesto...>
    local bk="$1" tipo="$2" a="$3" b="${4:-}" c="${5:-}" d="${6:-}"
    [[ "$tipo" =~ ^(arquivo|ausente|pasta|modo|modo_usuario)$ ]] && { [[ "$a" == /* && "/$a/" != *"/../"* ]] || { nega BACKUP_INVALID "${PT:+O manifesto do backup traz um caminho que não é válido.}${EN:+The backup manifest has a path that is not valid.}" "${PT:+O arquivo pode ter sido alterado. Compare com a outra cópia, em $RAIZ_FIXA ou $RAIZ_TMP.}${EN:+The file may have been changed. Compare it with the other copy, in $RAIZ_FIXA or $RAIZ_TMP.}"; return 1; }; }
    case "$tipo" in
        arquivo) mkdir -p -- "$(dirname -- "$a")" && rm -f -- "$a" && cp -a -- "$bk/arquivos$a" "$a" ;;
        ausente) rm -f -- "$a" ;;
        pasta) rmdir -- "$a" 2>/dev/null || true ;;
        modo) [[ ! -e "$a" ]] || { chown -- "$c:$d" "$a" && chmod -- "$b" "$a"; } ;;
        modo_usuario) [[ ! -e "$a" ]] || runuser -u "$c" -- chmod -- "$b" "$a" ;;
        sysctl) sysctl -qw "$a=$b" ;;
        servico)
            systemctl unmask -- "$a" >/dev/null 2>&1 || true
            case "$b" in enabled*) systemctl enable -- "$a" >/dev/null ;; masked*) systemctl mask -- "$a" >/dev/null ;; disabled) systemctl disable -- "$a" >/dev/null ;; esac
            if [[ "$c" == active ]]; then systemctl start -- "$a"; elif [[ "$c" == inactive ]]; then systemctl stop -- "$a" 2>/dev/null || true; fi ;;
        pacote)
            if [[ "$b" == presente ]]; then tem_pacote "$a" || apt install --no-install-recommends "$a" >/dev/null
            else [[ -z "$(estado_pacote "$a")" ]] || A_REMOVER+=("$a"); fi ;;
        chage) chage -M "$b" -I "$c" "$a" ;;
        chage_data) chage -d "$b" "$a" ;;
        tranca) if ! getent passwd "$a" >/dev/null; then return 0; elif [[ "$b" == vazia ]]; then passwd -d "$a" >/dev/null; else usermod -U -- "$a"; fi ;;
        shell) ! getent passwd "$a" >/dev/null || usermod -s "$b" -- "$a" ;;
        membro) ! getent passwd "$a" >/dev/null || gpasswd -a "$a" "$b" >/dev/null ;;
        reinicia) systemctl try-restart -- "$a" 2>/dev/null || true ;;
        grupo) ! getent group "$a" >/dev/null || groupdel "$a" ;;
        montagem) ! findmnt -M "$a" >/dev/null || mount -o "remount,$b" "$a" ;;
        ufw) ! tem ufw || ufw --force disable >/dev/null ;;
        *) nega BACKUP_INVALID "${PT:+O manifesto do backup traz um item que o ArmorL não conhece.}${EN:+The backup manifest has an item ArmorL does not know.}" "${PT:+Use a versão do ArmorL que fez este backup.}${EN:+Use the ArmorL version that made this backup.}"; return 1 ;;
    esac
}

itens_do_manifesto() { # do último para o primeiro. Linha sem o fim foi cortada: a mudança dela não chegou a ser feita
    if [[ -n "$(tail -c1 -- "$1")" ]]; then sed '$d' -- "$1"; else cat -- "$1"; fi | sed '/^#/d' | tac
}
confere_aplicacao() { # roda para todas antes da primeira volta: um problema na segunda deixaria a máquina no meio do caminho
    local p maquina
    p="$(pasta_aplicacao "$1")"
    [[ -n "$p" ]] || { falha RESTORE "" BACKUP_UNREADABLE "${PT:+Não consegui ler o manifesto de $1. Nada foi restaurado.}${EN:+Could not read the manifest of $1. Nothing was restored.}" "${PT:+O arquivo foi cortado, por disco cheio ou queda de energia. A configuração de antes está em etc.tar.gz, na pasta do Check.}${EN:+The file was cut short, by a full disk or a power loss. The previous configuration is in etc.tar.gz, in the Check folder.}" "$RAIZ_FIXA/$1/manifesto.tsv" backup "${1%%/*}"; return 1; }
    IFS=$'\t' read -r _ maquina _ <"$p/manifesto.tsv"
    [[ "$maquina" == "$HOSTNAME" ]] || { falha RESTORE "" BACKUP_OTHER_MACHINE "${PT:+O backup ${1%%/*} é de outra máquina ($maquina).}${EN:+Backup ${1%%/*} belongs to another machine ($maquina).}" "${PT:+Restaure na máquina de origem. Os valores de uma não servem para a outra.}${EN:+Restore it on the machine it came from. The values of one do not fit the other.}" "" backup "${1%%/*}"; return 1; }
}
restaura_um() { # restaura_um <aplicação>
    local bk linha falhas=0 A_REMOVER=() campos k v r nome CODIGO PORQUE SOLUCAO DETALHE_ERRO ONDE_ERRO=volta_item id="${1%%/*}"
    bk="$(pasta_aplicacao "$1")"; nome="$(nome_aplicacao "$1")"
    registro RESTORE marco "${PT:+Desfazendo $nome}${EN:+Undoing $nome}" backup "$id" result started
    SAIDA[mudou]=true; SAIDA[reiniciar]=true
    while IFS= read -r linha; do
        IFS=$'\t' read -r -a campos <<<"$linha"
        # Pacotes instalados pelo ArmorL saem juntos, antes de voltar os arquivos que eles mexeram
        if ((${#A_REMOVER[@]})) && [[ "${campos[0]}" != pacote ]]; then
            remove_pacotes "${A_REMOVER[@]}" 2>"$TRABALHO/erro" || { falhas=$((falhas + 1)); explica "$(<"$TRABALHO/erro")"; falha ITEM "${PT:+Pacotes que não saíram:}${EN:+Packages not removed:} ${A_REMOVER[*]}" "$CODIGO" "$PORQUE" "$SOLUCAO" "$DETALHE_ERRO" backup "$id"; }
            A_REMOVER=()
        fi
        if volta_item "$bk" "${campos[@]}" 2>"$TRABALHO/erro"; then registro ITEM info "${PT:+Voltou ao que era:}${EN:+Back to what it was:} $(nome_item "${campos[@]}")" backup "$id" result success
        else falhas=$((falhas + 1)); explica "$(<"$TRABALHO/erro")"; falha ITEM "$(nome_item "${campos[@]}")" "$CODIGO" "$PORQUE" "$SOLUCAO" "$DETALHE_ERRO" backup "$id"; fi
    done < <(itens_do_manifesto "$bk/manifesto.tsv")
    # Segunda passada: repor ip_forward muda outros parâmetros de rede
    while IFS=$'\t' read -r _ k v; do sysctl -qw "$k=$v" 2>/dev/null || true; done < <(grep -P '^sysctl\t' "$bk/manifesto.tsv" || true)
    systemctl daemon-reload 2>/dev/null || true
    systemctl try-reload-or-restart systemd-journald ssh.service 2>/dev/null || true
    if ((falhas)); then
        SAIDA[falhas]=$falhas
        log_warn "${PT:+$nome: $falhas item(ns) não voltaram. Parei aqui.}${EN:+$nome: $falhas item(s) not restored. Stopped here.}"
        registro RESTORE erro "${PT:+$nome: $falhas item(ns) não voltaram}${EN:+$nome: $falhas item(s) not restored}" backup "$id" result failure
        return 1
    fi
    registro RESTORE marco "${PT:+Desfeito: $nome}${EN:+Undone: $nome}" backup "$id" result success
    for r in "$RAIZ_FIXA" "$RAIZ_TMP"; do [[ ! -d "$r/$1" ]] || date -u +%FT%TZ >"$r/$1/restaurado"; done
    echo "${PT:+Desfeito: $nome.}${EN:+Undone: $nome.}"
}

restaura() {
    local todas lista=() fila=() a f r="" i id rc=0 quais="" desfaz
    mapfile -t todas < <(lista_fotos)
    for f in "${todas[@]}"; do [[ -z "$(aplicacoes_de "$f")" ]] || { lista+=("$f"); quais+="${quais:+, }$f"; }; done
    ((${#lista[@]})) || { echo "${PT:+Nenhuma aplicação do ArmorL está valendo nesta máquina: não há o que desfazer.}${EN:+No ArmorL change is in effect on this machine: there is nothing to undo.}"; return 0; }
    # O Check feito depois do último Apply guarda a máquina já alterada: voltar para ele não desfaria nada
    [[ "$BACKUP" != latest ]] || BACKUP="${lista[0]}"
    if [[ -z "$BACKUP" ]] && ((ASSUME_SIM)); then falha ERROR "" BACKUP_NOT_CHOSEN "${PT:+Falta dizer para qual Check voltar.}${EN:+The Check to go back to was not given.}" "${PT:+Acrescente --backup latest, para o Check anterior ao último Apply, ou --backup com o nome da pasta.}${EN:+Add --backup latest, for the Check before the last Apply, or --backup with the folder name.}" ""; return 1; fi
    if [[ -z "$BACKUP" ]]; then
        echo
        for i in "${!lista[@]}"; do
            desfaz=""; while IFS= read -r a; do desfaz+="${desfaz:+; }$(nome_aplicacao "$a")"; done < <(aplicacoes_de "${lista[$i]}")
            echo "  [$((i + 1))] $(nome_foto "${lista[$i]}"). ${PT:+Desfaz:}${EN:+Undoes:} $desfaz"
        done
        ((${#lista[@]} == 1)) || echo "  ${PT:+Voltar para um mais antigo desfaz também o que está acima dele.}${EN:+Going back to an older one also undoes what is listed above it.}"
        read -r -p "${PT:+Voltar para qual? (número, Enter cancela)}${EN:+Go back to which one? (number, Enter cancels)} " r || true
        [[ "$r" =~ ^[0-9]{1,4}$ ]] && ((10#$r >= 1 && 10#$r <= ${#lista[@]})) || { echo "${PT:+Cancelado.}${EN:+Cancelled.}"; CANCELADO=1; return 0; }
        BACKUP="${lista[$((10#$r - 1))]}"
    fi
    if [[ " ${todas[*]} " != *" $BACKUP "* || -e "$(pasta_foto "$BACKUP")/superada" ]]; then falha ERROR "" BACKUP_NOT_FOUND "${PT:+O backup $BACKUP não existe ou já foi restaurado.}${EN:+Backup $BACKUP does not exist or was already restored.}" "${PT:+Disponíveis:}${EN:+Available:} $quais." ""; return 1; fi
    # Para voltar a uma foto, tudo o que veio depois dela sai antes, da mudança mais nova para a mais antiga
    for f in "${lista[@]}"; do [[ "$f" < "$BACKUP" ]] || while IFS= read -r a; do fila+=("$a"); done < <(aplicacoes_de "$f"); done
    if ((${#fila[@]} == 0)); then echo "$(nome_foto "$BACKUP"): ${PT:+nada foi aplicado depois dele, então não há o que desfazer.}${EN:+nothing was applied after it, so there is nothing to undo.}"; return 0; fi
    echo "${PT:+Volto para:}${EN:+Going back to:} $(nome_foto "$BACKUP")."
    desfaz=""; for a in "${fila[@]}"; do desfaz+="${desfaz:+; }$(nome_aplicacao "$a")"; done
    echo "${PT:+O que será desfeito:}${EN:+What will be undone:} $desfaz."
    for a in "${fila[@]}"; do confere_aplicacao "$a" || return 1; done
    pergunta "${PT:+Para restaurar, digite}${EN:+To restore, type}" RESTORE || { echo "${PT:+Cancelado.}${EN:+Cancelled.}"; CANCELADO=1; return 0; }
    fotografa
    SAIDA[backup]="$BACKUP"
    for a in "${fila[@]}"; do restaura_um "$a" || { rc=1; break; }; done
    # As fotos mais novas mostram uma máquina que não existe mais: o próximo Apply não pode anotar nelas
    ((rc)) || for f in "${todas[@]}"; do for r in "$RAIZ_FIXA" "$RAIZ_TMP"; do [[ ! "$f" > "$BACKUP" || ! -f "$r/$f/foto.tsv" ]] || date -u +%FT%TZ >"$r/$f/superada"; done; done
    avalia "${TODOS[@]}"
    for id in "${TODOS[@]}"; do [[ "${SITUACAO[$id]}" != pendente || "${ANTES[$id]}" == pendente ]] || FEITO[$id]="Restaurado|${PT:+Voltou ao que era antes do Apply.}${EN:+Back to what it was before Apply.}"; done
    EVOLUIU=1; evolucao todos; SAIDA[adesao_antes]="$AD_ANTES"; SAIDA[adesao]="$AD_PCT"
    echo "${PT:+Adesão à baseline:}${EN:+Baseline compliance:} $EVOLUCAO."
    fecha_relatorio
    ((rc)) || echo "${PT:+Reinicie para tudo valer.}${EN:+Restart for everything to take effect.}"
    return "$rc"
}

# =============================================================================
# Modo interativo
# =============================================================================
le_opcao() { # le_opcao <texto> <expressão que aceita>: define R; na terceira resposta que não serve, desiste
    local _i
    for _i in 1 2 3; do
        R=""; read -r -p "$1: " R || { R=""; return 0; }
        [[ ! "$R" =~ $2 ]] || return 0
        echo "${PT:+  Não entendi. Digite o número de uma das opções acima.}${EN:+  Not understood. Type the number of one of the options above.}"
    done
    R=""
}

escolhe_acao() { # define ESCOLHA; vazia para sair
    local f a volta="${PT:+nada para desfazer por enquanto}${EN:+nothing to undo yet}"
    while IFS= read -r f; do
        a="$(aplicacoes_de "$f")"; [[ -n "$a" ]] || continue
        a="$(nome_aplicacao "${a%%$'\n'*}")"; volta="${PT:+desfazer o que foi aplicado. O último foi $a}${EN:+undo what was applied. The last one was $a}"; break
    done < <(lista_fotos)
    printf '\n%s%s%s\n' "$C_AZUL" "${PT:+O que você quer fazer?}${EN:+What do you want to do?}" "$C_0"
    echo "  [1] Check      ${PT:+verificar: mede a adesão e salva o backup. Comece por aqui}${EN:+measure compliance and save the backup. Start here}"
    echo "  [2] Analyze    ${PT:+analisar: o que mudaria e o que pode quebrar, sem mudar nada}${EN:+what would change and what may break, without changing anything}"
    echo "  [3] Apply      ${PT:+aplicar: todos os controles de um nível ou só os que você marcar}${EN:+every control of a level or only the ones you select}"
    echo "  [4] Restore    ${PT:+restaurar: }$volta"
    echo "  [0] ${PT:+Sair}${EN:+Exit}"
    le_opcao "${PT:+Opção}${EN:+Option}" '^[0-4]$'
    case "$R" in 1) ESCOLHA=check ;; 2) ESCOLHA=analyze ;; 3) ESCOLHA=apply ;; 4) ESCOLHA=restore ;; *) ESCOLHA="" ;; esac
}

escolhe_nivel() { # deixa em IDS só os níveis escolhidos; vazio quando a pessoa volta ao início
    local n id q nome i=0 novo=()
    printf '\n%s%s%s\n' "$C_AZUL" "${PT:+Qual nível?}${EN:+Which level?}" "$C_0"
    for n in "${NIVEIS[@]}"; do
        q=0; for id in "${IDS[@]}"; do [[ "${NIVEL[$id]}" != "$n" || "${SITUACAO[$id]}" != pendente ]] || q=$((q + 1)); done
        nome=""; [[ -z "$PT" ]] || printf -v nome '%-9s' "$n"
        i=$((i + 1)); printf '%s  [%d] %-9s %s%d %s%s\n' "$(cor_nivel "$n")" "$i" "${NIVEL_INGLES[$n]^}" "$nome" "$q" "${PT:+pendente(s)}${EN:+pending}" "$C_0"
    done
    printf '  %s\n' "[5] ${PT:+Todos}${EN:+All}" "[0] ${PT:+Voltar ao início}${EN:+Back to the start}"
    le_opcao "${PT:+Opção (mais de um: 1,2)}${EN:+Option (more than one: 1,2)}" '^([1-5]([,; ]+[1-5])*|0)$'
    R="${R//[,;]/ }"
    [[ " $R " != *" 5 "* ]] || { R="1 2 3 4"; FULL=1; }
    SO_NIVEIS=""
    for n in "${!NIVEIS[@]}"; do [[ " $R " != *" $((n + 1)) "* ]] || SO_NIVEIS+="${SO_NIVEIS:+,}${NIVEIS[$n]}"; done
    [[ "$SO_NIVEIS" != "$(IFS=,; echo "${NIVEIS[*]}")" ]] || FULL=1
    for id in "${IDS[@]}"; do [[ -z "$SO_NIVEIS" || ",$SO_NIVEIS," != *",${NIVEL[$id]},"* ]] || novo+=("$id"); done
    IDS=("${novo[@]}")
}

le_marcas() { # le_marcas <resposta> <ids...>: define ALVOS e ESTRANHOS a partir de "3,5-9 1.1.2.3"
    local x de ate i itens
    read -r -a itens <<<"${1//[,;]/ }"; shift
    ALVOS=(); ESTRANHOS=""
    for x in "${itens[@]}"; do
        if [[ " $* " == *" $x "* ]]; then [[ " ${ALVOS[*]} " == *" $x "* ]] || ALVOS+=("$x"); continue; fi
        [[ "$x" =~ ^([0-9]{1,3})(-([0-9]{1,3}))?$ ]] || { ESTRANHOS+=" $x"; continue; }
        de=$((10#${BASH_REMATCH[1]})); ate=$((10#${BASH_REMATCH[3]:-$de}))
        ((de >= 1 && ate <= $# && de <= ate)) || { ESTRANHOS+=" $x"; continue; }
        for ((i = de; i <= ate; i++)); do [[ " ${ALVOS[*]} " == *" ${!i} "* ]] || ALVOS+=("${!i}"); done
    done
}

mostra_marcas() { # mostra_marcas <ids...>: as linhas da lista digitada
    local id i=0 marca
    for id in "${pend[@]}"; do
        i=$((i + 1))
        [[ " $* " == *" $id "* ]] || continue
        marca=" "; [[ -z "${marcado[$id]:-}" ]] || marca=x
        printf '%s  [%s] %3d  %-12s %s%s%s\n' "$(cor_nivel "${NIVEL[$id]}")" "$marca" "$i" "$id" "${TITULO[$id]}" "${apontado[$id]:+  <- ${PT:+análise}${EN:+analysis}: ${NOMES[${apontado[$id]}]}}" "$C_0"
    done
}

lista_digitada() { # muda marcado; falha quando a pessoa volta. Só para quando não dá para ler tecla por tecla
    local id sem_sentido=0 ALVOS ESTRANHOS
    echo; mostra_marcas "${pend[@]}"
    printf '\n%s\n' "${PT:+Só o que tiver [x] será aplicado. O resto fica de fora.}${EN:+Only what is marked [x] will be applied. The rest is left out.}"
    printf '  %s\n' "${PT:+3,5-9 ou 2.2.4   marca, ou tira a marca}${EN:+3,5-9 or 2.2.4   select, or unselect}" "${PT:+A                marca todos}${EN:+A                select all}" "${PT:+N                tira a marca de todos}${EN:+N                unselect all}" \
        "${PT:+L                mostra a lista de novo}${EN:+L                show the list again}" "${PT:+Enter            avança}${EN:+Enter            continue}" "${PT:+0                volta ao início, sem aplicar nada}${EN:+0                back to the start, nothing applied}"
    while ((sem_sentido < 3)); do
        R=0; read -r -p "${PT:+${#marcado[@]} de ${#pend[@]} marcado(s)}${EN:+${#marcado[@]} of ${#pend[@]} selected}: " R || R=0
        case "${R^^}" in
            0) return 1 ;;
            "") ((${#marcado[@]} == 0)) || return 0
                sem_sentido=$((sem_sentido + 1)); echo "${PT:+  Nada marcado ainda. Marque pelo menos um, ou 0 para voltar.}${EN:+  Nothing selected yet. Select at least one, or 0 to go back.}" ;;
            L) mostra_marcas "${pend[@]}" ;;
            N) marcado=() ;;
            A) for id in "${pend[@]}"; do marcado[$id]=1; done ;;
            *) le_marcas "$R" "${pend[@]}"
                if [[ -n "$ESTRANHOS" ]]; then sem_sentido=$((sem_sentido + 1)); echo "${PT:+  Não está na lista:$ESTRANHOS. Nenhuma marca mudou.}${EN:+  Not in the list:$ESTRANHOS. No selection was changed.}"; continue; fi
                sem_sentido=0
                for id in "${ALVOS[@]}"; do if [[ -n "${marcado[$id]:-}" ]]; then unset "marcado[$id]"; else marcado[$id]=1; fi; done
                mostra_marcas "${ALVOS[@]}" ;;
        esac
    done
    return 1
}

tem_teclado() { [[ -t 0 && -t 1 && "${TERM:-dumb}" != dumb ]]; }
le_tecla() { # define TECLA: um nome ou o próprio caractere; falha se o teclado acabou
    local k resto=""
    IFS= read -rsn1 k || return 1
    case "$k" in "") TECLA=enter; return 0 ;; $'\e') ;; *) TECLA="$k"; return 0 ;; esac
    # Seta chega como Esc e mais dois ou três caracteres de uma vez. Esc sozinho não traz mais nada
    while IFS= read -rsn1 -t 0.1 k; do resto+="$k"; [[ "$resto" == [[O]* && ("$resto" == ? || "$k" != [A-Za-z~]) ]] || break; done
    case "$resto" in
        "") TECLA=esc ;;
        [[O]A) TECLA=cima ;;
        [[O]B) TECLA=baixo ;;
        "[5~") TECLA=pgcima ;;
        "[6~") TECLA=pgbaixo ;;
        [[O]H | "[1~") TECLA=inicio ;;
        [[O]F | "[4~") TECLA=fim ;;
        *) TECLA=outra ;;
    esac
}

lista_setas() { # muda marcado; falha quando a pessoa volta
    local total=${#pend[@]} atual=0 topo=0 tamanho="" altura largura visiveis linha=0 recado="" id i k cor texto nota cabe marca TECLA volta=1
    local desenhado=() cores=()
    for id in "${pend[@]}"; do cores+=("$(cor_nivel "${NIVEL[$id]}")"); done
    vai() { # vai <linha do bloco>: anda só o que falta, a partir de onde o cursor está
        (($1 <= linha)) || printf '\e[%dB' "$(($1 - linha))"
        (($1 >= linha)) || printf '\e[%dA' "$((linha - $1))"
        printf '\r'; linha=$1
    }
    desenha() { # desenha <linha do bloco> <cor> <texto>: só o que mudou
        [[ "${desenhado[$1]:-}" != "$2$3" ]] || return 0
        desenhado[$1]="$2$3"; vai "$1"; printf '%s%s%s\e[K' "$2" "${3:0:largura - 1}" $'\e[0m'
    }
    TERMINAL="$(stty -g)"; stty -echo -icanon # sem isto, a tecla apertada durante o desenho aparece na tela
    while :; do
        k="$(stty size)"
        if [[ "$k" != "$tamanho" ]]; then # primeira vez, ou a janela mudou de tamanho: um bloco novo de linhas
            tamanho="$k"; altura="${k% *}"; largura="${k#* }"
            ((altura >= 8)) || altura=24
            ((largura >= 50)) || largura=80
            visiveis=$((total < altura - 4 ? total : altura - 4)); desenhado=()
            for ((i = 0; i < visiveis + 3; i++)); do echo; done
            linha=$((visiveis + 2))
        fi
        ((atual >= topo)) || topo=$atual
        ((atual < topo + visiveis)) || topo=$((atual - visiveis + 1))
        desenha 0 "$C_AZUL" "${PT:+Setas: mover   Espaço: marcar   A: todos   N: nenhum   Enter: avançar   Esc: voltar}${EN:+Arrows: move   Space: select   A: all   N: none   Enter: continue   Esc: back}"
        for ((i = 0; i < visiveis; i++)); do
            k=$((topo + i)); id="${pend[$k]}"; cor="${cores[$k]}"
            marca=" "; [[ -z "${marcado[$id]:-}" ]] || marca=x
            printf -v texto ' [%s] %3d  %-12s ' "$marca" "$((k + 1))" "$id"
            nota="${apontado[$id]:+  <- ${PT:+análise}${EN:+analysis}: ${NOMES[${apontado[$id]}]}}"
            # Em janela estreita quem encolhe é o título, para a nota da análise não sumir
            cabe=$((largura - 2 - ${#texto} - ${#nota})); ((cabe >= 5)) || cabe=5
            if ((${#TITULO[$id]} > cabe)); then texto+="${TITULO[$id]:0:cabe - 3}..."; else texto+="${TITULO[$id]}"; fi
            if ((k == atual)); then desenha $((i + 1)) "$cor"$'\e[7m' ">$texto$nota"; else desenha $((i + 1)) "$cor" " $texto$nota"; fi
        done
        id="${pend[$atual]}"
        desenha $((visiveis + 1)) "${recado:+$C_AMAR}" "${PT:+${#marcado[@]} de $total marcado(s). Linha $((atual + 1)) de $total, nível ${NIVEL[$id]}.}${EN:+${#marcado[@]} of $total selected. Line $((atual + 1)) of $total, ${NOMES[${NIVEL[$id]}]} level.} $recado"
        vai $((atual - topo + 1)); printf '\e[3C'

        recado=""
        le_tecla || break
        case "${TECLA^^}" in
            CIMA) atual=$((atual - 1)) ;;
            BAIXO) atual=$((atual + 1)) ;;
            PGCIMA) atual=$((atual - visiveis)) ;;
            PGBAIXO) atual=$((atual + visiveis)) ;;
            INICIO) atual=0 ;;
            FIM) atual=$((total - 1)) ;;
            " ") if [[ -n "${marcado[$id]:-}" ]]; then unset "marcado[$id]"; else marcado[$id]=1; fi ;;
            A) for id in "${pend[@]}"; do marcado[$id]=1; done ;;
            N) marcado=() ;;
            ENTER) ((${#marcado[@]} == 0)) || { volta=0; break; }
                recado="${PT:+Nada marcado: use o espaço.}${EN:+Nothing selected: use the space bar.}" ;;
            ESC | 0) break ;;
        esac
        ((atual >= 0)) || atual=0
        ((atual < total)) || atual=$((total - 1))
    done
    vai $((visiveis + 2)); devolve_terminal
    return "$volta"
}

escolhe_controles() { # tira de IDS, e põe em FORA, o que não for marcado; IDS vazio quando a pessoa volta
    local id pend=() quebram="" novo=() fora="" sim="" nota
    local -A marcado=() apontado=()
    for id in "${IDS[@]}"; do [[ "${SITUACAO[$id]}" != pendente ]] || pend+=("$id"); done
    while IFS=$'\t' read -r id nota; do apontado[$id]="$nota"; done <"$APONTADOS"
    for id in "${pend[@]}"; do [[ "${apontado[$id]:-}" != "deve quebrar" ]] || quebram+="${quebram:+, }$id"; done
    printf '\n%s%s%s\n' "$C_AZUL" "${PT:+O que aplicar?}${EN:+What should be applied?}" "$C_0"
    echo "  [1] ${PT:+Todos}${EN:+All} (${#pend[@]})${quebram:+. ${PT:+A análise diz que deve quebrar algo}${EN:+The analysis says these are likely to break something}: $quebram}"
    printf '  %s\n' "[2] ${PT:+Escolher na lista}${EN:+Choose from the list}" "[0] ${PT:+Voltar ao início}${EN:+Back to the start}"
    le_opcao "${PT:+Opção}${EN:+Option}" '^[0-2]$'
    case "$R" in 1) return 0 ;; 2) ;; *) IDS=(); return 0 ;; esac

    if tem_teclado; then lista_setas || { IDS=(); return 0; }; else lista_digitada || { IDS=(); return 0; }; fi
    for id in "${IDS[@]}"; do
        if [[ "${SITUACAO[$id]}" != pendente ]]; then novo+=("$id")
        elif [[ -n "${marcado[$id]:-}" ]]; then novo+=("$id"); sim+="${sim:+, }$id"
        else FORA+="${FORA:+,}$id"; fora+="${fora:+, }$id"; fi
    done
    ((${#marcado[@]} == ${#pend[@]})) || FULL=0
    if ((${#marcado[@]} * 2 > ${#pend[@]})); then echo "${PT:+Marcados: ${#marcado[@]} de ${#pend[@]}.${fora:+ Fica de fora: $fora}}${EN:+Selected: ${#marcado[@]} of ${#pend[@]}.${fora:+ Left out: $fora}}"
    else echo "${PT:+Marcados: ${#marcado[@]} de ${#pend[@]}: $sim}${EN:+Selected: ${#marcado[@]} of ${#pend[@]}: $sim}"; fi
    IDS=("${novo[@]}")
}

interativo() {
    local rc ESCOLHA R
    APONTADOS="$(mktemp -- "$RAIZ_TMP/apontados.XXXXXX")"
    trap 'rm -f -- "$APONTADOS"' EXIT
    mostra_aviso
    while :; do
        escolhe_acao
        [[ -n "$ESCOLHA" ]] || return 0
        # Cada ação roda num processo filho: nada do que ela escolheu ou leu sobra para a próxima
        trap - ERR; set +e
        (
            set -e; trap 'ao_falhar "$LINENO" "$BASH_COMMAND"' ERR; trap 'ao_sair $?' EXIT; vigia_sinais
            ACAO="$ESCOLHA"; executa
        )
        rc=$?
        set -e; trap 'ao_falhar "$LINENO" "$BASH_COMMAND"' ERR
        if ((rc != VOLTAR)); then echo; read -r -p "${PT:+Enter volta ao início}${EN:+Enter goes back to the start} " R || return 0; fi
    done
}

# =============================================================================
readonly VOLTAR=9 # código do processo filho quando a pessoa volta ou cancela no modo interativo
termina() { ((!INTERATIVO || !CANCELADO)) || exit "$VOLTAR"; exit "$1"; }

executa() { # a ação que está em ACAO, do começo ao fim; termina com exit
    local a rc=0 niveis="" pend=()
    INICIO=$SECONDS; ULTIMO_ERRO=""; HORA="$(date +%H:%M)"; DIA="$(date +%F)"
    registro START marco "${PT:+Início: $ACAO, $( ((INTERATIVO)) && echo "pelo modo interativo" || echo "por parâmetros")}${EN:+Start: $ACAO, $( ((INTERATIVO)) && echo "from interactive mode" || echo "from parameters")}" version "$VERSAO" \
        source "$( ((INTERATIVO)) && echo menu || echo parameters)" user "${SUDO_USER:-root}" profile ubuntu language "$IDIOMA"
    TRABALHO="$(mktemp -d)"
    le_catalogo || exit 1
    if [[ "$ACAO" == restore ]]; then restaura || rc=1; termina "$rc"; fi

    # Avalia o catálogo inteiro: a adesão é da máquina, não só do nível escolhido
    filtra || exit 2
    log_info "${PT:+Verificando ${#TODOS[@]} controles}${EN:+Checking ${#TODOS[@]} controls}"
    fotografa
    resumo
    if [[ "$ACAO" != check ]]; then
        if ((INTERATIVO)); then escolhe_nivel; ((${#IDS[@]})) || { CANCELADO=1; termina 0; }; fi
        echo; mostra_pendentes
    fi
    for a in "${IDS[@]}"; do [[ "${SITUACAO[$a]}" != pendente ]] || pend+=("$a"); done
    if ((INTERATIVO && ${#pend[@]})) && [[ "$ACAO" == apply ]]; then
        escolhe_controles; ((${#IDS[@]})) || { CANCELADO=1; termina 0; }
        pend=(); for a in "${IDS[@]}"; do [[ "${SITUACAO[$a]}" != pendente ]] || pend+=("$a"); done
    fi
    SAIDA[pendentes]=${#pend[@]}
    for a in ${SO_NIVEIS//,/ }; do niveis+="${niveis:+,}${NIVEL_INGLES[$a]^}"; done
    [[ -n "$niveis$SO_IDS" ]] || niveis=all
    registro SELECTION info "${PT:+${#pend[@]} controle(s) pendente(s) na seleção}${EN:+${#pend[@]} pending control(s) selected}" level "$niveis" control "$SO_IDS" pending "${#pend[@]}" excluded "$FORA"

    # Como esta execução aparece no relatório do dia: "Apply Low", "Apply Full", "Apply 2.4.1.2, 2.4.1.3"
    if [[ "$ACAO" != check ]]; then
        a="${SO_IDS//[!,]/}"
        if ((FULL)); then ESCOLHIDO=Full
        elif ((${#a} >= 3)); then ESCOLHIDO="$((${#a} + 1)) ${PT:+controles}${EN:+controls}"
        elif [[ -n "$SO_IDS" ]]; then ESCOLHIDO="${SO_IDS//,/, }"
        elif [[ -n "$SO_NIVEIS" ]]; then ESCOLHIDO="${niveis//,/, }"; fi
        for a in "${TODOS[@]}"; do [[ ",$FORA," != *",$a,"* || "${SITUACAO[$a]}" != pendente ]] || DE_FORA+="${DE_FORA:+,}$a"; done
    fi

    case "$ACAO" in
        check)
            tira_foto 0 || { falha ERROR "" BACKUP_FAILED "${PT:+Não consegui gravar o backup.}${EN:+Could not write the backup.}" "${PT:+Veja se $RAIZ_FIXA e $RAIZ_TMP têm espaço e aceitam gravação.}${EN:+Check whether $RAIZ_FIXA and $RAIZ_TMP have space and accept writes.}" "$RAIZ_FIXA/$FOTO"; termina 1; }
            SAIDA[backup]="$FOTO"; echo
            if ((FOTO_NOVA)); then log_ok "${PT:+Backup salvo em $RAIZ_FIXA/$FOTO}${EN:+Backup saved to $RAIZ_FIXA/$FOTO}"
            else log_ok "${PT:+Nada mudou desde o último Check. O backup continua valendo: $RAIZ_FIXA/$FOTO}${EN:+Nothing changed since the last Check. The backup is still valid: $RAIZ_FIXA/$FOTO}"; fi
            echo "  ${PT:+Se algo der errado depois do Apply, o Restore volta a máquina para este ponto.}${EN:+If something goes wrong after Apply, Restore brings the machine back to this point.}"
            fecha_relatorio; mostra_proximo ;;
        analyze)
            if ((${#pend[@]} == 0)); then log_ok "${PT:+Nada a mudar.}${EN:+Nothing to change.}"
            else ((!FULL)) || aviso_full "${pend[@]}"; analisa; fi
            fecha_relatorio
            echo "${PT:+Nada foi alterado.}${EN:+Nothing was changed.}" ;;
        apply) aplica || rc=$? ;;
    esac
    termina "$rc"
}

main() {
    local a
    for a in "$@"; do [[ "$a" != --silent ]] || { silencia; break; }; done
    trap 'ao_sair $?' EXIT; vigia_sinais
    parse_args "$@"
    SISTEMA="$(. /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-Linux}")"
    printf '%sArmorL %s - %s%s\n' "$C_AZUL" "$VERSAO" "${PT:+hardening customizado para Ubuntu, com base no CIS}${EN:+customized Ubuntu hardening, based on CIS}" "$C_0"
    printf '%s%s%s\n' "$C_AMAR" "${PT:+Em homologação: uso em produção ainda não validado.}${EN:+Under testing: not validated for production use yet.}" "$C_0"
    echo "${PT:+Máquina: }${EN:+Machine: } $HOSTNAME, $SISTEMA"
    checa_requisitos || exit 2
    { prepara_raiz "$RAIZ_TMP" && prepara_raiz "$RAIZ_FIXA"; } || exit 2
    abre_log || { recusa LOG_NOT_CREATED "${PT:+Não consegui criar o execution.log em $RAIZ_FIXA e $RAIZ_TMP.}${EN:+Could not create execution.log in $RAIZ_FIXA and $RAIZ_TMP.}" "${PT:+Veja se o disco tem espaço e aceita gravação.}${EN:+Check whether the disk has space and accepts writes.}"; exit 2; }
    echo "${PT:+Registro:}${EN:+Log:     } ${LOGS[0]}"
    [[ "$ACAO" == menu ]] || executa
    INTERATIVO=1; interativo
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then main "$@"; exit; fi
return 0 2>/dev/null || exit 0

# Os controles: um por linha, com os campos separados por tabulação. "-" quer dizer vazio.
#   número, impacto, tipo, argumentos e, em português e em inglês: título, o que pode quebrar (ou como resolver,
#   nos que o ArmorL só aponta), seção e por que o controle existe
# A ordem da lista é a ordem de aplicação.
#__CONTROLES__
#:4.1.1	baixo	pacote_instala	ufw	Instalar o firewall UFW	Install the UFW firewall	-	-	4.1 Firewall UFW	4.1 UFW firewall	O UFW é a forma mais simples de manter um firewall no Ubuntu. Sem ele, cada serviço instalado fica exposto à rede.	UFW is the simplest way to keep a firewall on Ubuntu. Without it, every installed service is exposed to the network.
#:1.1.1.1	baixo	modulo	cramfs	Bloquear o módulo cramfs	Block the cramfs module	-	-	1.1 Discos e partições	1.1 Disks and partitions	O cramfs é um sistema de arquivos antigo, de aparelho embarcado. Ninguém monta isso numa estação, e código sem uso também tem falha.	cramfs is an old file system for embedded devices. No one mounts it on a workstation, and unused code has flaws too.
#:1.1.1.2	baixo	modulo	freevxfs	Bloquear o módulo freevxfs	Block the freevxfs module	-	-	1.1 Discos e partições	1.1 Disks and partitions	O freevxfs lê discos de Unix antigos. Sem o módulo, um disco preparado para explorá-lo não funciona.	freevxfs reads disks from old Unix systems. Without the module, a disk prepared to exploit it does not work.
#:1.1.1.3	baixo	modulo	hfs	Bloquear o módulo hfs	Block the hfs module	-	-	1.1 Discos e partições	1.1 Disks and partitions	O HFS vem de Macs muito antigos. Deixar o kernel sem ele fecha uma porta que só um atacante usaria.	HFS comes from very old Macs. Leaving it out of the kernel closes a door only an attacker would use.
#:1.1.1.4	baixo	modulo	hfsplus	Bloquear o módulo hfsplus	Block the hfsplus module	-	-	1.1 Discos e partições	1.1 Disks and partitions	O HFS+ é o formato de Macs anteriores. Um pen drive malicioso nesse formato já serviu para atacar o kernel.	HFS+ is the format of older Macs. A malicious USB stick in that format has already been used to attack the kernel.
#:1.1.1.5	baixo	modulo	jffs2	Bloquear o módulo jffs2	Block the jffs2 module	-	-	1.1 Discos e partições	1.1 Disks and partitions	O JFFS2 é feito para memória flash de roteador. Numa estação não há uso legítimo.	JFFS2 is made for router flash memory. On a workstation there is no legitimate use.
#:1.1.1.11	baixo	manual	-	Bloquear módulos de sistemas de arquivos sem uso	Block unused file system modules	O scanner não dá nota a este item: revise à mão	Scanners do not score this item: review it by hand	1.1 Discos e partições	1.1 Disks and partitions	Cada sistema de arquivos carregado e sem uso é código do kernel à espera de um disco adulterado.	Every loaded and unused file system is kernel code waiting for a tampered disk.
#:1.1.2.1.1	medio	particao	/tmp	Separar o /tmp do resto do disco	Separate /tmp from the rest of the disk	Ligue o tmpfs do systemd: systemctl unmask tmp.mount && systemctl enable tmp.mount, e reinicie. O que houver no /tmp de hoje some da vista	Turn on the systemd tmpfs: systemctl unmask tmp.mount && systemctl enable tmp.mount, and restart. Whatever is in /tmp today goes out of sight	1.1 Discos e partições	1.1 Disks and partitions	Com o /tmp separado, alguém que o encha não derruba o resto do sistema, e dá para aplicar restrições só nele.	With /tmp separate, someone who fills it does not bring down the rest of the system, and restrictions can apply to it alone.
#:1.1.2.1.2	baixo	montagem	/tmp nodev	/tmp sem arquivos de dispositivo (nodev)	/tmp without device files (nodev)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Ninguém deve criar um arquivo de dispositivo no /tmp, que daria acesso direto ao disco.	No one should create a device file in /tmp, which would give direct access to the disk.
#:1.1.2.1.3	baixo	montagem	/tmp nosuid	/tmp sem ganho de privilégio (nosuid)	/tmp without privilege escalation (nosuid)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Um programa deixado no /tmp não deve rodar com o poder do dono dele.	A program left in /tmp should not run with its owner's power.
#:1.1.2.1.4	medio	montagem	/tmp noexec	/tmp sem execução de programas (noexec)	/tmp without program execution (noexec)	Instaladores que se extraem e rodam em /tmp param de funcionar	Installers that extract and run in /tmp stop working	1.1 Discos e partições	1.1 Disks and partitions	O /tmp aceita gravação de todos e é onde um invasor costuma largar o primeiro programa. Aqui ele não executa.	/tmp accepts writes from everyone and is where an intruder usually drops the first program. Here it does not run.
#:1.1.2.2.1	medio	particao	/dev/shm	Separar o /dev/shm do resto do sistema	Separate /dev/shm from the rest of the system	Acrescente ao /etc/fstab: tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec 0 0, e reinicie	Add to /etc/fstab: tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec 0 0, and restart	1.1 Discos e partições	1.1 Disks and partitions	A memória compartilhada separada permite limitar tamanho e tirar a permissão de execução.	Separate shared memory makes it possible to limit its size and remove execute permission.
#:1.1.2.2.2	baixo	montagem	/dev/shm nodev	/dev/shm sem arquivos de dispositivo (nodev)	/dev/shm without device files (nodev)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Impede criar arquivos de dispositivo na memória compartilhada, que todos podem gravar.	Prevents creating device files in shared memory, which everyone can write to.
#:1.1.2.2.3	baixo	montagem	/dev/shm nosuid	/dev/shm sem ganho de privilégio (nosuid)	/dev/shm without privilege escalation (nosuid)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Um arquivo na memória compartilhada não ganha privilégio ao ser executado.	A file in shared memory does not gain privileges when executed.
#:1.1.2.2.4	medio	montagem	/dev/shm noexec	/dev/shm sem execução de programas (noexec)	/dev/shm without program execution (noexec)	Raro: programas que executam código a partir de memória compartilhada	Rare: programs that run code from shared memory	1.1 Discos e partições	1.1 Disks and partitions	Malware gosta do /dev/shm porque não deixa rastro no disco. Sem execução, perde esse esconderijo.	Malware likes /dev/shm because it leaves no trace on disk. Without execution, it loses that hiding place.
#:1.1.2.3.2	baixo	montagem	/home nodev	/home sem arquivos de dispositivo (nodev)	/home without device files (nodev)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Pasta pessoal não é lugar de arquivo de dispositivo.	A home folder is no place for a device file.
#:1.1.2.3.3	baixo	montagem	/home nosuid	/home sem ganho de privilégio (nosuid)	/home without privilege escalation (nosuid)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Evita que alguém guarde na pasta pessoal um programa que rode como root.	Prevents someone from keeping in the home folder a program that runs as root.
#:1.1.2.4.2	baixo	montagem	/var nodev	/var sem arquivos de dispositivo (nodev)	/var without device files (nodev)	-	-	1.1 Discos e partições	1.1 Disks and partitions	O /var guarda dados de serviços, e um dispositivo criado ali burlaria as permissões do disco.	/var holds service data, and a device created there would bypass disk permissions.
#:1.1.2.4.3	baixo	montagem	/var nosuid	/var sem ganho de privilégio (nosuid)	/var without privilege escalation (nosuid)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Se um serviço for invadido, o que ele gravar no /var não roda com privilégio de outra conta.	If a service is compromised, what it writes to /var does not run with another account's privileges.
#:1.1.2.5.2	baixo	montagem	/var/tmp nodev	/var/tmp sem arquivos de dispositivo (nodev)	/var/tmp without device files (nodev)	-	-	1.1 Discos e partições	1.1 Disks and partitions	O /var/tmp também aceita gravação de todos, então vale o mesmo cuidado do /tmp com dispositivos.	/var/tmp also accepts writes from everyone, so the same care as /tmp applies to devices.
#:1.1.2.5.3	baixo	montagem	/var/tmp nosuid	/var/tmp sem ganho de privilégio (nosuid)	/var/tmp without privilege escalation (nosuid)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Programa largado no /var/tmp não ganha o poder do dono.	A program dropped in /var/tmp does not gain its owner's power.
#:1.1.2.5.4	medio	montagem	/var/tmp noexec	/var/tmp sem execução de programas (noexec)	/var/tmp without program execution (noexec)	Instaladores que rodam em /var/tmp param de funcionar	Installers that run in /var/tmp stop working	1.1 Discos e partições	1.1 Disks and partitions	O /var/tmp sobrevive ao reinício, o que o torna bom para quem quer continuar na máquina. Sem execução, não serve.	/var/tmp survives a restart, which makes it good for whoever wants to stay on the machine. Without execution, it is no use.
#:1.1.2.6.2	baixo	montagem	/var/log nodev	/var/log sem arquivos de dispositivo (nodev)	/var/log without device files (nodev)	-	-	1.1 Discos e partições	1.1 Disks and partitions	A pasta de logs só tem texto, e dispositivo ali é sinal de problema.	The log folder only holds text, and a device there is a sign of trouble.
#:1.1.2.6.3	baixo	montagem	/var/log nosuid	/var/log sem ganho de privilégio (nosuid)	/var/log without privilege escalation (nosuid)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Nada que esteja entre os logs deve rodar com privilégio.	Nothing among the logs should run with privileges.
#:1.1.2.6.4	baixo	montagem	/var/log noexec	/var/log sem execução de programas (noexec)	/var/log without program execution (noexec)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Log não se executa. Se alguém gravar um programa ali, ele não roda.	Logs are not executed. If someone writes a program there, it does not run.
#:1.1.2.7.2	baixo	montagem	/var/log/audit nodev	/var/log/audit sem arquivos de dispositivo (nodev)	/var/log/audit without device files (nodev)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Os registros de auditoria ficam protegidos de arquivos de dispositivo.	Audit records are protected from device files.
#:1.1.2.7.3	baixo	montagem	/var/log/audit nosuid	/var/log/audit sem ganho de privilégio (nosuid)	/var/log/audit without privilege escalation (nosuid)	-	-	1.1 Discos e partições	1.1 Disks and partitions	Um arquivo entre os registros de auditoria não ganha privilégio.	A file among the audit records does not gain privileges.
#:1.1.2.7.4	baixo	montagem	/var/log/audit noexec	/var/log/audit sem execução de programas (noexec)	/var/log/audit without program execution (noexec)	-	-	1.1 Discos e partições	1.1 Disks and partitions	A área de auditoria serve só para guardar registros, nunca para executar.	The audit area only serves to keep records, never to run programs.
#:1.2.1.1	baixo	manual	-	Prender cada repositório à própria chave	Tie each repository to its own key	O scanner não dá nota a este item: revise à mão	Scanners do not score this item: review it by hand	1.2 Pacotes e atualizações	1.2 Packages and updates	Cada repositório fica preso à própria chave. Uma chave de terceiro não passa a valer para os pacotes do Ubuntu.	Each repository is tied to its own key. A third party's key does not become valid for Ubuntu packages.
#:1.2.1.3	baixo	permissao	/usr/share/keyrings/* 644 root root	Proteger os arquivos de chave do APT	Protect the APT key files	-	-	1.2 Pacotes e atualizações	1.2 Packages and updates	Quem altera as chaves do APT consegue fazer o sistema aceitar um pacote falso.	Whoever changes the APT keys can make the system accept a fake package.
#:1.2.1.4	baixo	permissao	/etc/apt/trusted.gpg.d 755 root root	Proteger a pasta trusted.gpg.d do APT	Protect the APT trusted.gpg.d folder	-	-	1.2 Pacotes e atualizações	1.2 Packages and updates	Uma chave posta nesta pasta vale para todos os repositórios. Só o root pode gravar nela.	A key placed in this folder is valid for every repository. Only root can write to it.
#:1.2.1.5	baixo	permissao	/etc/apt/auth.conf.d 755 root root	Proteger a pasta auth.conf.d do APT	Protect the APT auth.conf.d folder	-	-	1.2 Pacotes e atualizações	1.2 Packages and updates	Os arquivos desta pasta guardam senhas de repositórios particulares. Só o root pode gravar nela.	The files in this folder hold passwords of private repositories. Only root can write to it.
#:1.2.1.6	baixo	permissao	/etc/apt/auth.conf.d/*.conf 640 root root,_apt	Proteger as senhas de repositório do APT	Protect the APT repository passwords	-	-	1.2 Pacotes e atualizações	1.2 Packages and updates	Usuário e senha de repositório estão em texto puro nesses arquivos. Só o APT precisa ler.	Repository user names and passwords are in plain text in these files. Only APT needs to read them.
#:1.2.1.7	baixo	permissao	/usr/share/keyrings 755 root root	Proteger a pasta de chaves /usr/share/keyrings	Protect the /usr/share/keyrings key folder	-	-	1.2 Pacotes e atualizações	1.2 Packages and updates	As chaves dos repositórios ficam aqui. Trocar uma delas é aceitar pacotes de um estranho.	The repository keys are here. Swapping one means accepting packages from a stranger.
#:1.2.1.8	baixo	permissao	/etc/apt/sources.list.d 755 root root	Proteger a pasta sources.list.d do APT	Protect the APT sources.list.d folder	-	-	1.2 Pacotes e atualizações	1.2 Packages and updates	Quem grava nesta pasta acrescenta um repositório próprio e entrega o pacote que quiser, como root.	Whoever writes to this folder adds their own repository and delivers any package they like, as root.
#:1.2.1.9	baixo	permissao	/etc/apt/sources.list.d/* 644 root root	Proteger os arquivos de repositório do APT	Protect the APT repository files	-	-	1.2 Pacotes e atualizações	1.2 Packages and updates	Mudar um destes arquivos desvia as atualizações para outro servidor.	Changing one of these files diverts updates to another server.
#:1.2.1.10	medio	repositorio_https	/etc/apt/sources.list	Usar HTTPS nos repositórios principais	Use HTTPS in the main repositories	Troque http:// por https:// no arquivo e rode apt update. Se o servidor não atender por https, escolha um espelho que atenda	Change http:// to https:// in the file and run apt update. If the server does not support https, choose a mirror that does	1.2 Pacotes e atualizações	1.2 Packages and updates	Com HTTPS, quem está na rede não vê o que a máquina instala nem segura uma atualização sem ser notado.	With HTTPS, whoever is on the network does not see what the machine installs or hold back an update unnoticed.
#:1.2.1.11	medio	repositorio_https	/etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources	Usar HTTPS nos repositórios extras	Use HTTPS in the extra repositories	Troque http:// por https:// no arquivo e rode apt update. Se o servidor não atender por https, escolha um espelho que atenda	Change http:// to https:// in the file and run apt update. If the server does not support https, choose a mirror that does	1.2 Pacotes e atualizações	1.2 Packages and updates	O mesmo cuidado vale para os repositórios extras: baixar por conexão cifrada.	The same care applies to extra repositories: download over an encrypted connection.
#:1.2.1.12	medio	apt_opcao	Acquire::AllowInsecureRepositories	Recusar repositório sem assinatura	Refuse unsigned repositories	Repositório interno sem assinatura para de atualizar	Unsigned internal repositories stop updating	1.2 Pacotes e atualizações	1.2 Packages and updates	Repositório sem assinatura não prova de quem é. O APT deve recusá-lo.	An unsigned repository does not prove whose it is. APT should refuse it.
#:1.2.1.13	medio	apt_opcao	Acquire::AllowWeakRepositories	Recusar repositório com assinatura fraca	Refuse repositories with weak signatures	Repositório interno com assinatura antiga (MD5 ou SHA-1) para de atualizar	Internal repositories with old signatures (MD5 or SHA-1) stop updating	1.2 Pacotes e atualizações	1.2 Packages and updates	Assinatura feita com algoritmo fraco pode ser forjada e vale quase o mesmo que nenhuma.	A signature made with a weak algorithm can be forged and is worth almost as little as none.
#:1.2.1.14	medio	apt_opcao	Acquire::AllowDowngradeToInsecureRepositories	Recusar repositório que deixou de ser assinado	Refuse repositories that are no longer signed	Repositório que perdeu a assinatura para de atualizar	Repositories that lost their signature stop updating	1.2 Pacotes e atualizações	1.2 Packages and updates	Um repositório que era assinado e deixou de ser pode ter sido trocado. O APT precisa parar e avisar.	A repository that was signed and no longer is may have been swapped. APT needs to stop and warn.
#:1.2.1.15	baixo	conf	/etc/apt/apt.conf.d/99-zz-armor.conf|Acquire::Check-Date|"true";|apt	Conferir a data da lista de pacotes	Check the date of the package list	Relógio muito errado faz o apt recusar os repositórios	A very wrong clock makes apt refuse the repositories	1.2 Pacotes e atualizações	1.2 Packages and updates	A conferência de data impede que alguém sirva uma lista velha de pacotes para esconder uma correção.	Checking the date prevents someone from serving an old package list to hide a fix.
#:1.2.2.1	alto	manual	-	Manter o sistema atualizado	Keep the system up to date	Atualização pede janela própria: apt update && apt full-upgrade	Updating calls for its own window: apt update && apt full-upgrade	1.2 Pacotes e atualizações	1.2 Packages and updates	A maioria das invasões usa falha já corrigida. Atualizar é a defesa mais barata que existe.	Most intrusions use an already fixed flaw. Updating is the cheapest defense there is.
#:1.3.1.1	baixo	pacote_instala	apparmor apparmor-utils	Instalar o AppArmor	Install AppArmor	-	-	1.3 AppArmor	1.3 AppArmor	O AppArmor limita o que cada programa pode tocar, mesmo depois de invadido.	AppArmor limits what each program can touch, even after it is compromised.
#:1.3.1.2	medio	apparmor_partida	-	Ligar o AppArmor na partida	Turn on AppArmor at startup	Tire apparmor=0 do /etc/default/grub, rode update-grub e reinicie. Se não estiver lá, o kernel desta máquina não traz o AppArmor	Remove apparmor=0 from /etc/default/grub, run update-grub and restart. If it is not there, this machine's kernel does not include AppArmor	1.3 AppArmor	1.3 AppArmor	Instalado e desligado, o AppArmor não protege nada. Precisa subir junto com o sistema.	Installed but off, AppArmor protects nothing. It needs to start with the system.
#:1.3.1.4	medio	sysctl	kernel.apparmor_restrict_unprivileged_unconfined=1	Impedir que um programa escape do AppArmor	Prevent programs from escaping AppArmor	-	-	1.3 AppArmor	1.3 AppArmor	Fecha um desvio em que um programa comum saía do próprio perfil do AppArmor para escapar das restrições.	Closes a loophole in which an ordinary program left its own AppArmor profile to escape restrictions.
#:1.4.1	critico	manual	-	Pôr senha no GRUB	Set a GRUB password	Senha no GRUB: perder a senha impede recuperar a máquina. Defina com grub-mkpasswd-pbkdf2	GRUB password: losing it prevents recovering the machine. Set it with grub-mkpasswd-pbkdf2	1.4 Inicialização	1.4 Boot	Sem senha no GRUB, quem está diante da máquina muda a inicialização e entra como root.	Without a GRUB password, whoever is in front of the machine changes the boot and gets in as root.
#:1.4.2	baixo	permissao	/boot/grub/grub.cfg 600 root root	Proteger a configuração do GRUB	Protect the GRUB configuration	-	-	1.4 Inicialização	1.4 Boot	A configuração do GRUB mostra como o sistema sobe e pode guardar o hash da senha. Só o root lê.	The GRUB configuration shows how the system boots and may hold the password hash. Only root reads it.
#:1.5.1	baixo	sysctl	fs.protected_hardlinks=1	Proteger links físicos	Protect hard links	-	-	1.5 Proteção de processos	1.5 Process protection	Impede criar um atalho físico para o arquivo de outra pessoa e esperar que um programa do root mexa nele.	Prevents creating a hard link to someone else's file and waiting for a root program to touch it.
#:1.5.3	baixo	sysctl	kernel.yama.ptrace_scope=1/2/3	Impedir um processo de espiar outro	Prevent a process from spying on another	-	-	1.5 Proteção de processos	1.5 Process protection	Um programa não pode espiar a memória de outro da mesma pessoa, onde há senhas e chaves.	A program cannot spy on the memory of another one of the same person, where there are passwords and keys.
#:1.5.4	baixo	sysctl	fs.suid_dumpable=0	Não gerar cópia de memória de programa privilegiado	Do not dump the memory of privileged programs	O apport volta para 2 ao iniciar: aplique junto com 1.5.7	apport goes back to 2 at startup: apply together with 1.5.7	1.5 Proteção de processos	1.5 Process protection	Programa com privilégio que trava deixaria no disco uma cópia da memória, com segredos dentro.	A privileged program that crashes would leave a copy of its memory on disk, with secrets inside.
#:1.5.5	baixo	sysctl	kernel.dmesg_restrict=1	Esconder as mensagens do kernel	Hide kernel messages	dmesg passa a exigir sudo	dmesg now requires sudo	1.5 Proteção de processos	1.5 Process protection	As mensagens do kernel mostram endereços e aparelhos, informação útil para montar um ataque.	Kernel messages show addresses and devices, useful information for building an attack.
#:1.5.6	baixo	pacote_remove	prelink	Remover o prelink	Remove prelink	-	-	1.5 Proteção de processos	1.5 Process protection	O prelink altera os programas no disco, o que atrapalha a conferência de integridade e enfraquece o embaralhamento da memória.	prelink changes programs on disk, which hinders integrity checks and weakens memory shuffling.
#:1.5.7	baixo	apport	-	Desligar o relatório automático de erros	Turn off automatic error reporting	Sem relatório automático de falha de programa	No automatic report when a program crashes	1.5 Proteção de processos	1.5 Process protection	O relatório automático de erros guarda e envia cópias da memória, que podem ter dado da empresa.	Automatic error reporting stores and sends memory dumps, which may hold company data.
#:1.5.8	baixo	sysctl	kernel.kptr_restrict=1/2	Esconder os endereços do kernel	Hide kernel addresses	-	-	1.5 Proteção de processos	1.5 Process protection	Esconde os endereços internos do kernel, sem os quais boa parte dos ataques a ele não funciona.	Hides the kernel's internal addresses, without which many attacks on it do not work.
#:1.5.9	baixo	sysctl	kernel.randomize_va_space=2	Embaralhar os endereços de memória (ASLR)	Shuffle memory addresses (ASLR)	-	-	1.5 Proteção de processos	1.5 Process protection	Os programas ocupam lugares diferentes da memória a cada vez, e o atacante não sabe onde mirar.	Programs take different places in memory each time, and the attacker does not know where to aim.
#:1.5.10	baixo	limite_core	-	Zerar o limite de cópia de memória	Set the memory dump limit to zero	-	-	1.5 Proteção de processos	1.5 Process protection	Sem a cópia de memória na queda de um programa, senhas e chaves não acabam num arquivo esquecido.	Without a memory dump when a program crashes, passwords and keys do not end up in a forgotten file.
#:1.5.11	baixo	coredump	ProcessSizeMax=0	Não processar cópias de memória no systemd	Do not process memory dumps in systemd	-	-	1.5 Proteção de processos	1.5 Process protection	Com o tamanho zerado, o systemd não processa cópias da memória dos programas que caem.	With the size set to zero, systemd does not process memory dumps of crashed programs.
#:1.5.12	baixo	coredump	Storage=none	Não guardar cópias de memória em disco	Do not keep memory dumps on disk	-	-	1.5 Proteção de processos	1.5 Process protection	A cópia da memória não é guardada em disco, onde ficaria à espera de quem a achasse.	The memory dump is not kept on disk, where it would be waiting for whoever found it.
#:1.6.1	baixo	texto_sem_sistema	/etc/motd	Tirar a versão do sistema do /etc/motd	Remove the system version from /etc/motd	-	-	1.6 Avisos de acesso	1.6 Access warnings	A mensagem de entrada não deve dizer a versão do sistema, que indica quais falhas testar.	The login message should not say the system version, which indicates which flaws to test.
#:1.6.2	baixo	texto_sem_sistema	/etc/issue	Tirar a versão do sistema do /etc/issue	Remove the system version from /etc/issue	-	-	1.6 Avisos de acesso	1.6 Access warnings	O aviso no terminal local informa que o acesso é restrito, sem revelar o que roda na máquina.	The warning on the local terminal says access is restricted, without revealing what runs on the machine.
#:1.6.3	baixo	texto_sem_sistema	/etc/issue.net	Tirar a versão do sistema do /etc/issue.net	Remove the system version from /etc/issue.net	-	-	1.6 Avisos de acesso	1.6 Access warnings	O aviso para quem chega pela rede segue a mesma regra: avisa e não descreve o sistema.	The warning for whoever arrives over the network follows the same rule: it warns and does not describe the system.
#:1.6.4	baixo	motd_sistema	-	Tirar o sistema da mensagem dinâmica de logon	Remove the system from the dynamic logon message	Saem do logon a versão do Ubuntu, os links de ajuda e os avisos do Ubuntu Pro e de versão nova	The Ubuntu version, the help links and the Ubuntu Pro and new release notices leave the logon	1.6 Avisos de acesso	1.6 Access warnings	O texto montado na hora do logon mostra a versão do sistema a quem entra. Sem isso, sobra menos pista para escolher um ataque.	The text built at logon time shows the system version to whoever signs in. Without it, there are fewer clues to pick an attack.
#:1.6.5	baixo	sshd	Banner /etc/issue.net	Mostrar aviso antes do logon por SSH	Show a warning before SSH logon	-	-	1.6 Avisos de acesso	1.6 Access warnings	Quem se conecta por SSH lê o aviso antes de digitar a senha, o que ajuda a empresa se houver processo.	Whoever connects over SSH reads the warning before typing the password, which helps the company if there is a lawsuit.
#:1.6.6	baixo	permissao	/etc/motd 644 root root	Proteger o arquivo /etc/motd	Protect the /etc/motd file	-	-	1.6 Avisos de acesso	1.6 Access warnings	Se qualquer um editar a mensagem, pode usá-la para enganar os outros usuários.	If anyone can edit the message, they can use it to deceive other users.
#:1.6.7	baixo	permissao	/etc/issue 644 root root	Proteger o arquivo /etc/issue	Protect the /etc/issue file	-	-	1.6 Avisos de acesso	1.6 Access warnings	Só o root deve mudar o aviso mostrado antes do logon.	Only root should change the warning shown before logon.
#:1.6.8	baixo	permissao	/etc/issue.net 644 root root	Proteger o arquivo /etc/issue.net	Protect the /etc/issue.net file	-	-	1.6 Avisos de acesso	1.6 Access warnings	O aviso para acesso remoto também não pode ser trocado por usuário comum.	The warning for remote access cannot be swapped by standard users either.
#:1.6.9	baixo	motd_dinamico	-	Proteger os scripts da mensagem de logon	Protect the logon message scripts	-	-	1.6 Avisos de acesso	1.6 Access warnings	Esses scripts rodam como root a cada entrada. Quem os altera ganha o controle da máquina.	These scripts run as root at every logon. Whoever changes them gains control of the machine.
#:1.6.10	baixo	manual	-	Proteger o arquivo de aviso do SSH	Protect the SSH warning file	O scanner reprova quando não há servidor SSH. Com SSH instalado, 1.6.5 e 1.6.8 resolvem	Scanners fail this when there is no SSH server. With SSH installed, 1.6.5 and 1.6.8 solve it	1.6 Avisos de acesso	1.6 Access warnings	O arquivo de aviso do SSH precisa estar protegido para não virar um recado falso.	The SSH warning file needs protection so it does not become a fake notice.
#:1.6.11	baixo	servico_desligado	update-notifier-motd.timer update-notifier-motd.service	Desligar o serviço de notícias no logon	Turn off the logon news service	-	-	1.6 Avisos de acesso	1.6 Access warnings	O serviço busca notícias e avisos para mostrar no logon, o que não é necessário e revela o estado das atualizações.	The service fetches news and notices to show at logon, which is unnecessary and reveals the update status.
#:1.7.1	baixo	gdm	banner	Mostrar aviso na tela gráfica de logon	Show a warning on the graphical logon screen	-	-	1.7 Tela gráfica de logon	1.7 Graphical logon screen	A tela gráfica também precisa avisar que o acesso é restrito e monitorado.	The graphical screen also needs to warn that access is restricted and monitored.
#:1.7.2	medio	gdm	lista	Esconder a lista de usuários na tela de logon	Hide the user list on the logon screen	A pessoa passa a digitar o nome de usuário na tela de entrada	People now type the user name on the logon screen	1.7 Tela gráfica de logon	1.7 Graphical logon screen	Sem a lista de nomes, quem chega à tela precisa conhecer a conta, além da senha.	Without the name list, whoever reaches the screen needs to know the account as well as the password.
#:1.7.3	medio	gdm	bloqueio	Bloquear a tela quando a pessoa sai	Lock the screen when the person leaves	Tela bloqueia depois de 15 minutos parada	The screen locks after 15 idle minutes	1.7 Tela gráfica de logon	1.7 Graphical logon screen	Uma sessão esquecida aberta é de quem sentar primeiro. O bloqueio automático resolve.	A forgotten open session belongs to whoever sits down first. Automatic locking solves it.
#:1.7.5	baixo	gdm	autorun	Não abrir programa sozinho ao ligar pen drive	Do not open programs when a USB stick is connected	-	-	1.7 Tela gráfica de logon	1.7 Graphical logon screen	Um pen drive não deve abrir programa sozinho ao ser ligado.	A USB stick should not open a program by itself when connected.
#:1.7.6	medio	xdmcp	-	Desligar o XDMCP	Turn off XDMCP	Quem abre a tela gráfica desta máquina pela rede, por XDMCP, perde o acesso	Whoever opens this machine's graphical screen over the network, through XDMCP, loses access	1.7 Tela gráfica de logon	1.7 Graphical logon screen	O XDMCP leva a tela inteira pela rede sem cifra, inclusive o que se digita.	XDMCP carries the whole screen over the network unencrypted, including what is typed.
#:2.1.3	alto	servico_desligado	isc-dhcp-server.service isc-dhcp-server6.service kea-dhcp4-server.service kea-dhcp6-server.service	Desligar o servidor DHCP	Turn off the DHCP server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	Um servidor DHCP indevido entrega rota e DNS falsos às outras máquinas da rede.	A rogue DHCP server hands out fake routes and DNS to other machines on the network.
#:2.1.4	alto	servico_desligado	named.service bind9.service	Desligar o servidor DNS	Turn off the DNS server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	Uma estação não responde DNS para ninguém. Ligado, o serviço pode ser usado em ataque a terceiros.	A workstation does not answer DNS for anyone. When on, the service can be used to attack third parties.
#:2.1.5	alto	servico_desligado	dnsmasq.service	Desligar o dnsmasq	Turn off dnsmasq	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	O dnsmasq junta DNS e DHCP num serviço só. Sem uso, é exposição em dobro.	dnsmasq combines DNS and DHCP in one service. Unused, it is double exposure.
#:2.1.6	alto	servico_desligado	vsftpd.service	Desligar o servidor FTP	Turn off the FTP server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	FTP passa senha e arquivo abertos. Para trocar arquivos, existe o SFTP.	FTP sends passwords and files in the clear. For exchanging files, there is SFTP.
#:2.1.7	alto	servico_desligado	slapd.service	Desligar o servidor LDAP	Turn off the LDAP server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	Um diretório LDAP local esquecido expõe contas e não recebe manutenção.	A forgotten local LDAP directory exposes accounts and gets no maintenance.
#:2.1.8	alto	servico_desligado	dovecot.service dovecot.socket	Desligar o servidor de IMAP e POP3	Turn off the IMAP and POP3 server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	Servidor de IMAP e POP3 só faz sentido em servidor de e-mail.	An IMAP and POP3 server only makes sense on an e-mail server.
#:2.1.9	alto	servico_desligado	nfs-server.service	Desligar o servidor NFS	Turn off the NFS server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	O NFS confia no que o cliente diz ser. Uma pasta exportada sem cuidado abre os arquivos à rede.	NFS trusts what the client claims to be. A folder exported carelessly opens the files to the network.
#:2.1.10	alto	servico_desligado	ypserv.service	Desligar o servidor NIS	Turn off the NIS server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	O NIS distribui contas e hashes de senha pela rede sem proteção.	NIS distributes accounts and password hashes over the network without protection.
#:2.1.12	alto	servico_desligado	rpcbind.service rpcbind.socket	Desligar o rpcbind	Turn off rpcbind	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	O rpcbind conta a quem perguntar quais serviços RPC existem e também serve para amplificar ataques.	rpcbind tells anyone who asks which RPC services exist and also helps amplify attacks.
#:2.1.13	alto	servico_desligado	rsync.service	Desligar o serviço rsync	Turn off the rsync service	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	O serviço do rsync troca arquivos sem cifra. Por SSH dá para ter o mesmo resultado com segurança.	The rsync service exchanges files unencrypted. Over SSH the same result is possible safely.
#:2.1.14	alto	servico_desligado	smbd.service	Desligar o servidor Samba	Turn off the Samba server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	Sem pasta a compartilhar, o Samba é só mais um serviço grande e muito visado.	With no folder to share, Samba is just another large and heavily targeted service.
#:2.1.15	alto	servico_desligado	snmpd.service	Desligar o SNMP	Turn off SNMP	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	O SNMP antigo entrega detalhes da máquina com uma senha padrão que todos conhecem.	Old SNMP hands out machine details with a default password everyone knows.
#:2.1.16	alto	servico_desligado	telnet.socket inetutils-telnetd.service	Desligar o servidor telnet	Turn off the telnet server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	O telnet manda tudo aberto, inclusive a senha. O SSH o substituiu há décadas.	telnet sends everything in the clear, including the password. SSH replaced it decades ago.
#:2.1.17	alto	servico_desligado	tftpd-hpa.service	Desligar o servidor TFTP	Turn off the TFTP server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	O TFTP não tem senha nenhuma. Quem alcança o serviço pega os arquivos.	TFTP has no password at all. Whoever reaches the service gets the files.
#:2.1.18	alto	servico_desligado	squid.service	Desligar o proxy web	Turn off the web proxy	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	Um proxy esquecido deixa outra pessoa navegar usando o endereço da máquina.	A forgotten proxy lets someone else browse using the machine's address.
#:2.1.19	alto	servico_desligado	apache2.service apache2.socket nginx.service	Desligar o servidor web	Turn off the web server	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	Servidor web sem dono fica desatualizado e costuma ser a primeira coisa atacada.	A web server with no owner becomes outdated and is usually the first thing attacked.
#:2.1.20	alto	servico_desligado	xinetd.service	Desligar o xinetd	Turn off xinetd	Se a máquina presta este serviço, ele para. Exclua o controle nesse caso	If the machine provides this service, it stops. Exclude the control in that case	2.1 Serviços de rede	2.1 Network services	O xinetd liga serviços antigos quando alguém os chama. Sem ele, eles não voltam sem querer.	xinetd starts old services when someone calls them. Without it, they do not come back by accident.
#:2.1.22	medio	correio_local	-	Limitar o envio de e-mail à própria máquina	Limit e-mail delivery to the machine itself	Se outras máquinas enviam e-mail por esta, o envio delas para	If other machines send e-mail through this one, their delivery stops	2.1 Serviços de rede	2.1 Network services	A máquina só precisa enviar os próprios avisos. Aceitar e-mail da rede abre espaço para spam.	The machine only needs to send its own notices. Accepting e-mail from the network makes room for spam.
#:2.1.23	baixo	manual	-	Conferir os serviços que escutam na rede	Check the services listening on the network	Revise com: ss -plntu	Review with: ss -plntu	2.1 Serviços de rede	2.1 Network services	Cada porta aberta deve ter um motivo e um dono. O que ninguém reconhece precisa sair.	Every open port should have a reason and an owner. What no one recognizes needs to go.
#:2.2.1	baixo	pacote_remove	nis	Remover o cliente NIS	Remove the NIS client	-	-	2.2 Clientes de rede antigos	2.2 Old network clients	O cliente NIS confia em contas vindas da rede sem conferir de quem são.	The NIS client trusts accounts coming from the network without checking whose they are.
#:2.2.2	baixo	pacote_remove	rsh-client	Remover o cliente rsh	Remove the rsh client	-	-	2.2 Clientes de rede antigos	2.2 Old network clients	O rsh manda comando e senha abertos. O ssh faz o mesmo com cifra.	rsh sends commands and passwords in the clear. ssh does the same with encryption.
#:2.2.3	baixo	pacote_remove	talk	Remover o cliente talk	Remove the talk client	-	-	2.2 Clientes de rede antigos	2.2 Old network clients	O talk conversa sem cifra e quase ninguém usa. É um programa a menos para manter.	talk chats without encryption and almost no one uses it. One less program to maintain.
#:2.2.4	baixo	pacote_remove	telnet inetutils-telnet	Remover o cliente telnet	Remove the telnet client	-	-	2.2 Clientes de rede antigos	2.2 Old network clients	Quem usa telnet para administrar algo entrega a senha a quem escuta a rede.	Whoever uses telnet to administer something hands the password to whoever listens to the network.
#:2.2.5	medio	pacote_remove	ldap-utils	Remover o cliente LDAP	Remove the LDAP client	Scripts que consultam o AD com ldapsearch param	Scripts that query AD with ldapsearch stop	2.2 Clientes de rede antigos	2.2 Old network clients	Sem autenticação por LDAP, as ferramentas de consulta só ajudam quem quer mapear o diretório.	Without LDAP authentication, the query tools only help whoever wants to map the directory.
#:2.2.6	baixo	pacote_remove	ftp tnftp	Remover o cliente FTP	Remove the FTP client	-	-	2.2 Clientes de rede antigos	2.2 Old network clients	O cliente de FTP leva a pessoa a mandar senha e arquivo sem cifra.	The FTP client leads people to send passwords and files unencrypted.
#:2.3.1.1	medio	relogio_unico	-	Usar um só serviço de hora	Use a single time service	Fica o chrony, se houver. Servidor de hora configurado só no outro serviço deixa de valer	chrony stays, if present. A time server configured only in the other service stops being used	2.3 Hora certa	2.3 Correct time	Dois serviços acertando o mesmo relógio brigam entre si e deixam a hora errada.	Two services setting the same clock fight each other and leave the time wrong.
#:2.3.2.1	baixo	timesyncd_servidor	-	systemd-timesyncd: usar servidor de hora confiável	systemd-timesyncd: use a trusted time server	Escreva o servidor de hora da empresa em NTP=, na seção [Time] de /etc/systemd/timesyncd.conf, e reinicie o serviço	Write the company's time server in NTP=, in the [Time] section of /etc/systemd/timesyncd.conf, and restart the service	2.3 Hora certa	2.3 Correct time	A hora precisa vir de um servidor conhecido, ou alguém pode atrasar o relógio e embaralhar os logs.	The time needs to come from a known server, or someone can set the clock back and scramble the logs.
#:2.3.2.2	baixo	timesyncd_ligado	-	systemd-timesyncd: manter ligado	systemd-timesyncd: keep it on	-	-	2.3 Hora certa	2.3 Correct time	Com hora certa, dá para comparar logs de máquinas diferentes e o Kerberos funciona.	With the correct time, logs from different machines can be compared and Kerberos works.
#:2.3.3.1	baixo	chrony_servidor	-	chrony: usar servidor de hora confiável	chrony: use a trusted time server	Crie /etc/chrony/sources.d/empresa.sources com uma linha: server SEU-SERVIDOR iburst. Depois rode chronyc reload sources	Create /etc/chrony/sources.d/company.sources with one line: server YOUR-SERVER iburst. Then run chronyc reload sources	2.3 Hora certa	2.3 Correct time	O chrony deve apontar para servidores de hora que a empresa confia.	chrony should point to time servers the company trusts.
#:2.3.3.2	baixo	chrony_usuario	-	chrony: rodar com usuário próprio	chrony: run with its own user	-	-	2.3 Hora certa	2.3 Correct time	Se houver falha no chrony, o invasor fica preso a uma conta sem poder.	If there is a flaw in chrony, the intruder is stuck in an account with no power.
#:2.3.3.3	baixo	servico_ligado	chrony.service	chrony: manter ligado	chrony: keep it on	-	-	2.3 Hora certa	2.3 Correct time	Instalado mas parado, o chrony deixa o relógio desandar aos poucos.	Installed but stopped, chrony lets the clock drift little by little.
#:2.4.1.1	baixo	servico_ligado	cron.service	Manter o cron ligado	Keep cron on	-	-	2.4 Tarefas agendadas	2.4 Scheduled tasks	Rotinas de segurança, como conferir arquivos e girar logs, dependem do cron.	Security routines, such as checking files and rotating logs, depend on cron.
#:2.4.1.2	baixo	permissao	/etc/crontab 600 root root	Proteger o arquivo /etc/crontab	Protect the /etc/crontab file	-	-	2.4 Tarefas agendadas	2.4 Scheduled tasks	O /etc/crontab roda como root. Quem o altera roda o que quiser.	/etc/crontab runs as root. Whoever changes it runs whatever they want.
#:2.4.1.3	baixo	permissao	/etc/cron.hourly 700 root root	Proteger a pasta /etc/cron.hourly	Protect the /etc/cron.hourly folder	-	-	2.4 Tarefas agendadas	2.4 Scheduled tasks	Um script posto nesta pasta roda como root a cada hora.	A script placed in this folder runs as root every hour.
#:2.4.1.4	baixo	permissao	/etc/cron.daily 700 root root	Proteger a pasta /etc/cron.daily	Protect the /etc/cron.daily folder	-	-	2.4 Tarefas agendadas	2.4 Scheduled tasks	Um script posto nesta pasta roda como root todo dia.	A script placed in this folder runs as root every day.
#:2.4.1.5	baixo	permissao	/etc/cron.weekly 700 root root	Proteger a pasta /etc/cron.weekly	Protect the /etc/cron.weekly folder	-	-	2.4 Tarefas agendadas	2.4 Scheduled tasks	O que estiver aqui roda como root toda semana, então só o root pode gravar.	Whatever is here runs as root every week, so only root can write.
#:2.4.1.6	baixo	permissao	/etc/cron.monthly 700 root root	Proteger a pasta /etc/cron.monthly	Protect the /etc/cron.monthly folder	-	-	2.4 Tarefas agendadas	2.4 Scheduled tasks	O que estiver aqui roda como root todo mês, tempo de sobra para passar despercebido.	Whatever is here runs as root every month, plenty of time to go unnoticed.
#:2.4.1.7	baixo	permissao	/etc/cron.yearly 700 root root	Proteger a pasta /etc/cron.yearly	Protect the /etc/cron.yearly folder	-	-	2.4 Tarefas agendadas	2.4 Scheduled tasks	Uma tarefa anual plantada aqui poderia ficar escondida por meses.	A yearly task planted here could stay hidden for months.
#:2.4.1.8	baixo	permissao	/etc/cron.d 700 root root	Proteger a pasta /etc/cron.d	Protect the /etc/cron.d folder	-	-	2.4 Tarefas agendadas	2.4 Scheduled tasks	Cada arquivo desta pasta define tarefa e usuário. Gravar aqui é o mesmo que virar root.	Each file in this folder defines a task and a user. Writing here is the same as becoming root.
#:2.4.1.9	medio	lista_permitidos	/etc/cron.allow /etc/cron.deny crontab	Limitar quem agenda tarefas no cron	Limit who schedules tasks in cron	Só root agenda com crontab; inclua em cron.allow quem precisar	Only root schedules with crontab; add whoever needs it to cron.allow	2.4 Tarefas agendadas	2.4 Scheduled tasks	Agendar tarefa é um jeito de continuar na máquina depois de sair. Só quem precisa deve poder.	Scheduling a task is a way to stay on the machine after leaving. Only those who need it should be able to.
#:2.4.2.1	medio	lista_permitidos	/etc/at.allow /etc/at.deny daemon	Limitar quem agenda tarefas no at	Limit who schedules tasks in at	Só root agenda com at	Only root schedules with at	2.4 Tarefas agendadas	2.4 Scheduled tasks	O at agenda um comando para depois, o que também serve para esconder uma ação.	at schedules a command for later, which also serves to hide an action.
#:3.1.1	baixo	manual	-	Decidir se o IPv6 será usado	Decide whether IPv6 will be used	Decisão de projeto: usar ou não IPv6	Project decision: use IPv6 or not	3.1 IPv6	3.1 IPv6	Um IPv6 ligado sem ninguém saber fica fora das regras de firewall. É preciso decidir usá-lo ou não.	IPv6 left on without anyone knowing stays outside the firewall rules. Someone has to decide whether to use it.
#:3.2.1	baixo	modulo	atm	Bloquear o módulo atm	Block the atm module	-	-	3.2 Módulos de rede	3.2 Network modules	O ATM é tecnologia de operadora, sem uso numa máquina comum, e seu código já teve falhas no kernel.	ATM is carrier technology, with no use on an ordinary machine, and its code has had kernel flaws.
#:3.2.2	medio	modulo	can	Bloquear o módulo can	Block the can module	Barramento CAN: automação, veículos e bancada de eletrônica	CAN bus: automation, vehicles and electronics benches	3.2 Módulos de rede	3.2 Network modules	O CAN é a rede interna de carros e máquinas industriais. Fora disso, só acrescenta risco.	CAN is the internal network of cars and industrial machines. Outside that, it only adds risk.
#:3.2.3	baixo	modulo	dccp	Bloquear o módulo dccp	Block the dccp module	-	-	3.2 Módulos de rede	3.2 Network modules	O DCCP quase nunca é usado e já teve falha que dava acesso de root.	DCCP is almost never used and has had a flaw that gave root access.
#:3.2.4	baixo	modulo	rds	Bloquear o módulo rds	Block the rds module	-	-	3.2 Módulos de rede	3.2 Network modules	O RDS liga bancos de dados em cluster. Fora desse caso, já rendeu falha grave no kernel.	RDS connects clustered databases. Outside that case, it has caused a serious kernel flaw.
#:3.2.5	medio	modulo	sctp	Bloquear o módulo sctp	Block the sctp module	Usado por telefonia e por alguns clusters	Used by telephony and by some clusters	3.2 Módulos de rede	3.2 Network modules	O SCTP é usado em telefonia. Se a máquina não precisa, melhor o kernel não o carregar.	SCTP is used in telephony. If the machine does not need it, the kernel had better not load it.
#:3.2.6	baixo	modulo	tipc	Bloquear o módulo tipc	Block the tipc module	-	-	3.2 Módulos de rede	3.2 Network modules	O TIPC faz máquinas de um cluster conversarem. Sem cluster, é código exposto sem motivo.	TIPC lets machines in a cluster talk. Without a cluster, it is code exposed for no reason.
#:3.2.7	baixo	manual	-	Bloquear módulos de rede sem uso	Block unused network modules	O scanner não dá nota a este item: revise à mão	Scanners do not score this item: review it by hand	3.2 Módulos de rede	3.2 Network modules	Protocolo de rede sem uso é carregado sozinho quando alguém o chama. Bloquear evita a surpresa.	An unused network protocol is loaded by itself when someone calls it. Blocking it avoids the surprise.
#:3.3.1.1	alto	roteamento	net.ipv4.ip_forward=0	IPv4: não repassar tráfego	IPv4: do not forward traffic	Encaminhamento de pacotes: derruba contêiner, máquina virtual, VPN e roteador. Pulado se houver Docker, libvirt ou LXD	Packet forwarding: takes down containers, virtual machines, VPN and routers. Skipped if there is Docker, libvirt or LXD	3.3 Rede no kernel	3.3 Kernel networking	Só roteador repassa tráfego. Uma estação que faz isso liga redes que deveriam estar separadas.	Only routers forward traffic. A workstation that does so connects networks that should be separate.
#:3.3.1.2	alto	roteamento	net.ipv4.conf.all.forwarding=0	IPv4: não repassar tráfego em nenhuma interface	IPv4: do not forward traffic on any interface	Encaminhamento de pacotes: derruba contêiner, máquina virtual, VPN e roteador. Pulado se houver Docker, libvirt ou LXD	Packet forwarding: takes down containers, virtual machines, VPN and routers. Skipped if there is Docker, libvirt or LXD	3.3 Rede no kernel	3.3 Kernel networking	Desliga o repasse em todas as placas de rede de uma vez.	Turns off forwarding on all network cards at once.
#:3.3.1.3	alto	roteamento	net.ipv4.conf.default.forwarding=0	IPv4: não repassar tráfego em interface nova	IPv4: do not forward traffic on new interfaces	Encaminhamento de pacotes: derruba contêiner, máquina virtual, VPN e roteador. Pulado se houver Docker, libvirt ou LXD	Packet forwarding: takes down containers, virtual machines, VPN and routers. Skipped if there is Docker, libvirt or LXD	3.3 Rede no kernel	3.3 Kernel networking	Vale para as placas criadas depois, para uma interface nova não nascer repassando tráfego.	Applies to cards created later, so a new interface is not born forwarding traffic.
#:3.3.1.4	baixo	sysctl	net.ipv4.conf.all.send_redirects=0	IPv4: não enviar redirecionamento de rota	IPv4: do not send route redirects	-	-	3.3 Rede no kernel	3.3 Kernel networking	Quem não é roteador não tem por que ensinar rota aos outros.	What is not a router has no reason to teach routes to others.
#:3.3.1.5	baixo	sysctl	net.ipv4.conf.default.send_redirects=0	IPv4: não enviar redirecionamento em interface nova	IPv4: do not send redirects on new interfaces	-	-	3.3 Rede no kernel	3.3 Kernel networking	A mesma regra para interfaces que ainda vão surgir.	The same rule for interfaces yet to come.
#:3.3.1.6	baixo	sysctl	net.ipv4.icmp_ignore_bogus_error_responses=1	IPv4: ignorar respostas ICMP malformadas	IPv4: ignore malformed ICMP responses	-	-	3.3 Rede no kernel	3.3 Kernel networking	Algumas respostas ICMP malformadas só servem para encher o log. O kernel passa a ignorá-las.	Some malformed ICMP responses only serve to fill the log. The kernel now ignores them.
#:3.3.1.7	baixo	sysctl	net.ipv4.icmp_echo_ignore_broadcasts=1	IPv4: não responder a ping para a rede toda	IPv4: do not answer pings to the whole network	-	-	3.3 Rede no kernel	3.3 Kernel networking	Responder a um ping feito para a rede toda ajuda a amplificar ataque contra outra vítima.	Answering a ping sent to the whole network helps amplify an attack on another victim.
#:3.3.1.8	baixo	sysctl	net.ipv4.conf.all.accept_redirects=0	IPv4: recusar redirecionamento de rota	IPv4: refuse route redirects	-	-	3.3 Rede no kernel	3.3 Kernel networking	Um aviso falso de rota desviaria o tráfego para a máquina do atacante.	A fake route notice would divert traffic to the attacker's machine.
#:3.3.1.9	baixo	sysctl	net.ipv4.conf.default.accept_redirects=0	IPv4: recusar redirecionamento em interface nova	IPv4: refuse redirects on new interfaces	-	-	3.3 Rede no kernel	3.3 Kernel networking	Uma interface nova já começa recusando esses avisos de rota.	A new interface starts out refusing these route notices.
#:3.3.1.10	baixo	sysctl	net.ipv4.conf.all.secure_redirects=0	IPv4: recusar redirecionamento até do roteador	IPv4: refuse redirects even from the router	-	-	3.3 Rede no kernel	3.3 Kernel networking	Nem o aviso que parece vir do roteador da rede é confiável, porque pode ser forjado.	Not even the notice that seems to come from the network router is trustworthy, because it can be forged.
#:3.3.1.11	baixo	sysctl	net.ipv4.conf.default.secure_redirects=0	IPv4: recusar redirecionamento do roteador em interface nova	IPv4: refuse router redirects on new interfaces	-	-	3.3 Rede no kernel	3.3 Kernel networking	Estende a recusa às interfaces criadas depois.	Extends the refusal to interfaces created later.
#:3.3.1.12	medio	sysctl	net.ipv4.conf.all.rp_filter=1	IPv4: conferir a origem dos pacotes	IPv4: check where packets come from	VPN ou duas placas de rede com rota assimétrica perdem pacote	VPN or two network cards with asymmetric routes lose packets	3.3 Rede no kernel	3.3 Kernel networking	O pacote precisa chegar pela placa por onde a resposta sairia. Se não, o endereço de origem é falso.	The packet has to arrive on the card the answer would leave from. If not, the source address is fake.
#:3.3.1.13	medio	sysctl	net.ipv4.conf.default.rp_filter=1	IPv4: conferir a origem em interface nova	IPv4: check the source on new interfaces	VPN ou duas placas de rede com rota assimétrica perdem pacote	VPN or two network cards with asymmetric routes lose packets	3.3 Rede no kernel	3.3 Kernel networking	A conferência de origem vale também para placas novas.	The source check applies to new cards too.
#:3.3.1.14	baixo	sysctl	net.ipv4.conf.all.accept_source_route=0	IPv4: recusar rota escolhida pelo remetente	IPv4: refuse routes chosen by the sender	-	-	3.3 Rede no kernel	3.3 Kernel networking	Quem envia não escolhe o caminho do pacote, truque usado para contornar o firewall.	The sender does not choose the packet's path, a trick used to get around the firewall.
#:3.3.1.15	baixo	sysctl	net.ipv4.conf.default.accept_source_route=0	IPv4: recusar rota do remetente em interface nova	IPv4: refuse sender routes on new interfaces	-	-	3.3 Rede no kernel	3.3 Kernel networking	Placas futuras também descartam pacote com caminho escolhido.	Future cards also discard packets with a chosen path.
#:3.3.1.16	baixo	sysctl	net.ipv4.conf.all.log_martians=1	IPv4: registrar pacotes com endereço impossível	IPv4: log packets with impossible addresses	-	-	3.3 Rede no kernel	3.3 Kernel networking	Pacote com endereço impossível é erro ou ataque. Registrado, dá para investigar.	A packet with an impossible address is an error or an attack. Logged, it can be investigated.
#:3.3.1.17	baixo	sysctl	net.ipv4.conf.default.log_martians=1	IPv4: registrar esses pacotes em interface nova	IPv4: log those packets on new interfaces	-	-	3.3 Rede no kernel	3.3 Kernel networking	O registro desses pacotes vale para as interfaces que surgirem.	Logging of these packets applies to interfaces yet to come.
#:3.3.1.18	baixo	sysctl	net.ipv4.tcp_syncookies=1	Resistir a enxurrada de conexões (SYN cookies)	Withstand connection floods (SYN cookies)	-	-	3.3 Rede no kernel	3.3 Kernel networking	Numa enxurrada de pedidos falsos de conexão, a máquina continua atendendo quem é de verdade.	In a flood of fake connection requests, the machine keeps serving the real ones.
#:3.3.1.19	baixo	sysctl	net.ipv4.conf.all.route_localnet=0	IPv4: não rotear o endereço local 127.0.0.0/8	IPv4: do not route the local address 127.0.0.0/8	-	-	3.3 Rede no kernel	3.3 Kernel networking	Serviço que só escuta em 127.0.0.1 não deve ser alcançado a partir da rede.	A service that only listens on 127.0.0.1 should not be reached from the network.
#:3.3.2.1	alto	roteamento	net.ipv6.conf.all.forwarding=0	IPv6: não repassar tráfego	IPv6: do not forward traffic	Encaminhamento de pacotes: derruba contêiner, máquina virtual, VPN e roteador. Pulado se houver Docker, libvirt ou LXD	Packet forwarding: takes down containers, virtual machines, VPN and routers. Skipped if there is Docker, libvirt or LXD	3.3 Rede no kernel	3.3 Kernel networking	No IPv6 vale o mesmo: uma estação não repassa tráfego de ninguém.	On IPv6 the same applies: a workstation does not forward anyone's traffic.
#:3.3.2.2	alto	roteamento	net.ipv6.conf.default.forwarding=0	IPv6: não repassar tráfego em interface nova	IPv6: do not forward traffic on new interfaces	Encaminhamento de pacotes: derruba contêiner, máquina virtual, VPN e roteador. Pulado se houver Docker, libvirt ou LXD	Packet forwarding: takes down containers, virtual machines, VPN and routers. Skipped if there is Docker, libvirt or LXD	3.3 Rede no kernel	3.3 Kernel networking	Interface IPv6 nova nasce sem repassar tráfego.	A new IPv6 interface is born without forwarding traffic.
#:3.3.2.3	baixo	sysctl	net.ipv6.conf.all.accept_redirects=0	IPv6: recusar redirecionamento de rota	IPv6: refuse route redirects	-	-	3.3 Rede no kernel	3.3 Kernel networking	Aviso de rota falso também existe no IPv6 e desvia o tráfego do mesmo jeito.	Fake route notices exist on IPv6 too and divert traffic the same way.
#:3.3.2.4	baixo	sysctl	net.ipv6.conf.default.accept_redirects=0	IPv6: recusar redirecionamento em interface nova	IPv6: refuse redirects on new interfaces	-	-	3.3 Rede no kernel	3.3 Kernel networking	As interfaces IPv6 futuras já recusam aviso de rota.	Future IPv6 interfaces already refuse route notices.
#:3.3.2.5	baixo	sysctl	net.ipv6.conf.all.accept_source_route=0	IPv6: recusar rota escolhida pelo remetente	IPv6: refuse routes chosen by the sender	-	-	3.3 Rede no kernel	3.3 Kernel networking	O remetente não define o caminho do pacote IPv6.	The sender does not define the path of the IPv6 packet.
#:3.3.2.6	baixo	sysctl	net.ipv6.conf.default.accept_source_route=0	IPv6: recusar rota do remetente em interface nova	IPv6: refuse sender routes on new interfaces	-	-	3.3 Rede no kernel	3.3 Kernel networking	A mesma recusa para as interfaces IPv6 que forem criadas.	The same refusal for IPv6 interfaces created later.
#:3.3.2.7	alto	sysctl	net.ipv6.conf.all.accept_ra=0	IPv6: recusar anúncio de roteador	IPv6: refuse router advertisements	IPv6 por anúncio de roteador para de se configurar sozinho	IPv6 through router advertisements no longer configures itself	3.3 Rede no kernel	3.3 Kernel networking	Um falso anúncio de roteador faz a máquina mandar todo o IPv6 para o atacante.	A fake router advertisement makes the machine send all its IPv6 traffic to the attacker.
#:3.3.2.8	alto	sysctl	net.ipv6.conf.default.accept_ra=0	IPv6: recusar anúncio de roteador em interface nova	IPv6: refuse router advertisements on new interfaces	IPv6 por anúncio de roteador para de se configurar sozinho	IPv6 through router advertisements no longer configures itself	3.3 Rede no kernel	3.3 Kernel networking	Placa nova também não aceita anúncio de roteador sem controle.	New cards do not accept uncontrolled router advertisements either.
#:4.1.3	critico	ufw_padrao	DEFAULT_INPUT_POLICY incoming	UFW: bloquear entrada sem regra	UFW: block inbound traffic without a rule	Tudo que entra sem regra própria é barrado. Libere antes as portas que a máquina atende	Everything that comes in without its own rule is blocked. First allow the ports the machine serves	4.1 Firewall UFW	4.1 UFW firewall	Só entra o que tem regra. Um serviço instalado depois não fica exposto sem querer.	Only what has a rule gets in. A service installed later is not exposed by accident.
#:4.1.5	critico	ufw_padrao	DEFAULT_FORWARD_POLICY routed	UFW: bloquear repasse sem regra	UFW: block forwarding without a rule	Tráfego roteado para contêiner e máquina virtual é barrado	Traffic routed to containers and virtual machines is blocked	4.1 Firewall UFW	4.1 UFW firewall	O que passa pela máquina rumo a outra só segue com regra que permita.	What passes through the machine on its way to another only goes on with a rule that allows it.
#:4.1.2	critico	ufw_ligado	-	UFW: ligar junto com o sistema	UFW: start with the system	Liga o firewall. A porta do SSH é liberada antes, se houver SSH; as outras, não	Turns on the firewall. The SSH port is allowed first, if there is SSH; the others are not	4.1 Firewall UFW	4.1 UFW firewall	Regra de firewall só protege se o serviço subir junto com o sistema.	Firewall rules only protect if the service starts with the system.
#:5.1.1	baixo	permissao	/etc/ssh/sshd_config 600 root root	SSH: proteger o sshd_config	SSH: protect sshd_config	-	-	5.1 Servidor SSH	5.1 SSH server	A configuração do SSH decide quem entra e como. Só o root deve ler e mudar.	The SSH configuration decides who gets in and how. Only root should read and change it.
#:5.1.2	baixo	pasta	/etc/ssh/sshd_config.d 700 root root	SSH: proteger a pasta sshd_config.d	SSH: protect the sshd_config.d folder	-	-	5.1 Servidor SSH	5.1 SSH server	Um arquivo largado nesta pasta muda o SSH inteiro.	A file dropped in this folder changes the whole SSH service.
#:5.1.3	baixo	permissao	/etc/ssh/ssh_host_*_key 600 root root	SSH: proteger as chaves privadas do servidor	SSH: protect the server's private keys	-	-	5.1 Servidor SSH	5.1 SSH server	Com a chave privada do servidor, alguém se passa por ele e engana quem se conecta.	With the server's private key, someone poses as it and deceives whoever connects.
#:5.1.4	baixo	permissao	/etc/ssh/ssh_host_*_key.pub 644 root root	SSH: proteger as chaves públicas do servidor	SSH: protect the server's public keys	-	-	5.1 Servidor SSH	5.1 SSH server	Se a chave pública for trocada, quem se conecta confia no servidor errado.	If the public key is swapped, whoever connects trusts the wrong server.
#:5.1.5	alto	ssh_quem_entra	-	SSH: definir quem pode entrar	SSH: define who can sign in	Crie /etc/ssh/sshd_config.d/10-acesso.conf com AllowGroups e os grupos que podem entrar. Confira com sshd -t e teste numa segunda sessão antes de fechar a sua	Create /etc/ssh/sshd_config.d/10-access.conf with AllowGroups and the groups that may sign in. Check with sshd -t and test in a second session before closing yours	5.1 Servidor SSH	5.1 SSH server	Dizer quem pode usar SSH deixa de fora contas de serviço e contas esquecidas.	Saying who can use SSH leaves out service accounts and forgotten accounts.
#:5.1.6	baixo	sshd	Banner /etc/issue.net	SSH: mostrar aviso antes da senha	SSH: show a warning before the password	-	-	5.1 Servidor SSH	5.1 SSH server	O aviso aparece antes da senha e deixa claro que o acesso é restrito.	The warning appears before the password and makes it clear that access is restricted.
#:5.1.7	medio	sshd_sem	Ciphers 3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc,chacha20-poly1305@openssh.com	SSH: tirar cifras fracas	SSH: remove weak ciphers	Cliente SSH muito antigo não conecta mais	Very old SSH clients no longer connect	5.1 Servidor SSH	5.1 SSH server	Cifras antigas podem ser quebradas por quem grava a conexão. Só ficam as fortes.	Old ciphers can be broken by whoever records the connection. Only the strong ones stay.
#:5.1.8	baixo	sshd	ClientAliveInterval 15	SSH: encerrar conexão que não responde	SSH: close connections that do not respond	Sessão SSH de rede instável cai depois de 45 segundos sem resposta	SSH sessions on unstable networks drop after 45 seconds without a response	5.1 Servidor SSH	5.1 SSH server	Conexão que caiu sem avisar é encerrada, em vez de ficar aberta à toa.	A connection that dropped without notice is closed, instead of staying open for nothing.
#:5.1.9	alto	sshd	DisableForwarding yes	SSH: desligar túneis e encaminhamentos	SSH: turn off tunnels and forwarding	Túnel SSH, X11 e repasse de agente param	SSH tunnels, X11 and agent forwarding stop	5.1 Servidor SSH	5.1 SSH server	O SSH também cria túneis, que levam tráfego por dentro do firewall. Sem necessidade, ficam desligados.	SSH also creates tunnels, which carry traffic through the firewall. When not needed, they stay off.
#:5.1.10	medio	sshd	GSSAPIAuthentication no	SSH: desligar a autenticação GSSAPI	SSH: turn off GSSAPI authentication	Entrada por Kerberos/AD no SSH para	Kerberos/AD sign-in over SSH stops	5.1 Servidor SSH	5.1 SSH server	Se não há Kerberos, este modo de entrada é só mais código exposto antes da senha.	If there is no Kerberos, this sign-in mode is just more code exposed before the password.
#:5.1.11	baixo	sshd	HostbasedAuthentication no	SSH: não confiar na máquina de origem	SSH: do not trust the source machine	-	-	5.1 Servidor SSH	5.1 SSH server	Confiar na máquina de origem permite entrar sem senha a partir de um computador invadido.	Trusting the source machine allows signing in without a password from a compromised computer.
#:5.1.12	baixo	sshd	IgnoreRhosts yes	SSH: ignorar arquivos .rhosts	SSH: ignore .rhosts files	-	-	5.1 Servidor SSH	5.1 SSH server	Os arquivos .rhosts deixavam qualquer usuário abrir a própria conta sem senha.	.rhosts files let any user open their own account without a password.
#:5.1.13	medio	sshd_sem	KexAlgorithms diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1	SSH: tirar trocas de chave fracas	SSH: remove weak key exchanges	Cliente SSH muito antigo não conecta mais	Very old SSH clients no longer connect	5.1 Servidor SSH	5.1 SSH server	A troca de chaves fraca compromete a conversa inteira, por mais forte que seja a cifra.	A weak key exchange compromises the whole conversation, no matter how strong the cipher is.
#:5.1.14	baixo	manual	-	SSH: usar troca de chaves pós-quântica	SSH: use post-quantum key exchange	O scanner não dá nota a este item: revise à mão	Scanners do not score this item: review it by hand	5.1 Servidor SSH	5.1 SSH server	Quem grava a conexão hoje pode abri-la no futuro com um computador quântico. Os algoritmos novos já evitam isso.	Whoever records the connection today may open it in the future with a quantum computer. The new algorithms already avoid that.
#:5.1.15	baixo	sshd	LoginGraceTime 60	SSH: dar prazo para concluir o logon	SSH: set a deadline to finish logon	-	-	5.1 Servidor SSH	5.1 SSH server	Conexão que não termina de entrar ocupa vaga. Um prazo curto evita que elas esgotem o serviço.	A connection that never finishes signing in takes up a slot. A short deadline keeps them from exhausting the service.
#:5.1.16	baixo	sshd	LogLevel VERBOSE	SSH: registrar detalhes do logon	SSH: log logon details	-	-	5.1 Servidor SSH	5.1 SSH server	O log precisa dizer quem entrou, de onde e com qual chave.	The log needs to say who signed in, from where and with which key.
#:5.1.17	medio	sshd_sem	MACs hmac-md5,hmac-md5-96,hmac-ripemd160,hmac-sha1-96,umac-64@openssh.com,hmac-md5-etm@openssh.com,hmac-md5-96-etm@openssh.com,hmac-ripemd160-etm@openssh.com,hmac-sha1-96-etm@openssh.com,umac-64-etm@openssh.com,umac-128-etm@openssh.com	SSH: tirar códigos de autenticação fracos (MAC)	SSH: remove weak authentication codes (MAC)	Cliente SSH muito antigo não conecta mais	Very old SSH clients no longer connect	5.1 Servidor SSH	5.1 SSH server	É o que acusa alteração no caminho. Os algoritmos antigos já não garantem isso.	This is what reveals tampering on the way. The old algorithms no longer guarantee that.
#:5.1.18	baixo	sshd	MaxAuthTries 4	SSH: limitar tentativas por conexão	SSH: limit attempts per connection	Quem tem muitas chaves no agente pode ser recusado	Whoever has many keys in the agent may be refused	5.1 Servidor SSH	5.1 SSH server	Poucas tentativas por conexão tornam lento quem testa senhas.	Few attempts per connection slow down whoever tests passwords.
#:5.1.19	baixo	sshd	MaxSessions 10	SSH: limitar sessões por conexão	SSH: limit sessions per connection	-	-	5.1 Servidor SSH	5.1 SSH server	Limita quantas sessões cabem numa conexão, para uma só não tomar o servidor.	Limits how many sessions fit in one connection, so a single one does not take over the server.
#:5.1.20	baixo	sshd	MaxStartups 10:30:60	SSH: limitar conexões ainda sem logon	SSH: limit connections not signed in yet	-	-	5.1 Servidor SSH	5.1 SSH server	Segura a quantidade de conexões que ainda não se identificaram, usadas para travar o serviço.	Holds back the number of unidentified connections, used to jam the service.
#:5.1.21	baixo	sshd	PermitEmptyPasswords no	SSH: recusar conta sem senha	SSH: refuse accounts without a password	-	-	5.1 Servidor SSH	5.1 SSH server	Conta sem senha não deve abrir pela rede em hipótese alguma.	An account without a password should never open over the network.
#:5.1.22	alto	sshd	PermitRootLogin no	SSH: impedir logon direto do root	SSH: prevent direct root logon	Quem administra entrando como root perde o acesso	Whoever administers by signing in as root loses access	5.1 Servidor SSH	5.1 SSH server	Root é o nome que todo ataque tenta. Entrando com conta própria e sudo, o log diz quem foi.	root is the name every attack tries. When people use their own account and sudo, the log says who it was.
#:5.1.23	baixo	sshd	PermitUserEnvironment no	SSH: recusar variáveis enviadas pelo usuário	SSH: refuse variables sent by the user	-	-	5.1 Servidor SSH	5.1 SSH server	Variáveis mandadas pelo usuário podem carregar uma biblioteca falsa e contornar restrições.	Variables sent by the user can load a fake library and bypass restrictions.
#:5.1.24	baixo	sshd	UsePAM yes	SSH: usar as regras do PAM	SSH: use the PAM rules	-	-	5.1 Servidor SSH	5.1 SSH server	Sem o PAM, o bloqueio por tentativas e as regras de conta não valem no SSH.	Without PAM, lockout after attempts and account rules do not apply to SSH.
#:5.2.1	baixo	sudo_instalado	-	sudo: manter instalado	sudo: keep it installed	-	-	5.2 Ganho de privilégio (sudo e su)	5.2 Privilege escalation (sudo and su)	O sudo dá só o poder necessário e registra quem usou, em vez de todos saberem a senha do root.	sudo gives only the power needed and records who used it, instead of everyone knowing the root password.
#:5.2.2	medio	sudo_pty	-	sudo: rodar cada comando em terminal próprio	sudo: run each command in its own terminal	Programa deixado em segundo plano por um comando sudo pode terminar junto com ele	Programs left in the background by a sudo command may end along with it	5.2 Ganho de privilégio (sudo e su)	5.2 Privilege escalation (sudo and su)	Um programa iniciado pelo sudo não continua preso ao terminal da pessoa para agir depois.	A program started by sudo does not stay attached to the person's terminal to act later.
#:5.2.3	baixo	sudo_log	-	sudo: registrar cada uso em disco	sudo: log each use to disk	-	-	5.2 Ganho de privilégio (sudo e su)	5.2 Privilege escalation (sudo and su)	Sem esse registro não dá para saber depois quem usou o poder de administrador, nem para quê.	Without this record there is no way to know later who used administrator power, or what for.
#:5.2.5	alto	sudo_senha	-	sudo: sempre pedir a senha	sudo: always ask for the password	Automação que usa sudo contando com !authenticate passa a pedir senha e para	Automation that uses sudo relying on !authenticate starts asking for a password and stops	5.2 Ganho de privilégio (sudo e su)	5.2 Privilege escalation (sudo and su)	A senha prova que quem está no teclado é o dono da conta na hora de ganhar privilégio.	The password proves that whoever is at the keyboard owns the account when gaining privileges.
#:5.2.6	baixo	sudo_tempo	15	sudo: pedir a senha de novo após um tempo	sudo: ask for the password again after a while	-	-	5.2 Ganho de privilégio (sudo e su)	5.2 Privilege escalation (sudo and su)	Depois de alguns minutos o sudo pergunta de novo, para uma tela aberta não valer como root.	After a few minutes sudo asks again, so an open screen does not count as root.
#:5.2.7	alto	su_restrito	sugroup	Limitar quem pode usar o su	Limit who can use su	Ninguém além do root usa su. sudo continua funcionando	No one but root uses su. sudo still works	5.2 Ganho de privilégio (sudo e su)	5.2 Privilege escalation (sudo and su)	Se só um grupo escolhido usa o su, saber a senha do root não basta para virar root.	If only a chosen group uses su, knowing the root password is not enough to become root.
#:5.3.1.1	baixo	pacote_atual	libpam-runtime	Manter o PAM atualizado	Keep PAM up to date	A atualização do pacote não é desfeita na restauração	Package updates are not undone by a restore	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	O PAM decide toda entrada no sistema. Uma falha nele atinge todas as contas.	PAM decides every sign-in to the system. A flaw in it affects every account.
#:5.3.1.2	baixo	pacote_atual	libpam-modules	Manter os módulos do PAM atualizados	Keep the PAM modules up to date	A atualização do pacote não é desfeita na restauração	Package updates are not undone by a restore	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Os módulos do PAM também precisam estar em dia, porque são eles que conferem a senha.	The PAM modules need to be up to date too, because they are the ones that check the password.
#:5.3.1.3	baixo	pacote_instala	libpam-pwquality cracklib-runtime	Instalar o verificador de qualidade de senha	Install the password quality checker	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	É o módulo que recusa senha fraca na hora da troca.	This is the module that refuses weak passwords when they are changed.
#:5.3.1.4	baixo	pacote_instala	cracklib-runtime	Instalar o dicionário de senhas fracas	Install the weak password dictionary	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Traz o dicionário usado para recusar palavras comuns como senha.	Brings the dictionary used to refuse common words as passwords.
#:5.3.2.1	alto	pam	unix common-auth pam_unix.so	PAM: ligar a conferência de senha local (pam_unix)	PAM: turn on local password checking (pam_unix)	Mexe na autenticação de todo mundo: erro aqui tranca a máquina. Mantenha uma sessão root aberta e teste uma entrada nova	Changes everyone's authentication: a mistake here locks the machine. Keep a root session open and test a new sign-in	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	É o módulo que confere a senha local. Sem ele a autenticação normal não funciona.	This is the module that checks the local password. Without it normal authentication does not work.
#:5.3.2.2	critico	pam_faillock	-	PAM: ligar o bloqueio por erros (pam_faillock)	PAM: turn on lockout after errors (pam_faillock)	Mexe na autenticação de todo mundo: erro aqui tranca a máquina. Mantenha uma sessão root aberta e teste uma entrada nova	Changes everyone's authentication: a mistake here locks the machine. Keep a root session open and test a new sign-in	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Bloqueia a conta depois de várias senhas erradas e para quem tenta adivinhar.	Locks the account after several wrong passwords and stops whoever is guessing.
#:5.3.2.3	alto	pam	pwquality common-password pam_pwquality.so	PAM: ligar a qualidade de senha (pam_pwquality)	PAM: turn on password quality (pam_pwquality)	Mexe na autenticação de todo mundo: erro aqui tranca a máquina. Mantenha uma sessão root aberta e teste uma entrada nova	Changes everyone's authentication: a mistake here locks the machine. Keep a root session open and test a new sign-in	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Aplica as regras de qualidade sempre que alguém troca a senha.	Applies the quality rules whenever someone changes the password.
#:5.3.2.4	alto	pam_historico	-	PAM: ligar o histórico de senhas (pam_pwhistory)	PAM: turn on password history (pam_pwhistory)	Mexe na autenticação de todo mundo: erro aqui tranca a máquina. Mantenha uma sessão root aberta e teste uma entrada nova	Changes everyone's authentication: a mistake here locks the machine. Keep a root session open and test a new sign-in	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Lembra as senhas antigas para que não voltem a ser usadas.	Remembers old passwords so they are not used again.
#:5.3.3.1.1	medio	conf	/etc/security/faillock.conf|deny|5|max	Bloquear a conta após 5 senhas erradas	Lock the account after 5 wrong passwords	Só vale com 5.3.2.2 aplicado	Only works with 5.3.2.2 applied	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Poucos erros seguidos já bloqueiam a conta, e testar milhares de senhas deixa de ser viável.	A few errors in a row already lock the account, and testing thousands of passwords is no longer viable.
#:5.3.3.1.2	medio	conf	/etc/security/faillock.conf|unlock_time|900|min0	Manter a conta bloqueada por 15 minutos	Keep the account locked for 15 minutes	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	A espera depois do bloqueio trava o ataque, e quem errou de verdade volta a entrar sozinho.	The wait after the lockout stalls the attack, and whoever really made a mistake gets back in on their own.
#:5.3.3.2.1	baixo	conf	/etc/security/pwquality.conf.d/60-armor.conf|difok|2|min	Exigir senha nova diferente da antiga	Require a new password different from the old one	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Trocar só um número no fim não muda a senha de fato. A nova precisa ser diferente.	Changing just a number at the end does not really change the password. The new one needs to be different.
#:5.3.3.2.2	medio	conf	/etc/security/pwquality.conf.d/60-armor.conf|minlen|14|min	Exigir senha com 14 caracteres ou mais	Require passwords of 14 characters or more	A próxima troca de senha exige 14 caracteres	The next password change requires 14 characters	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	O tamanho é o que mais dificulta quebrar uma senha.	Length is what makes a password hardest to crack.
#:5.3.3.2.3	baixo	manual	-	Exigir tipos variados de caractere na senha	Require mixed character types in passwords	O scanner não dá nota a este item: revise à mão	Scanners do not score this item: review it by hand	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Misturar tipos de caractere afasta as combinações mais óbvias.	Mixing character types rules out the most obvious combinations.
#:5.3.3.2.4	baixo	conf	/etc/security/pwquality.conf.d/60-armor.conf|maxrepeat|3|max	Limitar caracteres repetidos na senha	Limit repeated characters in passwords	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Senha como aaaaaa é das primeiras que um programa tenta.	A password like aaaaaa is among the first a program tries.
#:5.3.3.2.5	baixo	conf	/etc/security/pwquality.conf.d/60-armor.conf|maxsequence|3|max	Limitar sequências na senha	Limit sequences in passwords	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Sequências como 12345 e abcde estão em toda lista de senhas comuns.	Sequences like 12345 and abcde are in every list of common passwords.
#:5.3.3.2.6	baixo	conf	/etc/security/pwquality.conf.d/60-armor.conf|dictcheck|1|minpadrao	Recusar palavra de dicionário como senha	Refuse dictionary words as passwords	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Palavra de dicionário cai em segundos num ataque automático.	A dictionary word falls in seconds to an automated attack.
#:5.3.3.2.7	baixo	conf	/etc/security/pwquality.conf.d/60-armor.conf|enforcing|1|minpadrao	Recusar senha fraca em vez de só avisar	Refuse weak passwords instead of just warning	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Sem isto a regra só dá um aviso, e a senha fraca passa.	Without this the rule only warns, and the weak password goes through.
#:5.3.3.2.8	baixo	conf	/etc/security/pwquality.conf.d/60-armor.conf|enforce_for_root||sinal	Cobrar qualidade também da senha do root	Require quality from the root password too	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	O root tem mais poder que todos e não deve ter exceção à regra.	root has more power than anyone and should not be an exception to the rule.
#:5.3.3.3.1	baixo	conf	/etc/security/pwhistory.conf|remember|24|min	Lembrar as últimas 24 senhas	Remember the last 24 passwords	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Guardar várias senhas antigas impede a pessoa de revezar entre duas.	Keeping several old passwords prevents people from switching between two.
#:5.3.3.3.2	baixo	conf	/etc/security/pwhistory.conf|enforce_for_root||sinal	Aplicar o histórico também ao root	Apply the history to root too	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	A senha do root também não deve voltar a uma que talvez já tenha vazado.	The root password should not go back to one that may have leaked either.
#:5.3.3.3.3	baixo	conf	/etc/security/pwhistory.conf|use_authtok||sinal	Histórico: usar a senha já aprovada	History: use the already approved password	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Faz os módulos usarem a mesma senha nova, já aprovada pelas regras de qualidade.	Makes the modules use the same new password, already approved by the quality rules.
#:5.3.3.4.1	alto	pam_sem_nullok	-	Recusar conta com senha vazia (nullok)	Refuse accounts with an empty password (nullok)	Conta sem senha deixa de entrar	Accounts without a password can no longer sign in	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	A opção nullok aceita conta sem senha. Tirá-la fecha essa entrada.	The nullok option accepts accounts without a password. Removing it closes that entrance.
#:5.3.3.4.2	alto	pam_sem_remember	-	Tirar o histórico antigo do pam_unix	Remove the old pam_unix history	Mexe na autenticação de todo mundo: erro aqui tranca a máquina. Mantenha uma sessão root aberta e teste uma entrada nova	Changes everyone's authentication: a mistake here locks the machine. Keep a root session open and test a new sign-in	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	O histórico antigo guardava as senhas com cifra fraca. O módulo próprio faz isso melhor.	The old history stored passwords with a weak cipher. The dedicated module does it better.
#:5.3.3.4.3	medio	conf	/etc/login.defs|ENCRYPT_METHOD|YESCRYPT|igual	pam_unix: guardar senha com algoritmo forte	pam_unix: store passwords with a strong algorithm	-	-	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Se o arquivo de senhas vazar, um algoritmo lento por projeto torna a quebra muito mais cara.	If the password file leaks, an algorithm that is slow by design makes cracking much more expensive.
#:5.3.3.4.4	alto	pam_senha_aprovada	-	pam_unix: usar a senha já aprovada	pam_unix: use the already approved password	Mexe na autenticação de todo mundo: erro aqui tranca a máquina. Mantenha uma sessão root aberta e teste uma entrada nova	Changes everyone's authentication: a mistake here locks the machine. Keep a root session open and test a new sign-in	5.3 Autenticação (PAM)	5.3 Authentication (PAM)	Garante que a senha gravada é a que passou pelas conferências anteriores.	Ensures the stored password is the one that passed the previous checks.
#:5.4.1.1	alto	validade_senha	max 365	Dar prazo de validade à senha	Give passwords an expiry date	Conta local de serviço com senha antiga pode vencer. Quem venceria hoje é pulado e avisado	Local service accounts with an old password may expire. Those that would expire today are skipped and reported	5.4 Contas e ambiente	5.4 Accounts and environment	Uma senha descoberta em silêncio só deixa de valer quando muda. O prazo garante que isso aconteça.	A password discovered in silence only stops working when it changes. The expiry makes sure that happens.
#:5.4.1.3	baixo	conf	/etc/login.defs|PASS_WARN_AGE|7|min	Avisar 7 dias antes de a senha vencer	Warn 7 days before the password expires	-	-	5.4 Contas e ambiente	5.4 Accounts and environment	Com alguns dias de aviso, a pessoa escolhe uma senha boa em vez de improvisar.	With a few days' notice, people choose a good password instead of improvising.
#:5.4.1.4	medio	conf	/etc/login.defs|ENCRYPT_METHOD|YESCRYPT|igual	Usar algoritmo forte em senhas novas	Use a strong algorithm for new passwords	-	-	5.4 Contas e ambiente	5.4 Accounts and environment	Define o algoritmo forte para as contas criadas ou alteradas daqui em diante.	Defines the strong algorithm for accounts created or changed from now on.
#:5.4.1.5	alto	validade_senha	inativa 45	Trancar conta parada após a senha vencer	Lock idle accounts after the password expires	Conta local parada há mais de 45 dias depois do vencimento é bloqueada	Local accounts idle for more than 45 days after expiry are locked	5.4 Contas e ambiente	5.4 Accounts and environment	Conta parada depois de a senha vencer costuma ser de quem já saiu. Trancar evita que outro a use.	An account idle after its password expired usually belongs to someone who has left. Locking it prevents others from using it.
#:5.4.1.6	baixo	troca_no_futuro	-	Corrigir data de troca de senha no futuro	Fix password change dates in the future	A validade da senha dessas contas passa a contar de hoje	The password age of these accounts starts counting from today	5.4 Contas e ambiente	5.4 Accounts and environment	Uma data de troca no futuro faz a senha nunca vencer e pode ser sinal de alguém burlando a regra.	A change date in the future makes the password never expire and may be a sign of someone bypassing the rule.
#:5.4.2.1	alto	uid_zero	-	Só o root com UID 0	Only root with UID 0	Descubra para que serve cada conta. Dê outro UID com usermod -u, ou apague a conta com userdel se ninguém usar	Find out what each account is for. Give it another UID with usermod -u, or delete the account with userdel if no one uses it	5.4 Contas e ambiente	5.4 Accounts and environment	Qualquer conta com UID 0 é root com outro nome. Só deve haver uma.	Any account with UID 0 is root under another name. There should be only one.
#:5.4.2.2	alto	gid_zero	-	Só o root no grupo principal 0	Only root with primary group 0	Escolha um grupo próprio para a conta: usermod -g GRUPO CONTA. Confira antes os arquivos que ela usa	Choose a group for the account: usermod -g GROUP ACCOUNT. First check the files it uses	5.4 Contas e ambiente	5.4 Accounts and environment	O grupo 0 lê arquivos do root. Outra conta com ele ganha acesso sem ninguém notar.	Group 0 reads root's files. Another account in it gains access without anyone noticing.
#:5.4.2.3	alto	grupo_zero	-	Só o grupo root com GID 0	Only the root group with GID 0	Dê outro número ao grupo: groupmod -g NUMERO GRUPO. Depois acerte o grupo dos arquivos dele	Give the group another number: groupmod -g NUMBER GROUP. Then fix the group of its files	5.4 Contas e ambiente	5.4 Accounts and environment	Dois grupos com GID 0 são o mesmo grupo para o sistema, e isso esconde quem tem acesso.	Two groups with GID 0 are the same group to the system, and that hides who has access.
#:5.4.2.4	alto	senha_vazia	root	Controlar o acesso à conta root	Control access to the root account	O root fica trancado: entrar como root sem senha deixa de funcionar. sudo continua	root is locked: signing in as root without a password stops working. sudo still works	5.4 Contas e ambiente	5.4 Accounts and environment	A conta root precisa de senha forte ou estar trancada, para não ficar aberta no terminal.	The root account needs a strong password or to be locked, so it is not open at the terminal.
#:5.4.2.5	medio	root_path	-	Conferir as pastas do PATH do root	Check the folders in root's PATH	Tire a pasta do PATH em /root/.profile, /root/.bashrc ou /etc/environment, ou passe a pasta para o root com modo 755	Remove the folder from PATH in /root/.profile, /root/.bashrc or /etc/environment, or give the folder to root with mode 755	5.4 Contas e ambiente	5.4 Accounts and environment	Se o caminho do root passa por uma pasta que outros gravam, ele pode executar um programa trocado.	If root's path goes through a folder others can write to, root may run a swapped program.
#:5.4.2.6	medio	umask_root	-	Criar arquivos do root já fechados (umask)	Create root's files already closed (umask)	Arquivo novo do root deixa de ser legível por outros usuários	New root files are no longer readable by other users	5.4 Contas e ambiente	5.4 Accounts and environment	O que o root cria não deve nascer aberto para os outros.	What root creates should not be born open to others.
#:5.4.2.7	alto	servico_sem_terminal	-	Tirar o terminal das contas de serviço	Remove the terminal from service accounts	Conta de serviço usada com su ou por SSH, como postgres e jenkins, deixa de abrir terminal. O serviço em si continua	Service accounts used with su or over SSH, such as postgres and jenkins, no longer open a terminal. The service itself keeps running	5.4 Contas e ambiente	5.4 Accounts and environment	Conta de serviço não abre terminal. Se for invadida, o atacante não ganha uma sessão.	Service accounts do not open a terminal. If one is compromised, the attacker does not get a session.
#:5.4.2.8	alto	sem_terminal_trancada	-	Trancar contas que não usam terminal	Lock accounts that do not use a terminal	Conta que só autentica em FTP ou e-mail com a senha do sistema deixa de entrar	Accounts that only authenticate to FTP or e-mail with the system password can no longer sign in	5.4 Contas e ambiente	5.4 Accounts and environment	Além de não ter terminal, a conta fica sem senha válida, para não ser usada por outro caminho.	Besides having no terminal, the account has no valid password, so it cannot be used another way.
#:5.4.3.2	medio	tmout	900	Fechar terminal parado após 15 minutos	Close idle terminals after 15 minutes	Terminal parado por 15 minutos se encerra, com o que estiver rodando nele	Terminals idle for 15 minutes close, along with whatever is running in them	5.4 Contas e ambiente	5.4 Accounts and environment	Um terminal esquecido aberto se fecha sozinho depois de um tempo.	A terminal forgotten open closes itself after a while.
#:5.4.3.3	medio	umask	027	Criar arquivos já fechados a estranhos (umask)	Create files already closed to strangers (umask)	Arquivo novo deixa de ser legível por outros usuários	New files are no longer readable by other users	5.4 Contas e ambiente	5.4 Accounts and environment	Arquivo novo já nasce fechado para estranhos, sem a pessoa precisar lembrar disso.	New files are born closed to strangers, without people having to remember it.
#:6.1.1.1.1	baixo	servico_ligado	systemd-journald.service	journald: manter ligado	journald: keep it on	-	-	6.1 Logs	6.1 Logs	O journald recebe os registros de todo o sistema. Parado, nada do que acontece fica anotado.	journald receives the records of the whole system. When stopped, nothing that happens is written down.
#:6.1.1.1.2	baixo	servico_desligado	systemd-journal-remote.socket systemd-journal-remote.service	journald: não receber registros da rede	journald: do not receive records from the network	-	-	6.1 Logs	6.1 Logs	Uma estação não recebe log de outras. Ligado, o serviço aceita registros falsos pela rede.	A workstation does not receive logs from others. When on, the service accepts fake records over the network.
#:6.1.1.1.3	baixo	journald_rsyslog	-	journald: repassar os registros ao rsyslog	journald: forward records to rsyslog	-	-	6.1 Logs	6.1 Logs	Mandar os registros ao rsyslog permite guardá-los por mais tempo e enviá-los a outro servidor.	Sending records to rsyslog makes it possible to keep them longer and send them to another server.
#:6.1.1.1.4	baixo	manual	-	journald: limitar quem lê os registros	journald: limit who reads the records	O scanner não dá nota a este item. O padrão do Ubuntu já é 0640	Scanners do not score this item. The Ubuntu default is already 0640	6.1 Logs	6.1 Logs	Os registros mostram nomes, caminhos e erros. Só quem administra deve ler.	Records show names, paths and errors. Only administrators should read them.
#:6.1.1.1.5	baixo	journald	SystemMaxUse=1G SystemKeepFree=500M RuntimeMaxUse=200M RuntimeKeepFree=50M MaxFileSec=1month	journald: limitar o espaço em disco	journald: limit disk space	Registro local antigo é descartado mais cedo	Old local records are discarded sooner	6.1 Logs	6.1 Logs	O limite de espaço evita que o log encha o disco e derrube o sistema.	The space limit prevents the log from filling the disk and bringing the system down.
#:6.1.1.1.6	baixo	journald	Storage=persistent	journald: guardar os registros em disco	journald: keep records on disk	-	-	6.1 Logs	6.1 Logs	Guardado em disco, o registro sobrevive ao reinício, quando mais se precisa dele.	Kept on disk, the record survives a restart, when it is needed most.
#:6.1.1.1.7	baixo	journald	Compress=yes	journald: comprimir os registros	journald: compress records	-	-	6.1 Logs	6.1 Logs	Comprimidos, os registros ocupam menos e dá para guardar mais dias.	Compressed, records take less space and more days can be kept.
#:6.1.2.1	baixo	pacote_instala	rsyslog	rsyslog: instalar	rsyslog: install	-	-	6.1 Logs	6.1 Logs	O rsyslog permite separar os registros por assunto e enviá-los a um servidor central.	rsyslog makes it possible to separate records by subject and send them to a central server.
#:6.1.2.2	baixo	servico_ligado	rsyslog.service	rsyslog: manter ligado	rsyslog: keep it on	-	-	6.1 Logs	6.1 Logs	Sem o serviço rodando, as regras de registro não têm efeito.	Without the service running, the logging rules have no effect.
#:6.1.2.3	baixo	rsyslog_modo	-	rsyslog: criar logs já protegidos	rsyslog: create logs already protected	-	-	6.1 Logs	6.1 Logs	Arquivo de log já deve nascer fechado para usuário comum.	Log files should be born closed to standard users.
#:6.1.2.4	baixo	manual	-	rsyslog: rever o que é registrado	rsyslog: review what is recorded	O scanner não dá nota a este item: revise à mão	Scanners do not score this item: review it by hand	6.1 Logs	6.1 Logs	Vale conferir se os eventos que importam estão mesmo indo para algum arquivo.	It is worth checking that the events that matter are really going to some file.
#:6.1.2.5	medio	manual	-	rsyslog: enviar cópia a outro servidor	rsyslog: send a copy to another server	Precisa do endereço do seu servidor de logs	Needs the address of your log server	6.1 Logs	6.1 Logs	Quem invade costuma apagar o log local. A cópia em outra máquina continua lá.	Intruders usually erase the local log. The copy on another machine is still there.
#:6.1.2.6	alto	rsyslog_remoto	-	rsyslog: não receber registros da rede	rsyslog: do not receive records from the network	Se esta máquina junta os logs de outras, ela para de receber	If this machine gathers the logs of others, it stops receiving them	6.1 Logs	6.1 Logs	Só o servidor de logs deve aceitar registros da rede. Nos outros, alguém poderia enchê-los de lixo.	Only the log server should accept records from the network. On the others, someone could fill them with junk.
#:6.1.2.7	baixo	manual	-	Girar os arquivos de log (logrotate)	Rotate log files (logrotate)	O scanner não dá nota a este item: revise à mão	Scanners do not score this item: review it by hand	6.1 Logs	6.1 Logs	Girar os arquivos evita disco cheio e define por quanto tempo a história é guardada.	Rotating files avoids a full disk and defines how long the history is kept.
#:6.1.3.1	medio	logs	-	Proteger os arquivos de log	Protect the log files	Programa que lê log sem ser root nem do grupo adm perde o acesso	Programs that read logs without being root or in the adm group lose access	6.1 Logs	6.1 Logs	Log mostra quem entrou, erros e às vezes até senha digitada no lugar errado. Não é para todos lerem.	Logs show who signed in, errors and sometimes even a password typed in the wrong place. They are not for everyone to read.
#:6.3.1	medio	aide	-	Instalar o AIDE	Install AIDE	Baixa pacotes e lê o disco todo para montar a base: demora	Downloads packages and reads the whole disk to build the database: it takes a while	6.3 Integridade de arquivos	6.3 File integrity	O AIDE tira um retrato dos arquivos do sistema e mostra depois o que mudou sem explicação.	AIDE takes a picture of the system files and later shows what changed without explanation.
#:6.3.2	medio	servico_ligado	dailyaidecheck.timer!	Conferir a integridade dos arquivos todo dia	Check file integrity every day	Leitura diária do disco inteiro. Aplique depois de 6.3.1	Daily read of the whole disk. Apply after 6.3.1	6.3 Integridade de arquivos	6.3 File integrity	O retrato só ajuda se for comparado com frequência. A tarefa diária faz isso sozinha.	The picture only helps if it is compared often. The daily task does that by itself.
#:7.1.1	baixo	permissao	/etc/passwd 644 root root	Proteger o arquivo /etc/passwd	Protect the /etc/passwd file	-	-	7.1 Permissões de arquivos	7.1 File permissions	O passwd é lido por todos, mas quem grava nele cria uma conta de root.	Everyone reads passwd, but whoever writes to it creates a root account.
#:7.1.2	baixo	permissao	/etc/passwd- 644 root root	Proteger a cópia /etc/passwd-	Protect the /etc/passwd- copy	-	-	7.1 Permissões de arquivos	7.1 File permissions	A cópia de segurança do passwd merece a mesma proteção do original.	The passwd backup copy deserves the same protection as the original.
#:7.1.3	baixo	permissao	/etc/group 644 root root	Proteger o arquivo /etc/group	Protect the /etc/group file	-	-	7.1 Permissões de arquivos	7.1 File permissions	Mudar o arquivo de grupos é um jeito de se tornar administrador.	Changing the group file is a way to become administrator.
#:7.1.4	baixo	permissao	/etc/group- 644 root root	Proteger a cópia /etc/group-	Protect the /etc/group- copy	-	-	7.1 Permissões de arquivos	7.1 File permissions	A cópia do arquivo de grupos não pode ser usada para plantar uma mudança.	The copy of the group file cannot be used to plant a change.
#:7.1.5	baixo	permissao	/etc/shadow 640 root shadow,root	Proteger o arquivo /etc/shadow	Protect the /etc/shadow file	-	-	7.1 Permissões de arquivos	7.1 File permissions	Aqui estão os hashes das senhas. Quem os lê pode quebrá-los em casa, sem pressa.	The password hashes are here. Whoever reads them can crack them at home, with no hurry.
#:7.1.6	baixo	permissao	/etc/shadow- 640 root shadow,root	Proteger a cópia /etc/shadow-	Protect the /etc/shadow- copy	-	-	7.1 Permissões de arquivos	7.1 File permissions	A cópia traz os mesmos hashes e é esquecida com mais facilidade.	The copy has the same hashes and is more easily forgotten.
#:7.1.7	baixo	permissao	/etc/gshadow 640 root shadow,root	Proteger o arquivo /etc/gshadow	Protect the /etc/gshadow file	-	-	7.1 Permissões de arquivos	7.1 File permissions	Guarda senhas e administradores de grupos, informação só do sistema.	Holds group passwords and administrators, information for the system only.
#:7.1.8	baixo	permissao	/etc/gshadow- 640 root shadow,root	Proteger a cópia /etc/gshadow-	Protect the /etc/gshadow- copy	-	-	7.1 Permissões de arquivos	7.1 File permissions	A cópia do gshadow pede o mesmo cuidado.	The gshadow copy calls for the same care.
#:7.1.9	baixo	permissao	/etc/shells 644 root root	Proteger o arquivo /etc/shells	Protect the /etc/shells file	-	-	7.1 Permissões de arquivos	7.1 File permissions	A lista diz quais terminais são válidos. Acrescentar um falso pode dar acesso indevido.	The list says which terminals are valid. Adding a fake one may give undue access.
#:7.1.10	baixo	permissao	/etc/security/opasswd* 600 root root	Proteger o histórico de senhas (opasswd)	Protect the password history (opasswd)	-	-	7.1 Permissões de arquivos	7.1 File permissions	Guarda hashes de senhas antigas, que costumam ser parecidas com a atual.	Holds hashes of old passwords, which are usually similar to the current one.
#:7.1.11	medio	escrita_mundial	-	Tratar arquivos que qualquer um pode gravar	Handle files anyone can write to	Programa que dependia de arquivo gravável por todos para de gravar	Programs that depended on files writable by everyone can no longer write	7.1 Permissões de arquivos	7.1 File permissions	Um arquivo que todos gravam pode ser trocado por qualquer conta, até por um serviço invadido.	A file everyone can write to can be swapped by any account, even by a compromised service.
#:7.1.12	baixo	manual	-	Achar arquivos sem dono ou sem grupo	Find files without an owner or group	Escolher o dono certo depende do arquivo: find / -xdev \( -nouser -o -nogroup \)	Choosing the right owner depends on the file: find / -xdev \( -nouser -o -nogroup \)	7.1 Permissões de arquivos	7.1 File permissions	Arquivo sem dono passa a ser de quem receber aquele número de usuário no futuro.	A file without an owner will belong to whoever gets that user number in the future.
#:7.1.13	baixo	manual	-	Rever programas com SUID e SGID	Review programs with SUID and SGID	Revise com: find / -xdev -perm /6000 -type f	Review with: find / -xdev -perm /6000 -type f	7.1 Permissões de arquivos	7.1 File permissions	Esses programas rodam com o poder do dono. Um deles fora do lugar é uma porta para o root.	These programs run with their owner's power. One of them out of place is a door to root.
#:7.2.1	baixo	senha_no_shadow	-	Tirar hashes de senha do /etc/passwd	Remove password hashes from /etc/passwd	A restauração não devolve a senha ao /etc/passwd, de propósito	The restore does not put the password back in /etc/passwd, on purpose	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	O hash da senha deve ficar no shadow, e não no passwd, que todos leem.	The password hash should be in shadow, not in passwd, which everyone reads.
#:7.2.2	alto	senha_vazia	todos	Trancar contas com senha vazia	Lock accounts with an empty password	Conta sem senha é trancada e deixa de entrar	Accounts without a password are locked and can no longer sign in	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	Campo de senha vazio é conta que abre sem perguntar nada.	An empty password field is an account that opens without asking anything.
#:7.2.3	baixo	grupo_existe	-	Achar contas ligadas a grupo que não existe	Find accounts tied to a group that does not exist	Crie o grupo que falta com groupadd -g NUMERO NOME, ou mude o grupo da conta com usermod -g	Create the missing group with groupadd -g NUMBER NAME, or change the account's group with usermod -g	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	Conta ligada a um grupo que não existe pode ganhar acesso quando ele for criado.	An account tied to a group that does not exist may gain access when the group is created.
#:7.2.4	medio	grupo_shadow	-	Manter vazio o grupo shadow	Keep the shadow group empty	Programa que lê o /etc/shadow por estar nesse grupo perde o acesso	Programs that read /etc/shadow by being in this group lose access	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	Quem está no grupo shadow lê os hashes de todas as senhas. Ele deve ficar vazio.	Whoever is in the shadow group reads the hashes of every password. It should be empty.
#:7.2.5	alto	sem_repetir	/etc/passwd 3	Achar contas com o mesmo UID	Find accounts with the same UID	Decida qual conta fica com o número, dê outro à segunda com usermod -u e acerte o dono dos arquivos dela	Decide which account keeps the number, give the second another one with usermod -u and fix the owner of its files	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	Duas contas com o mesmo número são a mesma pessoa para o sistema, e uma mexe nos arquivos da outra.	Two accounts with the same number are the same person to the system, and one can change the other's files.
#:7.2.6	alto	sem_repetir	/etc/group 3	Achar grupos com o mesmo GID	Find groups with the same GID	Decida qual grupo fica com o número, dê outro ao segundo com groupmod -g e acerte o grupo dos arquivos dele	Decide which group keeps the number, give the second another one with groupmod -g and fix the group of its files	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	Grupos com o mesmo número dividem acesso sem que isso apareça.	Groups with the same number share access without it showing.
#:7.2.7	alto	sem_repetir	/etc/passwd 1	Achar nomes de conta repetidos	Find repeated account names	Abra com vipw, veja qual linha vale e renomeie ou apague a outra. Faça o mesmo com vipw -s	Open it with vipw, see which line is valid and rename or delete the other. Do the same with vipw -s	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	Com nomes repetidos, o sistema usa a primeira conta e o log não diz quem agiu.	With repeated names, the system uses the first account and the log does not say who acted.
#:7.2.8	alto	sem_repetir	/etc/group 1	Achar nomes de grupo repetidos	Find repeated group names	Abra com vigr, veja qual linha vale e renomeie ou apague a outra. Faça o mesmo com vigr -s	Open it with vigr, see which line is valid and rename or delete the other. Do the same with vigr -s	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	Grupo com nome repetido leva permissão ao grupo errado.	A group with a repeated name gives permission to the wrong group.
#:7.2.9	medio	pastas_pessoais	-	Conferir as pastas pessoais	Check the home folders	Outra conta ou serviço que lê a pasta de alguém, como um site em public_html, perde o acesso	Other accounts or services that read someone's folder, such as a site in public_html, lose access	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	A pasta pessoal precisa existir, ser da pessoa e não ser aberta aos outros.	The home folder needs to exist, belong to the person and not be open to others.
#:7.2.10	medio	arquivos_ponto	-	Proteger os arquivos ocultos das pastas pessoais	Protect hidden files in home folders	Muda permissão dentro da pasta das pessoas	Changes permissions inside people's folders	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	Arquivos como .bashrc rodam a cada entrada. Quem os altera roda comando em nome da pessoa.	Files such as .bashrc run at every sign-in. Whoever changes them runs commands on the person's behalf.
#:7.2.11	medio	pastas_ponto	-	Proteger as pastas ocultas das pastas pessoais	Protect hidden folders in home folders	Muda permissão dentro da pasta das pessoas	Changes permissions inside people's folders	7.2 Contas, grupos e pastas pessoais	7.2 Accounts, groups and home folders	Em .ssh e .gnupg ficam chaves particulares. Pasta aberta é chave copiada.	.ssh and .gnupg hold private keys. An open folder is a copied key.
