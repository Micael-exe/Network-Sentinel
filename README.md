# Network Sentinel
 
Monitor de rede doméstica em Python: descobre dispositivos com Nmap, mantém o histórico em SQLite, analisa tráfego com tshark (Wireshark), dispara alertas de comportamento suspeito e gera relatórios em HTML e Markdown.
 
![Versão](https://img.shields.io/badge/vers%C3%A3o-1.0.0-blue)
![Python](https://img.shields.io/badge/python-3.x-3776AB?logo=python&logoColor=white)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-green)
![Plataforma](https://img.shields.io/badge/plataforma-Linux%20%7C%20Kali-557C94?logo=linux&logoColor=white)
![Depend%C3%AAncias](https://img.shields.io/badge/depend%C3%AAncias%20Python-nenhuma-brightgreen)
![Testes](https://img.shields.io/badge/testes-unittest-informational)
![Último commit](https://img.shields.io/github/last-commit/Micael-exe/network-sentinel)
![Issues](https://img.shields.io/github/issues/Micael-exe/network-sentinel)
 
> **Aviso legal:** use somente em redes que você administra. Varrer redes de terceiros pode ser ilegal.
 
Exemplo de relatório gerado: [`docs/demo_report.html`](docs/demo_report.html) | [`docs/demo_report.md`](docs/demo_report.md)
 
## Sumário
 
- [Visão geral](#visão-geral)
- [Funcionalidades](#funcionalidades)
- [Regras de detecção](#regras-de-detecção)
- [Arquitetura](#arquitetura)
- [Requisitos](#requisitos)
- [Instalação](#instalação)
- [Primeiros passos](#primeiros-passos)
- [Referência de comandos](#referência-de-comandos)
- [Allowlist](#allowlist)
- [Painel web](#painel-web)
- [Notificações no Telegram](#notificações-no-telegram)
- [Integração com o Wireshark](#integração-com-o-wireshark)
- [Execução como serviço](#execução-como-serviço)
- [Testes](#testes)
- [Versionamento](#versionamento)
- [Roadmap e melhorias sugeridas](#roadmap-e-melhorias-sugeridas)
- [Contribuindo](#contribuindo)
- [Segurança e privacidade](#segurança-e-privacidade)
- [Licença](#licença)
 
## Visão geral
 
O Network Sentinel compara cada varredura da rede com o histórico já conhecido e transforma diferenças relevantes em alertas: um dispositivo novo, a troca do MAC do gateway, uma porta de risco aberta, um IP anunciado por MACs diferentes. O projeto usa apenas a biblioteca padrão do Python e depende, no sistema, de `nmap` e `tshark`.
 
Principais características:
 
- Sem dependências Python externas.
- Testado no Kali Linux; funciona em qualquer Linux com `nmap` e `tshark`.
- Histórico persistente em SQLite, com relatórios autocontidos.
- Execução pontual, contínua (`watch`) ou como serviço `systemd`.
 
## Funcionalidades
 
| Recurso | Como funciona |
|---|---|
| Inventário de IPs | `nmap -sn` (ARP sweep) retorna IP, MAC, fabricante e hostname |
| Histórico de dispositivos | Primeira e última vez visto, número de varreduras, histórico de IPs e portas |
| Alertas | Regras comparam cada varredura com o histórico (tabela abaixo) |
| Análise de tráfego | `tshark` captura ao vivo ou lê um `.pcap` salvo no Wireshark |
| Relatórios | HTML autocontido (tema claro e escuro) e Markdown |
| Painel web | Relatório que se atualiza sozinho, com endpoints `/report.md` e `/api.json` |
| Notificações | Alertas e relatórios enviados por bot do Telegram |
| Monitoramento contínuo | Comando `watch` ou serviço `systemd` |
 
## Regras de detecção
 
| Alerta | Severidade | Quando dispara |
|---|---|---|
| `GATEWAY_CHANGED` | Crítica | O MAC do gateway mudou (possível ARP spoofing ou MITM) |
| `ARP_SPOOFING` | Crítica/Alta | Um mesmo IP anunciado via ARP por MACs diferentes (captura) |
| `NEW_DEVICE` | Alta | MAC fora do inventário entrou na rede |
| `RISKY_PORT` | Alta | Telnet, RDP, SMB, VNC, FTP, UPnP, TR-069 e similares abertos |
| `ARP_FLOOD` / `UNKNOWN_TRAFFIC` | Alta | Excesso de respostas ARP / tráfego de MAC desconhecido |
| `HOSTNAME_CHANGED` | Média | Mesmo MAC com outro hostname |
| `NEW_PORT` / `MAC_MULTI_IP` / `TRAFFIC_SPIKE` | Média | Porta nova / MAC respondendo por 3 ou mais IPs / pico de volume |
| `IP_CHANGED` / `DEVICE_RETURNED` | Baixa | Mudou de IP / voltou após longo período ausente |
 
Alertas repetidos são deduplicados por 6 horas. MACs randomizados (Wi-Fi privado de iPhone e Android) são sinalizados como tal para reduzir falsos positivos.
 
## Arquitetura
 
O pacote `netsentinel` é dividido em módulos com responsabilidades separadas. O diagrama abaixo mostra como eles se relacionam entre si e com as ferramentas externas.
 
```mermaid
flowchart TD
    USER["Usuário<br/>linha de comando"]
 
    subgraph PKG["Pacote netsentinel"]
        CLI["cli.py<br/>comandos e orquestração"]
        SCAN["scanner.py<br/>Nmap (XML) e info da interface"]
        CAP["capture.py<br/>tshark: ARP spoofing e tráfego"]
        ANA["analyzer.py<br/>regras e alertas"]
        MOD["models.py<br/>Host, Port"]
        DB[("db.py<br/>SQLite")]
        REP["report.py<br/>HTML e Markdown"]
        DEMO["demo.py<br/>dados de demonstração"]
    end
 
    subgraph EXT["Ferramentas e serviços externos"]
        NMAP["Nmap"]
        TSHARK["tshark / Wireshark"]
        TG["API do Telegram"]
    end
 
    OUT["Relatórios HTML/MD<br/>e painel web"]
 
    USER --> CLI
    CLI --> SCAN
    CLI --> CAP
    CLI --> ANA
    CLI --> REP
    CLI --> DEMO
    SCAN --> NMAP
    CAP --> TSHARK
    SCAN --> MOD
    SCAN --> ANA
    ANA --> DB
    CAP --> DB
    REP --> DB
    REP --> OUT
    CLI -. notificações .-> TG
    DEMO --> DB
```
 
Estrutura de diretórios:
 
```
network-sentinel/
├── netsentinel/
│   ├── cli.py          comandos
│   ├── scanner.py      Nmap (XML) + info da interface
│   ├── analyzer.py     regras e alertas
│   ├── capture.py      tshark: ARP spoofing, tráfego
│   ├── db.py           SQLite
│   ├── report.py       HTML / Markdown
│   ├── demo.py         dados de teste
│   └── models.py       Host, Port
├── tests/              testes (unittest)
├── systemd/            unidade de serviço
├── scripts/            scripts de setup
├── docs/               relatórios de exemplo
└── reports/            relatórios gerados
```
 
## Requisitos
 
- Linux (testado no Kali Linux)
- Python 3
- `nmap` e `tshark`
- Privilégios de root para `scan` e `capture` (leitura de MACs via ARP e captura de pacotes)
 
## Instalação
 
Com o script de setup (Kali Linux):
 
```bash
git clone https://github.com/Micael-exe/network-sentinel.git
cd network-sentinel
./scripts/setup_kali.sh        # instala nmap + tshark e roda os testes
```
 
Instalação manual:
 
```bash
sudo apt install -y nmap tshark python3
```
 
## Primeiros passos
 
```bash
# 1) Demonstração (não precisa de root nem de rede)
python3 -m netsentinel demo
xdg-open reports/demo_report.html
 
# 2) Baseline: o que existe hoje na sua rede é considerado confiável
sudo python3 -m netsentinel scan --learn --ports
 
# 3) Dê nomes aos seus aparelhos
python3 -m netsentinel devices
python3 -m netsentinel trust AA:BB:CC:DD:EE:FF --label "iPhone do João"
 
# 4) A partir daqui, qualquer novidade vira alerta
sudo python3 -m netsentinel scan --ports
python3 -m netsentinel alerts
 
# 5) Relatório
python3 -m netsentinel report                  # HTML em reports/
python3 -m netsentinel report --format md -o relatorio.md
```
 
`scan` e `capture` precisam de root. O banco e os relatórios continuam pertencendo ao seu usuário mesmo rodando com `sudo`.
 
## Referência de comandos
 
| Comando | Descrição | Opções principais |
|---|---|---|
| `scan` | Varre e analisa a rede | `--subnet`, `--ports`, `--top-ports`, `--learn`, `--absent-days` |
| `watch` | Varredura contínua | `--interval 300` e as opções do `scan` |
| `devices` | Lista o inventário | |
| `alerts` | Lista alertas | `--all` inclui os já vistos |
| `ack` | Marca alertas como vistos | ID ou `--all` |
| `trust` | Confia em um dispositivo ou o rotula | `MAC --label "nome"`, `--all`, `--untrust` |
| `forget` | Remove do inventário | `MAC`, `--all-untrusted` (pede confirmação; `-y` para pular) |
| `allow` | Silencia um tipo de alerta (ou todos) para um MAC | `--kind`, `--reason`, `--list` |
| `disallow` | Remove uma exceção da allowlist | `MAC [--kind]` |
| `history` | Histórico de um MAC | |
| `capture` | Análise de tráfego via tshark | `--iface`, `--duration`, `--pcap`, `--max-mb`, `--loop` |
| `report` | Gera relatório | `--format html\|md`, `-o`, `--send` |
| `serve` | Painel web ao vivo | `--port`, `--host`, `--refresh` |
| `telegram` | Configuração e teste de notificações | `setup`, `test` |
| `demo` | Gera dados de demonstração | |
 
## Allowlist
 
Um aparelho seu que sempre terá uma porta de risco aberta (um NAS com Samba, por exemplo) não precisa continuar gerando alerta. A exceção pode ser por MAC, por tipo de alerta ou total.
 
```bash
# silencia só RISKY_PORT desse MAC (outros tipos de alerta continuam valendo)
python3 -m netsentinel allow AA:BB:CC:DD:EE:FF --kind RISKY_PORT --reason "NAS da sala, Samba com senha"
 
# silencia todos os alertas desse MAC
python3 -m netsentinel allow AA:BB:CC:DD:EE:FF
 
python3 -m netsentinel allow --list                                   # lista as exceções
python3 -m netsentinel disallow AA:BB:CC:DD:EE:FF --kind RISKY_PORT   # remove uma exceção
python3 -m netsentinel disallow AA:BB:CC:DD:EE:FF                     # remove todas as desse MAC
```
 
A allowlist não desativa a detecção: o evento continua registrado no histórico, mas não vira alerta nem notificação para aquele MAC. Os demais dispositivos seguem monitorados normalmente.
 
Tipos de alerta aceitos em `--kind`: `NEW_DEVICE`, `IP_CHANGED`, `HOSTNAME_CHANGED`, `DEVICE_RETURNED`, `GATEWAY_CHANGED`, `MAC_MULTI_IP`, `NEW_PORT`, `RISKY_PORT`, `ARP_SPOOFING`, `ARP_FLOOD`, `UNKNOWN_TRAFFIC`, `TRAFFIC_SPIKE`.
 
Use com cuidado em `GATEWAY_CHANGED` e `ARP_SPOOFING`, que normalmente indicam algo sério.
 
## Painel web
 
```bash
python3 -m netsentinel serve                         # http://localhost:8000
sudo python3 -m netsentinel watch --ports --serve    # escaneia e serve ao mesmo tempo
```
 
O relatório é gerado a partir do banco a cada acesso e a página se atualiza a cada 10 s (`--refresh N`), sem perder a posição da rolagem. Também expõe `/report.md` e `/api.json`.
 
Por padrão o painel escuta apenas em `127.0.0.1`. Use `--host 0.0.0.0` para abrir a outros aparelhos da rede. Não há autenticação: faça isso somente em rede doméstica confiável.
 
## Notificações no Telegram
 
```bash
python3 -m netsentinel telegram setup      # assistente: token do @BotFather + descobre seu chat_id
python3 -m netsentinel telegram test       # mensagem de teste
 
sudo python3 -m netsentinel scan --notify                      # avisa alertas ALTO e CRÍTICO
sudo python3 -m netsentinel watch --ports --serve --notify --report-every 24
sudo python3 -m netsentinel capture --iface eth0 --duration 30 --notify          # uma janela
sudo python3 -m netsentinel capture --iface eth0 --duration 60 --notify --loop   # vigia sem parar
python3 -m netsentinel report --send       # gera o HTML e envia como anexo
```
 
- `--notify-level critical|high|medium|low` define a severidade mínima (padrão: `high`).
- Os alertas de uma varredura vão agrupados em uma única mensagem, e a deduplicação de 6 h evita repetição.
- O token fica em `~/.config/netsentinel/.env` (permissão 600), um local fixo que funciona em qualquer pasta, com ou sem `sudo`. Versões anteriores salvavam um `.env` na pasta do projeto; se existir um, ele continua funcionando, mas o `telegram setup` já grava no novo local.
- Se o Telegram estiver fora do ar, o monitoramento continua e apenas registra o erro.
 
## Integração com o Wireshark
 
```bash
# Capture no Wireshark (ou: sudo tshark -i wlan0 -a duration:60 -w captura.pcap) e analise:
python3 -m netsentinel capture --pcap captura.pcap
 
# Ou capture ao vivo por 60 s:
sudo python3 -m netsentinel capture --iface eth0 --duration 60
```
 
## Execução como serviço
 
Para monitoramento 24/7 com `systemd`:
 
```bash
sudo cp -r . /opt/network-sentinel
sudo cp systemd/netsentinel.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now netsentinel
journalctl -u netsentinel -f
 
# relatório quando quiser:
sudo NETSENTINEL_DB=/var/lib/network-sentinel/sentinel.db python3 -m netsentinel report -o /tmp/relatorio.html
```
 
Alternativa com cron (a cada 10 minutos):
 
```
*/10 * * * * cd /opt/network-sentinel && /usr/bin/python3 -m netsentinel scan --ports >> /var/log/netsentinel.log 2>&1
```
 
## Testes
 
```bash
python3 -m unittest discover -s tests -v
```
 
## Versionamento
 
O projeto segue o [Versionamento Semântico](https://semver.org/lang/pt-BR/) (`MAJOR.MINOR.PATCH`):
 
| Parte | Quando incrementar |
|---|---|
| MAJOR | Mudanças incompatíveis (por exemplo, alteração no esquema do banco ou em opções da CLI) |
| MINOR | Novas funcionalidades compatíveis com versões anteriores |
| PATCH | Correções de bugs compatíveis |
 
As mudanças de cada versão são registradas em [`CHANGELOG.md`](CHANGELOG.md), no formato [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/), e cada release recebe uma tag Git no formato `vMAJOR.MINOR.PATCH`.
 
| Versão | Situação | Resumo |
|---|---|---|
| 1.0.0 | Atual | Inventário com Nmap, histórico em SQLite, regras de alerta, análise de tráfego, relatórios, painel web e notificações no Telegram |
| Próximas | Planejado | Ver [Roadmap](#roadmap-e-melhorias-sugeridas) |
 
## Roadmap e melhorias sugeridas
 
Itens que elevariam a maturidade do projeto, em ordem aproximada de prioridade.
 
**Qualidade e engenharia**
 
- Integração contínua com GitHub Actions: rodar `unittest` a cada push e pull request, e exibir o badge de status no topo do README.
- Arquivo `CHANGELOG.md` e tags de release no GitHub, para tornar o versionamento rastreável.
- `pyproject.toml` com ponto de entrada (`netsentinel` como comando), permitindo `pipx install` sem o prefixo `python3 -m`.
- Medição de cobertura de testes e badge correspondente.
- Verificação de estilo e tipagem (por exemplo, `ruff` e `mypy`) no pipeline.
 
**Funcionalidades**
 
- Notificação por e-mail, além do Telegram.
- Detecção de DNS suspeito.
- Exportação do inventário e dos alertas para JSON e CSV.
- Alerta para dispositivos offline há muito tempo.
- Ações no painel web (confiar, silenciar e reconhecer alertas) e autenticação básica para uso com `--host 0.0.0.0`.
- Dockerfile para execução isolada.
 
**Documentação e comunidade**
 
- Capturas de tela do relatório e do painel web no README.
- `CONTRIBUTING.md` com fluxo de contribuição e padrão de commits.
- `SECURITY.md` com instruções para reportar vulnerabilidades.
- Versão do README em inglês, ampliando o alcance do projeto.
 
## Contribuindo
 
Contribuições são bem-vindas.
 
1. Faça um fork do repositório.
2. Crie uma branch para a sua alteração: `git checkout -b feature/minha-melhoria`.
3. Rode os testes: `python3 -m unittest discover -s tests -v`.
4. Abra um pull request descrevendo o que mudou e por quê.
 
## Segurança e privacidade
 
- Use apenas em redes sob sua administração.
- Mensagens de bot do Telegram não têm criptografia de ponta a ponta, e o relatório lista MACs e IPs da sua rede.
- Nunca publique o arquivo `~/.config/netsentinel/.env`. Se o token vazar, revogue-o com `/revoke` no @BotFather.
- O painel web não tem senha: mantenha o padrão `127.0.0.1` fora de redes confiáveis.
 
## Licença
 
Distribuído sob a licença MIT.
 
