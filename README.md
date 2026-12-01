<p align="center">
  <img src="docs/assets/logo.svg" alt="MaxConnect" width="420">
</p>

<p align="center">
  Monitoramento da saúde do link de internet, detecção de tráfego suspeito e diagnóstico de infraestrutura,<br>
  em um painel geográfico web que roda na sua própria rede.
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-1B3150?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.110%2B-1B3150?logo=fastapi&logoColor=white">
  <img alt="Plataformas" src="https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20macOS-1B3150">
  <img alt="Testes" src="https://img.shields.io/badge/testes-29%20passando-45C9A0">
  <img alt="Sem dependências de CDN" src="https://img.shields.io/badge/frontend-offline--first-E5489C">
</p>

<p align="center">
  <img src="docs/screenshots/painel-geografico.png" alt="Painel geográfico do MaxConnect" width="100%">
</p>

> As imagens deste README usam **dados de demonstração**: provedora fictícia, endereços IP das faixas reservadas para documentação (RFC 5737/3849) e conexões simuladas.

---

## Sumário

- [Visão geral](#visão-geral)
- [Funcionalidades](#funcionalidades)
- [Arquitetura](#arquitetura)
- [Instalação](#instalação)
- [Configuração](#configuração)
- [API HTTP](#api-http)
- [Como a detecção funciona](#como-a-detecção-funciona)
- [Segurança e privacidade](#segurança-e-privacidade)
- [Testes](#testes)
- [Estrutura do projeto](#estrutura-do-projeto)
- [Limitações e roadmap](#limitações-e-roadmap)
- [Créditos de terceiros](#créditos-de-terceiros)
- [Autor](#autor)

## Visão geral

O MaxConnect é um agente de monitoramento em Python que roda de forma contínua em uma máquina da rede (estação de trabalho, servidor ou mini-PC). Ele mede a qualidade do link, observa as conexões da máquina, inventaria a rede local e publica tudo em um painel web autenticado.

O foco é responder rapidamente três perguntas:

1. **A internet está boa?** Latência, jitter, perda, DNS, velocidade frente ao contratado e disponibilidade.
2. **Onde está o problema?** Wi-Fi/rede local, provedor, DNS, bloqueio web ou interceptação TLS, com a ação recomendada em português claro.
3. **Há algo suspeito?** IPs maliciosos, beaconing de C2, varreduras, portas de backdoor, ARP spoofing, DNS adulterado, dispositivos desconhecidos.

## Funcionalidades

### Painel geográfico
- Mapa com a posição do usuário (aproximada pelo IP público ou precisa via Geolocation API do navegador, mediante autorização) e a **rota até o servidor de borda** (PoP) identificado pelo código IATA (ex.: `GIG`, `GRU`, `FOR`).
- Destinos das conexões ativas geolocalizados, com destaque para os sinalizados como maliciosos.
- **Ficha técnica do link**: provedora, organização, ASN, domínio, IP público, IPv6, DNS reverso, localização, fuso, protocolo HTTP/TLS, interface (cabo/Wi-Fi), IP local, gateway e MAC, rede, MTU, DNS do sistema e plano contratado.
- Contornos de países e estados embarcados (Natural Earth): o mapa funciona offline. Camada de ruas opcional (OpenStreetMap/CARTO).

<p align="center"><img src="docs/screenshots/visao-geral-indicadores.png" alt="Indicadores, histórico e alertas" width="100%"></p>

### Saúde do link
| Medição | Método |
|---|---|
| Latência, jitter, perda | ICMP via `ping` do sistema (saída em pt/en/es/de/fr), com fallback automático para handshake TCP quando o ICMP é bloqueado |
| Qualidade de voz/vídeo | MOS estimado pelo E-model (ITU-T G.107) simplificado |
| DNS | Consultas UDP cronometradas por servidor (sistema, 1.1.1.1, 8.8.8.8) via `dnspython` |
| Web | Tempo até o primeiro byte (DNS + TCP + TLS + resposta) e validação de certificado |
| Velocidade | Download e upload com fluxos paralelos contra `speed.cloudflare.com`, comparados ao plano |
| Disponibilidade | Registro de cada queda com início, fim, duração, escopo e causa |

**Causa raiz automática**: correlaciona gateway × destinos externos × DNS × HTTP × TLS para classificar o problema (rede local, provedor, DNS, bloqueio, interceptação) e sugerir a ação.

<p align="center"><img src="docs/screenshots/saude-do-link.png" alt="Saúde do link" width="100%"></p>

### Segurança e tráfego suspeito
- Conexões com IPs de **listas de ameaças** (FireHOL nível 1, abuse.ch Feodo Tracker, Emerging Threats) e lista local (`data/blocklist.txt`), com suporte a CIDR e IPv6.
- **Beaconing**: conexões periódicas com baixa variação de intervalo, padrão típico de malware falando com o servidor de comando (C2).
- **Varredura de portas** recebida e **varredura originada na máquina** (comportamento de worm).
- Portas de backdoor, mineração (Stratum), IRC de botnets, Tor e SMB/Telnet saindo para a internet.
- Excesso de conexões por processo e **picos anômalos de upload** (possível exfiltração).
- Serviços arriscados expostos (RDP, SMB, VNC, FTP, Telnet) e novas portas em escuta.
- **Integridade de DNS**: respostas adulteradas para nomes de IP fixo e sequestro de NXDOMAIN.
- **ARP spoofing**: mudança do MAC do gateway ou outro dispositivo usando o MAC do gateway.

### Rede local e infraestrutura
- Inventário da LAN por varredura ativa + tabela ARP, com fabricante (base OUI) e detecção de MAC aleatório.
- Alerta de dispositivo novo, marcação de confiável e apelidos.
- Verificação de hosts (servidores, impressoras, câmeras, NAS, sites, APIs): ping, portas TCP, status HTTP esperado e dias até o vencimento do certificado.

### Alertas e relatórios
- Deduplicação com janela de silêncio, reconhecimento e filtros por severidade/categoria.
- Notificação por **Discord, Telegram, e-mail (SMTP) ou webhook** genérico. Alertas gerados durante uma queda entram em **fila de reenvio**.
- **Relatório de qualidade** (24 h, 7, 30 ou 90 dias): disponibilidade, quedas, p95 de latência/jitter/perda, latência por hora do dia e conformidade da velocidade. Exportável em CSV e imprimível em PDF, útil como evidência para o provedor.

<p align="center">
  <img src="docs/screenshots/relatorio.png" alt="Relatório de qualidade" width="74%">
  &nbsp;
  <img src="docs/screenshots/celular.png" alt="Painel no celular" width="22%">
</p>

## Arquitetura

```mermaid
flowchart LR
    subgraph Agente["Agente MaxConnect (asyncio)"]
        P[probes<br>ping/TCP, DNS, HTTP, speedtest]
        T[traffic<br>interfaces e conexões]
        N[network<br>gateway, ARP, LAN, portas, TLS]
        G[geo<br>IP público, PoP, destinos]
        TI[threatintel<br>listas de ameaças]
        A[analysis<br>causa raiz, nota, EWMA]
        AL[alerts<br>dedupe, fila, canais]
        C((core<br>orquestração))
    end
    P --> C
    T --> C
    N --> C
    G --> C
    TI --> T
    C --> A
    A --> AL
    C <--> DB[(SQLite WAL)]
    C --> API[FastAPI<br>sessão + REST]
    API --> UI[Painel web<br>Leaflet, JS puro]
    AL --> CH[Discord / Telegram / E-mail / Webhook]
```

| Rotina | Intervalo padrão | Responsabilidade |
|---|---|---|
| `link` | 20 s | Sondas de latência, DNS e HTTP, causa raiz, quedas, limites e anomalias |
| `traffic` | 10 s | Vazão por interface, conexões, regras de segurança |
| `public` | 10 min | IP público, provedora, PoP e integridade de DNS |
| `geo` | 60 s | Geolocalização de destinos (com cache permanente) |
| `lan` | 10 min | Varredura da rede local, dispositivos novos, ARP spoofing |
| `infra` | 60 s | Hosts cadastrados, portas, HTTP e certificados |
| `speedtest` | 120 min | Teste de velocidade |
| `threat_intel` | 12 h | Atualização das listas de ameaças |
| `maintenance` | 60 s | Reenvio de notificações, persistência de baselines, retenção |

**Stack**: Python 3.10+, FastAPI, Uvicorn, httpx, dnspython, psutil, SQLite (WAL). Frontend em JavaScript puro, com Leaflet e fontes servidos localmente: nenhuma dependência de CDN.

## Instalação

### Windows
1. Instale o [Python 3.10+](https://www.python.org/downloads/) marcando *Add to PATH*.
2. Clone ou baixe o repositório.
3. Execute `iniciar_windows.bat`, de preferência **como Administrador** para enxergar as conexões de todos os processos.

### Linux / macOS
```bash
git clone https://github.com/davifreitax/maxconnect.git
cd maxconnect
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp config.example.yaml config.yaml
sudo .venv/bin/python run.py        # sudo = visibilidade completa das conexões
```

Serviço systemd: ajuste e copie `deploy/maxconnect.service` para `/etc/systemd/system/`, depois rode `sudo systemctl enable --now maxconnect`.

### Docker (Linux)
```bash
cp config.example.yaml config.yaml
docker compose up -d
```
O `docker-compose.yml` usa `network_mode: host` e `pid: host`, necessários para enxergar a rede e as conexões reais.

### Primeiro acesso
Abra `http://localhost:8650` e entre com o usuário `admin`. A senha inicial é gerada no primeiro start e gravada em `data/senha_inicial.txt`. Para definir a sua, use `server.admin_password` no `config.yaml` ou a variável de ambiente `MAXCONNECT_PASSWORD`.

Opções de linha de comando:
```
python run.py [--config caminho/config.yaml] [--host 0.0.0.0] [--port 8650] [--debug]
```

## Configuração

Todas as chaves têm valor padrão. Veja o exemplo completo em [`config.example.yaml`](config.example.yaml).

| Seção | Principais chaves | Descrição |
|---|---|---|
| `server` | `host`, `port`, `admin_user`, `admin_password`, `session_hours` | Endereço do painel e autenticação |
| `contract` | `isp_name`, `download_mbps`, `upload_mbps`, `min_avg_pct`, `min_instant_pct` | Plano contratado e metas de referência |
| `probes` | `interval_seconds`, `targets`, `dns_servers`, `dns_domains`, `http_urls`, `sustained_breaches` | Sondas de qualidade |
| `thresholds` | `latency_ms`, `jitter_ms`, `loss_pct`, `dns_ms`, `http_ms` | Limites para alertas |
| `speedtest` | `enabled`, `interval_minutes`, `streams`, `max_seconds` | Teste de velocidade (~50 MB por execução) |
| `traffic` | `suspicious_ports`, `risky_listen_ports`, `process_allowlist`, `ip_allowlist`, parâmetros de scan e beaconing | Regras de segurança |
| `lan` | `enabled`, `interval_minutes`, `active_sweep`, `subnet` | Descoberta de dispositivos |
| `infra.hosts` | `name`, `host`, `ports`, `url`, `expect_status`, `cert_warn_days` | Hosts monitorados |
| `threat_intel` | `enabled`, `update_hours`, `feeds`, `local_file` | Fontes de inteligência de ameaças |
| `anomaly` | `alpha`, `warmup`, `z_threshold` | Sensibilidade do detector de anomalias |
| `alerts` | `cooldown_minutes`, `min_severity_notify`, `discord_webhook`, `telegram`, `email`, `webhook_url` | Notificações |

Exemplo de host monitorado:
```yaml
infra:
  hosts:
    - name: Site institucional
      host: www.exemplo.com.br
      ports: [443]
      url: https://www.exemplo.com.br
      expect_status: 200
      cert_warn_days: 15
```

## API HTTP

Todas as rotas abaixo de `/api` (exceto `login` e `health`) exigem o cookie de sessão obtido em `POST /api/login`.

| Método | Rota | Descrição |
|---|---|---|
| `POST` | `/api/login` · `/api/logout` | Autenticação (cookie `httpOnly`, `SameSite=Strict`) |
| `GET` | `/api/health` | Verificação de vida (pública) |
| `GET` | `/api/overview` | Estado consolidado do link e resumo geral |
| `GET` | `/api/geo` · `POST /api/geo/refresh` | Dados do painel geográfico |
| `GET` | `/api/metrics?metric=&target=&hours=` | Séries temporais (`target=*` para todos os alvos) |
| `GET` | `/api/link` | Sondas, DNS, HTTP, integridade e testes de velocidade |
| `POST` | `/api/speedtest` | Executa um teste de velocidade agora |
| `GET` | `/api/traffic` | Interfaces, conexões, sinalizações e listas de ameaças |
| `POST` | `/api/threatintel/update` | Atualiza as listas de ameaças |
| `GET` | `/api/lan` · `POST /api/lan/scan` | Dispositivos da rede local |
| `POST` | `/api/devices/{mac}` | Marca como confiável e define apelido |
| `GET` | `/api/infra` | Status dos hosts monitorados |
| `GET` | `/api/alerts` · `POST /api/alerts/{id}/ack` · `POST /api/alerts/ack-all` | Alertas |
| `POST` | `/api/alerts/test` | Envia uma notificação de teste |
| `POST` | `/api/diag/{ping\|traceroute\|dns\|ports\|http\|ip\|auto}` | Ferramentas de diagnóstico |
| `GET` | `/api/report?days=` · `/api/report.csv?days=` | Relatório de qualidade |
| `GET` | `/api/baselines` | Estado do aprendizado de anomalias |

## Como a detecção funciona

**Anomalias adaptativas.** Cada métrica (latência, jitter, perda, DNS, HTTP, upload, download, número de conexões) mantém uma linha de base por média e variância móveis exponenciais (EWMA). Após o período de aquecimento, um valor é anômalo quando o desvio padronizado ultrapassa o limiar configurado *e* a diferença absoluta supera um mínimo por métrica, o que evita falsos positivos em métricas estáveis. Durante uma anomalia o aprendizado é desacelerado 4×, para que um ataque prolongado não seja absorvido como "normal". As baselines são persistidas e sobrevivem a reinícios.

**Beaconing.** Para cada par (processo, destino, porta), o agente registra os instantes de abertura de novas conexões e calcula o coeficiente de variação dos intervalos. Séries com intervalo médio ≥ 20 s, pelo menos 6 amostras e CV ≤ 0,12 são sinalizadas. Processos de uso comum podem ser excluídos por `process_allowlist`.

**Causa raiz.** Regras ordenadas sobre o estado das sondas: todos os destinos externos sem resposta, com ou sem o gateway, separa a rede local do provedor. Conectividade IP sem resolução de nomes aponta falha de DNS. Falha de certificado em sites confiáveis indica interceptação. Perda parcial até o gateway indica Wi-Fi ou cabo. Um gateway que não responde a ping enquanto a internet funciona é tratado como bloqueio de ICMP, e não como falha.

**Integridade de DNS.** Consulta nomes com endereços fixos conhecidos (`one.one.one.one`, `dns.google`) e um subdomínio aleatório inexistente. Respostas fora do esperado indicam adulteração ou sequestro de NXDOMAIN.

## Segurança e privacidade

- Painel ligado em `127.0.0.1` por padrão. Para expor na LAN, use `server.host: 0.0.0.0` com senha forte. Para acesso externo, coloque um proxy reverso com HTTPS.
- Senhas verificadas com PBKDF2-SHA256 (200 mil iterações) e comparação em tempo constante. Limite de 5 tentativas de login a cada 5 minutos por IP.
- Cabeçalhos `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options` e `Referrer-Policy`.
- Ferramentas de diagnóstico validam a entrada e executam comandos sem shell (lista de argumentos), o que impede injeção de comandos.
- Dados locais (`data/`) e o `config.yaml` estão no `.gitignore`.
- A localização precisa do navegador fica apenas no `localStorage` do navegador e nunca é enviada ao servidor.
- Serviços externos consultados: `cloudflare.com/cdn-cgi/trace` (IP público e PoP), `ipwho.is` (geolocalização, com cache), `speed.cloudflare.com` (velocidade) e as fontes de listas de ameaças configuradas.

## Testes

```bash
pip install pytest
python -m pytest -q
```

Os testes cobrem o parsing do `ping` (incluindo Windows em português), jitter e MOS, a classificação de causa raiz, a nota de saúde, o detector de anomalias e sua persistência, o beaconing, a correspondência de listas de ameaças, a detecção de ARP spoofing, a validação contra injeção, o cooldown de alertas e as regras de tráfego com conexões simuladas.

## Estrutura do projeto

```
maxconnect/
├── run.py                  # ponto de entrada (CLI)
├── config.example.yaml
├── requirements.txt
├── iniciar_windows.bat
├── Dockerfile · docker-compose.yml
├── deploy/maxconnect.service
├── docs/                   # logo e capturas de tela
├── tests/test_logic.py
└── maxconnect/
    ├── api.py              # FastAPI, autenticação, rotas
    ├── core.py             # orquestração das rotinas, quedas, relatórios
    ├── probes.py           # ping/TCP, MOS, DNS, HTTP/TLS, IP público, speedtest
    ├── traffic.py          # interfaces, conexões e regras de segurança
    ├── network.py          # gateway, ARP, LAN, OUI, portas, certificados
    ├── geo.py              # geolocalização, PoPs, interface de saída
    ├── analysis.py         # causa raiz, nota de saúde, EWMA, beaconing
    ├── threatintel.py      # listas de ameaças (IPv4/IPv6, CIDR)
    ├── alerts.py           # deduplicação, fila e canais de notificação
    ├── diagnostics.py      # ferramentas sob demanda e diagnóstico em camadas
    ├── db.py               # SQLite
    ├── config.py           # padrões + YAML + variáveis de ambiente
    ├── iata.json           # coordenadas de aeroportos (códigos de PoP)
    └── static/             # painel web, Leaflet, fontes e contornos geográficos
```

## Limitações e roadmap

O agente observa o tráfego **da máquina onde está instalado**, além do que é possível inferir da LAN (ARP e varredura). Ele complementa antivírus/EDR e firewall, mas não os substitui.

Próximos passos planejados:
- [ ] Coleta de NetFlow/sFlow e SNMP de roteadores e switches para visibilidade de toda a rede
- [ ] Integração com `eve.json` do Suricata/Zeek em porta espelhada
- [ ] Modo multiagente com painel central
- [ ] Detecção de CGNAT e do primeiro salto do provedor
- [ ] Usuários com perfis de acesso

## Créditos de terceiros

Detalhes em [`TERCEIROS.md`](TERCEIROS.md): Leaflet (BSD-2-Clause), topojson-client (ISC), Natural Earth (domínio público), OurAirports (domínio público), fontes Barlow (SIL OFL 1.1) e, na camada opcional de ruas, © OpenStreetMap e © CARTO.

## Autor

**Davi de Souza Freitas**
[GitHub](https://github.com/davifreitax) · [LinkedIn](https://www.linkedin.com/in/davifreitax)

© 2026 Davi de Souza Freitas. Todos os direitos reservados.
