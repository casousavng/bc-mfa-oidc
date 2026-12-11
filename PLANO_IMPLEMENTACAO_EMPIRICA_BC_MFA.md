# Plano de Implementação Empírica — BC-MFA (Dissertação & Publicação Top-Tier)

**Projeto:** *Blind Cognitive Multi-Factor Authentication Architecture for Untrusted Web and Mobile Endpoints under OpenID Connect*  
**Autor:** Carlos André Sousa (ISPGAYA — Mestrado em Cibersegurança e Auditoria de Sistemas Informáticos)  
**Objetivo:** Transformar o artigo de proposta/design ([main.pdf](./main.pdf)) num artigo científico empírico completo (pronto para conferências Q1 / *full research track*: IEEE S&P, ACM CCS, EuroS&P, Computers & Security), executando integralmente os protocolos definidos nas Secções IV, V, VI e VII.

---

## 1. Diagnóstico de Infraestrutura (Apple M1 Local + `oracle-vm`)

### 1.1 Máquina Local (Desenvolvimento, Red-Team & Análise Estatística)

| Recurso | Especificação Real | Implicação Prática |
| :--- | :--- | :--- |
| **CPU** | Apple M1 (8 cores ARM64) | Excelente para código, Playwright red-team, Evilginx Go ARM64 e análise estatística. |
| **RAM** | **8 GB** | Não precisa correr o stack pesado local; usar a `oracle-vm` para Keycloak/DB/ML e correr red-team sequencialmente no M1. |
| **Disco** | **27 GB livres** (228 GB SSD) | **Não instalar** Xcode iOS Simulator (~25 GB) nem Android Studio AVD (~15–20 GB). Testar mobile em telemóveis físicos reais via **PWA / Expo Go**. |
| **Ferramentas já instaladas** | `docker`, `colima`, `java`, `node`, `npm`, `python3`, `tectonic` | Pronto; adicionar apenas `playwright` e binário ARM64 do `evilginx` na fase red-team. |

### 1.2 Servidor Validado — `oracle-vm` (`VPS-ORACLE-ANDRE`, OCI `eu-madrid-1`)

Auditoria direta via SSH confirma ambiente pronto a **custo €0**:

| Parâmetro | Valor Real Auditado | Adequação ao Estudo |
| :--- | :--- | :--- |
| **Shape / CPU** | `VM.Standard.A1.Flex` — **4 vCPU ARM64 (`aarch64`)** | Ideal (todas as imagens Docker têm suporte oficial `linux/arm64`). |
| **RAM** | **23 GiB total / 21 GiB disponíveis** (só 2.4 GiB usados) | Sobra larga para Keycloak 26 + Postgres 16 + Redis + FastAPI ML. |
| **Disco** | **193 GB total / 168 GB livres** (13% uso) | Sobra larga para containers, logs e dataset pseudonimizado. |
| **Região OCI** | **`eu-madrid-1`** (União Europeia, RTT ~10–15 ms de Gaia/Porto) | **Conforme RGPD Art. 9 + IRB ISPGAYA** (sem transferência extra-UE). |
| **SO & Runtime** | Ubuntu 24.04.5 LTS, Docker 29.9.0, Compose v5.8.1 | Pronto para produção. |
| **Infra existente** | **Coolify 4.7.10 + Traefik v3.8 (`coolify-proxy`)**, **Gitea + Actions**, **Uptime Kuma** | TLS 1.3 automático (Let's Encrypt), CI/CD e monitorização 24/7 já ativos. |

### Regras Obrigatórias de Arquitetura e Isolamento
1. **Usar Coolify + Traefik v3.8 (não usar Caddy nem bind em `80`/`443`/`8080`):** `coolify-proxy` já escuta `80`, `443` e `8080`. Todo o stack BC-MFA entra como projeto **Docker Compose no Coolify**, exposto via labels Traefik com subdomínios HTTPS dedicados (ex.: `idp-bcmfa.<domínio>`, `app-bcmfa.<domínio>`).
2. **Imagens `linux/arm64` obrigatórias:** Keycloak 26 (`quay.io/keycloak/keycloak:26.x`), `postgres:16-alpine`, `redis:7-alpine`, Python 3.12 (`scikit-learn`/FastAPI) e Nginx/Vite SPA têm builds oficiais `arm64`.
3. **Isolamento RGPD estrito na `oracle-vm`:** Criar containers **PostgreSQL 16** e **Redis** exclusivos para o estudo BC-MFA numa rede Docker isolada — **nunca** partilhar `coolify-db`, Moodle, Gitea ou outras bases de dados ativas. No fim do D30, destruição limpa via `docker compose down -v`.
4. **Red-Team fora da `oracle-vm`:** **Nunca** instalar Evilginx 3.x na `oracle-vm` (conflito com Traefik e separação obrigatória de serviços produtivos Moodle/Gitea). Executar **Evilginx 3.x + harnesses Playwright exclusivamente no Apple M1 local** contra o ambiente de teste em `eu-madrid-1`, garantindo isolamento e latência de rede (RTT) real.
5. **Mobile em dispositivos físicos reais:** testar com **PWA HTTPS / Expo Go** em smartphones Android e iOS reais (0 GB de emuladores no M1 + telemetria capacitiva real `A_touch`, `P_touch`).

---

## 2. Arquitetura do Protótipo Experimental (3 Camadas — Sec. VII-B)

### 2.1 Camada Servidor — Keycloak 26 + Custom Authenticator SPI + Redis
- **Base:** Keycloak 26 (Java 21) com módulo `bc-mfa-authenticator-spi`.
- **Gestão de Segredos ($S_u$):**
  - Geração assistida pelo servidor com CSPRNG uniforme: $q_u \in \{Q_1, Q_2, Q_3, Q_4\}$ e 4 offsets distintos não-nulos em $\mathbb{Z}_4 \times \mathbb{Z}_4 \setminus \{(0,0)\}$ ($|\mathcal{C}_0| = 131{,}040$).
  - Encriptação envelope (AES-256-GCM com KEK via SoftHSM2 / KMS) porque $S_u$ tem de ser avaliado server-side.
- **Motor de Desafios ($M_t$):**
  - Síntese $O(N)$ de matriz $4 \times 4$ quadrante-balanceada ($|\Sigma|=36$, $|\Sigma_{sub}|=4$, $d=L=4$, $H_{\text{bal}}=34.19$ bits) + âncora pública $N_{ch} \in \Sigma_{sub}$ + `cid` único.
  - Estado volátil (<512 B) em Redis com `EX 15` (TTL estrito 15 s) e zero persistência em disco.
  - **Anti-enumeração:** gerar matriz decoy indistinguível e respostas de erro genéricas idênticas para `username` inexistente, mismatch DPoP ou orçamento $k_{\max}$ esgotado.
- **Protocolo OIDC / OAuth 2.0:**
  - RFC 7636 PKCE obrigatório (`S256`).
  - RFC 9449 DPoP: aceitar `dpop_jkt` em `/authorize` (Sec. 10), validar DPoP Proof JWS em `/token` e emitir Access Token com `cnf.jkt` + `exp`/`iat`.
  - Extensão BC-MFA IdP: validar assinatura $\text{Sig}_{k_{DPoP}}(\mathcal{B} \parallel \texttt{cid})$ sobre TLS 1.3 nos sub-pedidos interativos do desafio.
  - RFC 8176 `amr`:
    - Modo **Step-Up / Returning Enrolled BYOD** (sessão primária prévia ou `swk` persistente registada): `["mfa", "kba", "rba", "swk"]`.
    - Modo **Standalone First-Contact Kiosk** (sem fator primário nem `swk` prévia): `["kba", "rba", "swk"]` (**omitir `"mfa"`** conforme NIST SP 800-63B-4) + claim namespaced `"mode": "standalone-1fa"`.
- **Política $k_{\max}$, Retries e Recuperação:**
  - Perfis suportados: **$k_{\max} = 1$ (default alta segurança)** e **$k_{\max} = 2$ (limite superior conveniência com zero retry algébrico em $k=2$)**.
  - **Regra crítica de contagem:** todo par $(M_t, R_t)$ válido — **incluindo matrizes confirmatórias por score comportamental marginal** — incrementa obrigatoriamente $k$. Sob $k_{\max}=1$, score marginal escala direto para dispositivo confiável.
  - Falha algébrica isolada não incrementa $k$ (salvo em $k=2$, onde retry é bloqueado); falhas consecutivas acionam cooldown exponencial por `dpop_jkt` + sessão de rede (anti-DoS de conta).
  - Cue mnemónico semântico abstrato opcional se $\tau_{cog} > 6.0\text{ s}$ (sem revelar coordenadas nem quadrantes).
  - Recuperação sem SMS: dispositivo confiável, códigos criptográficos impressos *single-use*, ou eID.

### 2.2 Camada Cliente — Web SPA (TypeScript) & Mobile (Expo Go / PWA)
- **Web Agent:** Vite + TypeScript (~100–150 MB RAM em dev).
  - WebCrypto `SubtleCrypto` ECDSA P-256 (`extractable: false`):
    - Perfil BYOD: guardado em `IndexedDB` vinculado à origem legítima do IdP.
    - Perfil Kiosk: mantido apenas em memória / descartado no logout.
  - Renderização de $M_t$ em `<canvas>` ou `<svg>` não-interativo (zero `:hover`, zero `tabindex`/DOM focus por célula — mitigação de *mouse-gaze side-channel*).
  - Caixa de input isolada e espacialmente separada da grelha; instrução de onboarding para manter o cursor fora da matriz.
  - Observer passivo recolhendo $\mathcal{B}_{desktop} = \{\tau_{cog}, \vec{v}_p, \kappa_{path}, HT, FT\}$ (4 *hold times*, 3 *flight times*, hesitação cognitiva, curvatura e inflexões de velocidade).
- **Mobile Agent:** React Native (Expo Go) ou PWA instalado em dispositivos físicos reais (iOS/Android), recolhendo $\mathcal{B}_{mobile} = \{\tau_{cog}, A_{touch}, P_{touch}, HT, FT\}$.
- **Módulo de Estudo Integrado:** fluxos contrabalançados (quadrado latino) para BC-MFA, TOTP (RFC 6238) e WebAuthn Passkeys + formulários SUS e NASA-TLX integrados diretamente no fim de cada bloco.

### 2.3 Camada Analytics — FastAPI + Scikit-Learn
- Serviço Python leve (~80 MB RAM) expondo `POST /score` sobre vetor $\mathcal{B}$ (<15 features escalares).
- Modelos: **Isolation Forest** (deteção não-supervisionada de anomalias de automação/relay) + **Random Forest** (classificação supervisionada em dados de treino humanos vs. bots).
- Output: $\text{Score}(\mathcal{B}) \in [0, 1]$ com limiar $\theta_{bio}$ e banda marginal $[\theta_{bio}-\epsilon, \theta_{bio})$.

---

## 3. Pilar 1 — Benchmarks de Sistema e Overhead (Sec. VI-C)

Executar localmente no Apple M1 com $N = 1{,}000$ execuções por operação e reportar média, DP, mediana (p50), p95 e p99:

| Métrica | Meta Analítica (Sec. VI-C) | Como Medir |
| :--- | :--- | :--- |
| Tamanho payload desafio ($M_t, N_{ch}, \texttt{cid}$) | `< 2 KB` | Inspeção HTTP/JSON + SVG serializado |
| Síntese $M_t$ + avaliação toroidal $O(N)$ | `< 1 ms` | Microbenchmark Java JMH no SPI |
| Estado volátil por cerimónia (Redis) | `< 512 B` | `MEMORY USAGE <key>` no Redis |
| Assinatura DPoP WebCrypto ECDSA P-256 | `< 5 ms` | `performance.now()` em Chrome/Safari/Firefox + mobile |
| Inferência ML (`IsolationForest` / `RF`) | `< 5 ms` | Benchmark `time.perf_counter_ns()` FastAPI |
| Throughput IdP (req/s) | Relatar real | `k6` ou `locust` local (10–100 VUs) |

---

## 4. Pilar 2 — Emulação Red-Team e Ablation (Sec. VII-D)

Executar **sequencialmente** no Apple M1 (1 harness ativo de cada vez):

### 4.1 Harness 1 — Evilginx 3.x Reverse Proxy (Apple M1 Local $\to$ `oracle-vm`)
- **Setup:** correr binário Go nativo ARM64 do Evilginx 3.x (~30 MB RAM) **no Apple M1 local** (nunca na `oracle-vm`, evitando conflitos com Traefik e protegendo serviços ativos Moodle/Gitea) apontado a um subdomínio de laboratório dedicado na `oracle-vm` (`idp-lab-bcmfa.<domínio>`), com `mkcert` / hosts locais para o domínio spoofing (`evil-proxy.local.test`). Benefício científico: inclui latência de rede real Gaia $\leftrightarrow$ `eu-madrid-1`.
- **4 Cenários Empíricos a Medir (taxa de sucesso / bloqueio e latência):**
  1. **Automated Relay Bot:** proxy captura $M_t$ e envia a script solver $\to$ validar rejeição por $\tau_{cog} \approx 0$ / cadência sintética.
  2. **Remote Human Solver Farm:** proxy encaminha $M_t$ para operador remoto com atraso de rede simulado $\to$ validar rejeição por TTL 15 s ou anomalia de hesitação.
  3. **Active Proxy em Returning Enrolled BYOD:** browser já tem `swk` persistente em `IndexedDB` sob `idp.local.test`; acesso via `evil-proxy.local.test` falha por SOP + mismatch `dpop_jkt`/`htu` $\to$ validar 100% bloqueio.
  4. **Active Proxy em Ephemeral First-Contact Kiosk (Boundary):** confirmar empiricamente que proxy reescrevendo JS consegue gerar par DPoP próprio (documentar o limite honesto previsto na Sec. V-D.3).

### 4.2 Harness 2 — Simulador de Infostealer User-Space (Modelando RedLine / Lumma)
- **Nota ética/segurança:** **não** executar binários reais de RedLine/Lumma; construir agente controlado em Python/Playwright que captura exatamente os vetores MITRE ATT&CK `T1056.001` (keystrokes) e `T1113` (screenshots/frames do `<canvas>` + OCR/extração visual).
- **Modo A — Ablation ($k_{\max}$ desativado, 100 sessões consecutivas):**
  - Medir encolhimento empírico de $|\mathcal{C}_k|$, recuperação exata $\Pr(|\mathcal{C}_k|=1)$ e taxas de forja MAP `Forge_1` / `Forge_2` contra as previsões da Tabela III (`seed=2026`/`2027`).
- **Modo B — Production Enforcement ($k_{\max} \in \{1, 2\}$ ativo):**
  - Confirmar bloqueio determinístico (100%) após atingir o teto e validar que matrizes confirmatórias consomem orçamento $k$.
  - Verificar que roubo de Access Token/Auth Code fora do host falha validação DPoP (`cnf.jkt`) + PKCE.

### 4.3 Harness 3 — Behavioral Evasion Harness (2 Tiers Playwright)
- **Tier 1 — Bots Naive:** preenchimento instantâneo ($\tau_{cog} \approx 0$) ou intervalos uniformes fixos.
- **Tier 2 — Bots Adaptativos:** injeção de atrasos log-normais ($\tau_{cog} \sim \text{LogNormal}$ ajustado à distribuição humana) + trajetórias de rato interpoladas por curvas Bézier + jitter de keystroke.
- **Outputs obrigatórios para $H_3$ ($\text{FAR}_{bot/relay} \le 1.5\%$, $\text{FRR}_{human} \le 4.0\%$):**
  - Curvas ROC/AUC, matrizes de confusão e FAR/FRR reportados **separadamente** para Tier 1 (naive), Tier 2 (adaptativo) e Relay humano.

---

## 5. Pilar 3 — Estudo Humano Longitudinal $N = 64$ (Sec. VII-C & VII-E)

### 5.1 Ética, IRB e RGPD (Iniciar na Semana 1)
- Submeter protocolo à **Comissão de Ética (IRB) do ISPGAYA** antes de qualquer recrutamento.
- Implementar conformidade **RGPD Art. 9** (dados biométricos comportamentais):
  - Termo de consentimento informado explícito e direito de desistência (*opt-out*) a qualquer momento com eliminação total.
  - Pseudonimização estrita (IDs aleatórios `P001`–`P075`, tabela de ligação destruída no fim).
  - Retenção apenas de features cinéticas agregadas e efémeras; zero gravação de ecrã/câmara dos participantes; encriptação em repouso.

### 5.2 Amostragem, Poder Estatístico e Recrutamento
- **Alvo efetivo:** $N = 64$ participantes completos (**recrutar ~75** para acomodar até 15% de atrição).
- **Estratificação:** 50% técnicos (IT/engenharia/cibersegurança) + 50% não-técnicos (outras áreas/público geral).
- **Power analysis (reprodutível G*Power):** ANOVA de medidas repetidas, 4 momentos, tamanho de efeito médio $f = 0.25$, $\alpha = 0.05$, correlação entre medidas repetidas $r = 0.50$, correção de esfericidade $\epsilon = 0.75$ $\Rightarrow$ poder estatístico $1 - \beta > 0.90$ mesmo após 15% de atrição ($N_{\text{eff}} \approx 54$).

### 5.3 Protocolo Longitudinal (4 Marcos + Baselines)
Desenho *within-subjects* contrabalançado por **quadrado latino** comparando 3 métodos: **BC-MFA**, **TOTP (RFC 6238)** e **WebAuthn Passkeys**:
1. **Marco 1 — D0 (Onboarding em Dispositivo Confiável):** tutorial interativo visual, geração assistida de $S_u$, escolha de cue mnemónico semântico, treino guiado (ex.: 3 tentativas práticas).
2. **Marco 2 — D0 (Verificação Pós-Treino Imediata):** blocos contrabalançados BC-MFA / TOTP / WebAuthn + SUS + NASA-TLX.
3. **Marco 3 — D7 (Recall 7 Dias + Teste de Rotação $k_{\max}$):** medição de retenção após 7 dias + **re-enrollment obrigatório de novo segredo $S'_u$** para quantificar empiricamente **interferência proativa de memória** (erros, latência e confusão entre $S_u$ e $S'_u$).
4. **Marco 4 — D30 (Retenção 30 Dias):** verificação de longo prazo + SUS/NASA-TLX finais + questionário de perceção de segurança e propensão a anotar o segredo.

### 5.4 Hipóteses, Métricas e Análise Estatística (Python/R no M1)
- **$H_1$:** $\mu_{T_{total}} \le 5.0\text{ s}$, $\sigma_T \le 1.25\text{ s}$ em participantes treinados (reportar separadamente **novatos vs. treinados** e **técnicos vs. não-técnicos**, mais taxa de timeout >15 s).
- **$H_2$:** $\text{SUS} \ge 75.0$, $\text{NASA-TLX}_{mental} \le 40.0$ + quantificação de interferência pós-rotação no D7/D30.
- **$H_3$:** $\text{FAR}_{bot/relay} \le 1.5\%$, $\text{FRR}_{human} \le 4.0\%$ avaliados por validação cruzada *leave-one-subject-out* e *cross-device*.
- **Testes estatísticos:**
  - Repeated-measures ANOVA com correção de esfericidade **Greenhouse-Geisser** (`pingouin.rm_anova`).
  - **Modelos Lineares Mistos** (`statsmodels.MixedLM`) modelando heterogeneidade de periféricos (teclado, DPI do rato, browser throttling, desktop vs. mobile) como covariáveis de efeito aleatório (validade de conclusão — Sec. VII-E).
  - Testes post-hoc com correção de Bonferroni/Holm e intervalos de confiança 95%.

---

## 6. Infraestrutura de Alojamento HTTPS (30 Dias na `oracle-vm`)

Deploy direto na `oracle-vm` já auditada (`VM.Standard.A1.Flex`, `eu-madrid-1`, 21 GiB RAM livres, 168 GB disco livres):
- **Orquestração & TLS 1.3:** projeto **Docker Compose gerido pelo Coolify 4.7.10** atrás do proxy existente **`coolify-proxy` (Traefik v3.8)** com certificados automáticos Let's Encrypt (portas `80`/`443` já abertas e ativas).
- **Subdomínios (DNS `A record` para o IP da `oracle-vm`):**
  - `idp-bcmfa.<domínio>` $\to$ Keycloak 26 + Custom Authenticator SPI (`-Xms512m -Xmx1024m`).
  - `app-bcmfa.<domínio>` $\to$ SPA TypeScript/PWA (estudo + baselines TOTP/WebAuthn + SUS/NASA-TLX).
  - Serviços internos sem exposição pública (rede Docker isolada `bcmfa-net`): `bcmfa-postgres` (`postgres:16-alpine`), `bcmfa-redis` (`redis:7-alpine`, `save ""`, `appendonly no`) e `bcmfa-analytics` (FastAPI + `scikit-learn`).
- **CI/CD & Monitorização:** build automático do SPI e SPA via **Gitea + `gitea-act-runner`** já presentes na VPS; monitorização de disponibilidade durante os 30 dias via **Uptime Kuma** já ativo.
- **Segurança & RGPD Art. 9:** dados alojados integralmente na UE (`eu-madrid-1`); zero partilha de bases de dados com outros serviços da VPS; exportação encriptada (`age`/`gpg`) no final do D30 seguida de eliminação definitiva dos volumes (`docker compose down -v`).

---

## 7. Estrutura de Repositório Recomendada

Criar repositório no **Gitea** (`bc-mfa-testbed/`, ligado ao Coolify na `oracle-vm`) para manter o repositório LaTeX limpo:

```text
bc-mfa-testbed/
├── docker-compose.coolify.yml      # Stack ARM64 isolado para Coolify/Traefik na oracle-vm
├── keycloak-spi/                   # Custom Authenticator SPI Java 21 (Keycloak 26)
│   ├── src/main/java/.../          # MatrixGenerator, ToroidalVerifier, DPoPValidator, KMaxPolicy
│   └── pom.xml
├── web-client/                     # SPA/PWA TypeScript (Vite + WebCrypto DPoP + Canvas/SVG + Observer)
├── mobile-client/                  # Expo Go (React Native) ou PWA mobile-first (testado em telemóveis reais)
├── analytics-service/              # FastAPI + scikit-learn (IsolationForest / RandomForest, ARM64)
├── redteam/                        # Corre exclusivamente no Apple M1 contra lab na oracle-vm
│   ├── infostealer_sim.py          # Harness Playwright T1056.001 + T1113 (ablation + enforcement)
│   ├── behavioral_evasion.py       # Tier 1 (naive) + Tier 2 (LogNormal + Bézier)
│   └── evilginx_phishlet/          # Phishlet local + scripts mkcert para 4 cenários Sec. V-D
├── benchmarks/                     # Scripts JMH, k6/locust e medição payload/WebCrypto
├── analysis/                       # Scripts Python (pingouin ANOVA, MixedLM, ROC/AUC, PGFPlots)
└── docs/
    ├── irb_protocol_ispgaya.md     # Protocolo ética + consentimento RGPD Art. 9 (região eu-madrid-1)
    └── participant_instructions.md # Guião D0 / D7 / D30
```

---

## 8. Cronograma Integrado e Orçamento

| Fase | Duração | Onde Corre | Entregável |
| :--- | :--- | :--- | :--- |
| **1. IRB / RGPD ISPGAYA** | Semanas 1–4 (paralelo) | Institucional | Aprovação ética + consentimento Art. 9 (hosting UE `eu-madrid-1`) |
| **2. Protótipo (KC26 SPI + SPA + ML + Mobile)** | Semanas 1–3 | `oracle-vm` (Coolify) + M1 | Protótipo funcional HTTPS + benchmarks Sec. VI-C |
| **3. Red-Team + Ablation (3 Harnesses)** | Semana 4 | M1 local $\to$ `oracle-vm` lab | Validação empírica Tabela III, Evilginx e bots Tier 1/2 |
| **4. Piloto Interno ($N = 6$–$8$)** | Semana 5 | `oracle-vm` HTTPS | Calibração de UX, tutorial, $\theta_{bio}$ e tempos reais |
| **5. Estudo Longitudinal ($N = 64$, D0/D7/D30)** | Semanas 6–10 | `oracle-vm` HTTPS (24/7 + Uptime Kuma) | Dataset pseudonimizado completo (desktop + mobile) |
| **6. Análise Estatística & Escrita Final** | Semana 11 | Apple M1 local | Nova Sec. VII (*Empirical Evaluation & Results*) + submissão |

**Custo total estimado:** **€0** (infraestrutura `oracle-vm` + Coolify + Gitea + Let's Encrypt já disponíveis; custo eventual apenas se precisar registar domínio novo, ~€0 se usar subdomínio de domínio já existente).

---

## 9. Checklist de Transformação para Artigo "Top-Tier Ready"

Quando os 3 pilares concluírem, atualizar [main.pdf](./main.pdf) da seguinte forma:
- [ ] Substituir Sec. VII (*Experimental Design Plan*) por **Sec. VII — Implementation & Empirical Evaluation**.
- [ ] Reportar benchmarks reais (média/p50/p95/p99) substituindo as estimativas da Sec. VI-C.
- [ ] Adicionar tabela/gráfico de **ablation empírica vs. Monte Carlo** (Tabela III vs. 100 sessões reais do simulador infostealer).
- [ ] Reportar resultados dos 4 cenários **Evilginx 3.x** (confirmando bloqueio BYOD pinning e limite first-contact).
- [ ] Reportar **ROC/AUC e FAR/FRR** do detetor comportamental contra bots **Tier 1 (naive)**, **Tier 2 (adaptativos)** e **relay**.
- [ ] Reportar **ANOVA Greenhouse-Geisser + MixedLM** ($N=64$: latência novatos vs. treinados, técnicos vs. não-técnicos, SUS, NASA-TLX, FRR, retenção D7/D30 e efeito da rotação $k_{\max}$), comparando BC-MFA vs. TOTP vs. WebAuthn.
- [ ] Atualizar Abstract e Conclusão com os valores empíricos finais e publicar artefacto completo (código + dataset anonimizado + scripts de análise) em repositório Zenodo/GitHub com DOI.
