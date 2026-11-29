# Guia de estudo para a defesa — CVM

Ordenado por probabilidade de ser perguntado × custo de falhar. O **Bloco 1** e o
**Bloco 3** são os que se sabem de cor; os restantes basta saber explicar.

Convenção: § refere secções de `AlbertoFilipe_diss.pdf`.

---

## Bloco 1 — CCSS (§2.4, Apêndice A)

O coração da tese. Se houver uma coisa a saber sem hesitar, é esta.

### O que é

NISTIR 7502, do NIST. Sistema normalizado para **quantificar a gravidade de
vulnerabilidades de configuração**. Construído sobre os princípios do **CVSS v2**
— mesma estrutura de métricas, mesmas equações. É o **único** padrão escrito
especificamente para configuração.

### Os três grupos de métricas

| Grupo | O que capta | Usado na tese? |
|---|---|---|
| **Base** | características intrínsecas da fraqueza | ✓ |
| **Temporal** | factores que mudam no tempo | ✓ |
| **Environmental** | valor do activo, prevalência na organização | ✗ |

Porque se exclui o Environmental: depende de informação específica do
*deployment* que não se consegue derivar de um benchmark nem representar num
ficheiro de configuração.

### As seis submétricas Base

**Explorabilidade** — quão fácil é explorar:
- **AV**, *Access Vector* — proximidade necessária. Local 0,395 · Adjacent 0,646 · Network 1,000
- **AC**, *Access Complexity* — condições necessárias. High 0,350 · Medium 0,610 · Low 0,710
- **Au**, *Authentication* — nº de eventos de autenticação exigidos. Multiple 0,450 · Single 0,560 · None 0,704

**Impacto** — consequências da exploração:
- **C**, **I**, **A** — Confidencialidade, Integridade, Disponibilidade.
  None 0,000 · Partial 0,275 · Complete 0,660

> Mnemónica dos coeficientes: **quanto mais fácil, maior o número.** AV sobe com a
> distância alcançável; AC sobe quando a complexidade *desce*; Au sobe quando a
> autenticação *desaparece*.

### As duas métricas que a norma define mas a tese não usa

- **EM**, *Exploitability Method* — só serve de **orientação** ao atribuir as métricas de explorabilidade. Não entra na Base Score.
- **PL**, *Privilege Level* — usada **exclusivamente** no grupo Environmental.

Nenhuma é inferida pela metodologia. Sabe isto: é a resposta a «porque é que só
tem seis submétricas se a norma define oito?»

### As equações (§2.4.2)

```
Impact        = 10,41 × [1 − (1−C)(1−I)(1−A)]
Exploitability = 20 × AV × Au × AC

BaseScore = round( (0,6·Impact + 0,4·Exploitability − 1,5) × f(Impact), 1 )

              ⎧ 0      se Impact = 0
f(Impact) =   ⎨
              ⎩ 1,176  se Impact > 0
```

**Para que serve o f(Impact):** garante que uma fraqueza sem impacto de
segurança recebe sempre 0,0, **independentemente da explorabilidade**. É a
pergunta-armadilha mais limpa da tese — sabe-a.

Temporal — **só mexe na componente de explorabilidade**:

```
ExploitabilityT = min(10, Exploitability × GEL × GRL)
Temporal        = round( (0,6·Impact + 0,4·ExploitabilityT − 1,5) × f(Impact), 1 )
```

**Porquê:** as métricas temporais afectam a *probabilidade* de exploração bem
sucedida; as *consequências* (Impact) não mudam porque o panorama de ameaças
mudou. Esta é a racionalidade da norma, não uma escolha tua.

### As duas métricas temporais

- **GEL**, *General Exploit Level* — com que frequência a fraqueza é explorada na prática.
  None 0,60 · Low 0,80 · Medium 1,00 · High 1,20 · Not Defined 1,00
- **GRL**, *General Remediation Level* — disponibilidade de mitigações alternativas que reduzem o risco **sem corrigir a configuração**.
  None 1,00 · Low 0,80 · Medium 0,60 · High 0,40 · Not Defined 1,00

Note-se o **sentido inverso do GRL**: mais remediação disponível → coeficiente
mais baixo → pontuação mais baixa. E o **GEL High = 1,20 é um amplificador** —
logo a temporal **pode exceder a base**.

### As bandas de severidade

A NISTIR 7502 define a escala contínua 0,0–10,0 mas **não prescreve bandas
qualitativas**. A tese adopta as cinco bandas do FIRST para CVSS v3.x.

| CCSS | Banda | DISA |
|---|---|---|
| 0,0 | None | — |
| 0,1–3,9 | Low | CAT III |
| 4,0–6,9 | Medium | CAT II |
| 7,0–8,9 | High | CAT I |
| 9,0–10,0 | Critical | CAT I |

Este mapeamento é **tua decisão metodológica**, declarada antes da avaliação, e
é o que torna a QI1 possível. É também uma ameaça à validade de construção que
tu próprio declaras (§6.7): mapeamentos alternativos mudariam o resultado.

### Porque é que o CCSS quase não é usado (§2.4.3)

A limitação **não está no modelo de pontuação**, está na **aquisição de
conhecimento**:

- O CVSS tem o **NVD** a publicar vectores; para CCSS **não existe repositório público**.
- Atribuir métricas exige um analista interpretar cada recomendação à mão.
- O NIST reconheceu que a utilidade dependia de publicar e manter esses vectores — nunca surgiu o ecossistema.
- **Última revisão: 2010.**

| | CVSS | CCSS |
|---|---|---|
| Modelo de pontuação normalizado | ✓ | ✓ |
| Repositório público de pontuações | ✓ NVD | ✗ |
| Atribuição automática de vectores | ✓ | ✗ |
| Ecossistema de ferramentas | ✓ | Limitado |
| Manutenção | revisões contínuas | 2010 |

**Esta tabela é o teu argumento de existência.** O problema que resolves é
exactamente a célula «atribuição automática de vectores».

### Porquê CCSS e não CVSS v4

Razão **metodológica, não técnica**: o CCSS é o único sistema normalizado
escrito para configuração, e por isso permite confrontar as pontuações com
juízo pericial externo — que é o que a QI1 faz. O CVSS v4 obrigaria a inventar a
semântica de cada submétrica para o domínio da configuração, sem referência
normativa e portanto sem validação externa possível.

---

## Bloco 2 — O ecossistema de normas (§2.2, §2.3)

### SCAP

*Security Content Automation Protocol*, NIST. **Não define recomendações de
segurança** — define um quadro comum para as **representar e trocar** entre
ferramentas. Componentes, por função:

| Componente | Função |
|---|---|
| **XCCDF** | checklists de segurança (o formato das STIG) |
| **OVAL** | procedimentos técnicos de verificação |
| **CPE** | identificação de plataforma — é a chave que liga versão a CVE |
| **CCE** | identificadores de *settings* de configuração |
| **CVE** / **CVSS** | identificação e severidade de vulnerabilidades de software |
| **CCSS** | severidade de vulnerabilidades de configuração |

### CIS Benchmarks vs DISA STIG

| | CIS | STIG |
|---|---|---|
| Produtor | Center for Internet Security, por consenso | DISA, para o DoD norte-americano |
| Formato | **PDF legível por humanos** | **XCCDF** (XML) |
| Severidade pericial | ✗ | ✓ **CAT I / II / III** |
| Perfis | Level 1 / Level 2 | — |
| Custo de ingestão | interpretação semântica de linguagem natural | travessia de documento estruturado |

Anatomia de uma recomendação CIS: recomendação · *rationale* · procedimento de
auditoria · remediação · valor por omissão · aplicabilidade de perfil.

**Duas características do CIS que determinam o âmbito da tese:**
1. PDF, não especificação legível por máquina → exige interpretação semântica (é daqui que vem o LLM).
2. **Não toda a recomendação é avaliável só a partir de ficheiros** — algumas dependem de permissões, serviços ou procedimentos operacionais. É isto que define a fronteira «configuração declarada vs estado de execução».

### CCE

*Common Configuration Enumeration*. MITRE, mantido pelo NIST. Identificadores
**persistentes e únicos** para *settings* de configuração. **Não prescreve
configurações seguras** — dá um vocabulário comum que permite reconhecer como o
mesmo conceito um *setting* descrito de formas diferentes por benchmarks
diferentes.

Porque é que isto importa para ti: o CCE separa **identificação** de
**avaliação** — o benchmark define o recomendado, XCCDF/OVAL dizem como se
verifica, CCSS quantifica a gravidade. **Esta separação modular é o alicerce da
tua metodologia.** E é o CCE que serve de chave de junção na QI1: é por ele que
ligas uma regra tua ao juízo DISA.

---

## Bloco 3 — Os mecanismos que são teus (§4)

Nada disto está em norma alguma. É aqui que o júri vai cavar, porque é aqui que
há decisões tuas a defender.

### 3.1 A arquitectura em duas fases (§4.2)

Separa **aquisição de conhecimento** de **avaliação de configuração**.

- **Construção:** interpreta benchmarks, extrai e valida, atribui CCSS, integra *threat intel*, consolida. Pode usar LLM — tudo o que gera é validado antes de entrar. Corre **uma vez por tecnologia**.
- **Avaliação:** consome a base **congelada** + configuração + perfil de ambiente. **Sem inferência de modelo, sem rede.** Aritmética determinista.

A fronteira é unidirecional: **nenhum resultado intermédio de extracção, saída
de modelo ou fonte externa a atravessa.** Da perspectiva da avaliação, a base é
imutável, identificada por **digest SHA-256**.

Como satisfaz os requisitos:

| Req. | Decisões que o sustentam |
|---|---|
| R1 Reprodutibilidade | duas fases; base congelada; avaliação determinista |
| R2 Avaliação funcional | pontuação CCSS; cadeias; relato de lacunas de cobertura |
| R3 Extensibilidade | motor agnóstico; modelo uniforme; *parsers* por tecnologia |
| R4 Auditabilidade | proveniência das regras; vectores CCSS completos; manifesto |

### 3.2 Quatro submétricas intrínsecas, duas contextuais (§4.3.4, §4.4.3)

A decisão mais subtil da tese, e a que mais justifica respeito técnico.

- **C, I, A, AC** são **intrínsecas** à fraqueza → fixadas na construção, guardadas na regra.
- **AV, Au** dependem das condições de *deployment*, não da recomendação → fixá-las na construção **encravaria uma suposição de ambiente dentro de conhecimento que é intrínseco**. Guardam-se os valores derivados do benchmark e **resolvem-se contra o perfil de ambiente declarado**, em tempo de avaliação.

Como se resolvem, com **semântica de pior caso**:
- **AV** — serviços ligados a interfaces que não a *loopback* são tratados como acessíveis em rede; só-*loopback* como acesso local.
- **Au** — pelo contexto declarado: exige autenticação prévia vs directamente alcançável.
- **IaC** — não se observa o *deployment*, logo assume-se conservadoramente **acessível em rede sem autenticação prévia**, salvo prova mais forte no perfil.

Perfis de ambiente (§4.4.1):

| Perfil | Suposição de exposição |
|---|---|
| Production | alcançável de redes não confiáveis |
| Internal | alcançável só da rede da organização |
| Development | não exposto além da máquina do desenvolvedor |

**Frase a decorar:** o perfil afecta **só os *inputs* do modelo de pontuação**,
nunca a lógica de avaliação nem o conjunto de achados. E fica registado no
relatório.

As seis submétricas atribuem-se **independentemente umas das outras**, não como
um juízo único de gravidade. Isso impede a atribuição de colapsar num palpite de
severidade, obriga cada dimensão a justificar-se no seu próprio vocabulário — e
portanto a ser validada nele — e deixa todo o cálculo subsequente como
aritmética determinista.

### 3.3 Agregação por pior caso (§4.4.4)

A pontuação global é o **máximo** das temporais individuais. Não a soma, não a média.

Quatro razões, por ordem de força:
1. **Semântica** — uma configuração é tão insegura quanto a sua pior fraqueza.
2. **A média mascara** — muitos achados de baixa gravidade esconderiam um crítico. **A soma inflaciona** para fora da escala em que o CCSS individual está definido.
3. **Estabilidade** — acrescentar regras de baixa gravidade não altera a avaliação de uma configuração cujo pior achado não mudou. Sustenta comparabilidade entre versões da base.
4. **Atribuibilidade** — toda a pontuação global corresponde a **um achado**, que corresponde a **uma directiva num local concreto** com a sua remediação. Quem pergunta «porque é que recebi este número?» é dirigido a uma alteração concreta, não a uma combinação ponderada.

A razão 4 é a que determina o tratamento das cadeias — ver a seguir.

### 3.4 Cadeias de ataque (§4.4.5)

**Porque existem:** o CCSS avalia fraquezas isoladamente e **não consegue
expressar interacções**. Isso é adequado para gravidade intrínseca, mas não capta
o caso em que várias fraquezas pontuadas independentemente criam uma
oportunidade que nenhuma permitiria sozinha. (É o Capital One.)

**O que não são:** não é reconstrução de grafos de ataque — isso exigiria
topologia de rede, relações de confiança e informação de execução. Raciocina-se
só sobre **combinações documentadas de directivas** cuja presença simultânea
aumenta a capacidade do atacante. Inspiração declarada: árvores de ataque,
grafos de ataque, MITRE ATT&CK.

**Onde vivem:** declaradas **explicitamente na base de conhecimento**, não
derivadas dos ficheiros em tempo de avaliação. Cada uma especifica: directivas
constituintes · cenário de ataque · factor de amplificação φ · justificação
textual.

**Condição de disparo** — as duas partes:
1. **todas** as directivas constituintes presentes na configuração avaliada, **e**
2. **pelo menos uma** corresponde a um achado confirmado.

**Pontuação:**
```
Chain = min( 10,0 ,  max  Temporal_d  × φ )
                   d ∈ chain
```
Multiplicação porque a interacção aumenta a **eficácia** de explorar uma fraqueza
existente sem alterar a gravidade intrínseca. Os achados constituintes **mantêm
as pontuações originais**.

**φ ∈ [1,2 ; 1,8]**, calibrado por perito, com justificação textual guardada.
- **Limite inferior 1,2** — garante que toda a interacção confirmada produz um aumento mensurável sobre o pior constituinte.
- **Limite superior 1,8** — garante que a interacção continua a ser uma *amplificação* e não o contribuinte dominante, preservando a interpretabilidade do CCSS e evitando saturação sistemática da escala.

**Declara o estatuto disto sem esperar que te perguntem:** o intervalo **não** é
derivado da NISTIR 7502 **nem** ajustado a dados de incidentes. É uma heurística
pericial cuja validação empírica é trabalho futuro. As garantias são
**estruturais, não estatísticas**: as cadeias nunca disparam sem co-ocorrência
verificada, nunca alteram os achados CCSS de origem, nunca saem da escala da
norma, e expõem sempre a justificação do seu factor.

**E as cadeias NÃO entram na pontuação global.** Porquê:
- a gravidade de uma cadeia **não é atribuível a uma única directiva** (ver §3.3, razão 4);
- incorporá-las deixaria os efeitos de interacção **dominar** a avaliação, **saturando a escala** à medida que várias cadeias acumulam, e **obscurecendo que directiva corrigir**;
- **a implementação de referência avaliou inicialmente essa abordagem e observou exactamente este comportamento.** Não é uma hipótese — é um resultado experimental teu. Diz isto se te pressionarem.

Saem portanto **dois *outputs* independentes**: a pontuação global, que exprime
a gravidade de fraquezas individuais; e o conjunto de cadeias disparadas, que
exprime a capacidade adicional criada pela sua interacção. Quem discorde de uma
calibração pode inspeccionar a justificação ou ignorar a análise de cadeias por
completo, **preservando a avaliação CCSS controlo a controlo**.

Exemplo numérico a ter na ponta da língua (Kubernetes): `privileged=true`
(temporal 7,7) + `hostNetwork=true` (6,4) presentes, `readOnlyRootFilesystem=true`
conforme e portanto sem achado. A cadeia dispara, amplifica-se **7,7** (o pior
constituinte) por φ, com tecto em 10,0. Os achados originais ficam intactos.

### 3.5 Integração de *threat intelligence* (§4.3.5)

**Princípio:** uma fraqueza de configuração **não se torna intrinsecamente mais
grave** por afectar uma versão vulnerável. Evidência de exploração aumenta a
**probabilidade** de abuso bem sucedido. Logo só pode mexer no **GEL** — a base
permanece o juízo do CCSS sobre a configuração em si. *Amplifica, não substitui.*

**Caminho principal:** versão do serviço → nome **CPE** → CVE no **NVD** → cada
CVE aplicável confrontado com o catálogo **KEV** da CISA.

**O problema estrutural, que declaras:** uma má configuração não é um defeito de
código, logo **a maioria dos incidentes de má configuração não corresponde a CVE
algum** e o enriquecimento por versão cai num valor por omissão não informativo.

**O segundo sinal, deliberadamente mais fraco:** mapeamento curado de uma
fraqueza para uma técnica **MITRE ATT&CK** documentada — a mesma taxonomia de que
a análise de cadeias se serve. Exemplo a saber: `ServerTokens Full` → **T1592.002**,
*Gather Victim Host Information: Software*, porque um cabeçalho verboso de versão
é exactamente a informação de *fingerprinting* que a técnica descreve.

| Sinal observado | Força | Efeito no GEL |
|---|---|---|
| CVE aplicável no KEV da CISA | Alta | máximo |
| CVE aplicável, exploração não confirmada | Moderada | elevado |
| Correspondência a técnica ATT&CK curada | Média | elevado a médio |
| Nenhum sinal | — | omissão não informativa |

Uma técnica sobe o GEL **só a médio**: estabelece que a *categoria* de ataque é
bem compreendida, não que existe exploração a funcionar contra aquela
configuração específica.

Tudo isto é **pré-calculado** e guardado por versão de serviço. A avaliação lê-o
da base congelada, **não da rede**. Qual linha de versão se aplica decide-se na
caracterização do sistema (§4.4.1), por precedência de evidência local: *tag* da
imagem → binário do serviço → texto da configuração. **Sem versão:** usa-se só a
base, omite-se o ajuste temporal, **e relata-se explicitamente a limitação**.

### 3.6 A divergência do GRL — sabe isto de cor

A norma define o nível de remediação em função da **fracção do parque instalado**
que já aplicou a correcção. Tu observas **um ficheiro de configuração** — e um
ficheiro não é um parque. O que consegues observar é se *existe* remediação
disponível, que é uma pergunta diferente.

Logo **todas as etiquetas resolvem para None = 1,000**, com duas consequências
declaradas:
1. a componente temporal fica **unidimensional** — só o GEL a move;
2. como GEL High = 1,20 é amplificador, **a temporal pode exceder a base** — acontece em **7 das 514 regras**.

Fecha com inventário: assim que exista uma fonte de cobertura de remediação por
parque, a submétrica recupera as quatro etiquetas.

### 3.7 Proveniência das regras (§4.3.6)

Três proveniências convergem numa **representação interna comum**:
- **Extraídas** — pipeline de extracção semântica, heurísticas + LLM, validação, atribuição CCSS.
- **Curadas** — escritas ou revistas por perito, **sem envolvimento de LLM**. Adequado a conjuntos compactos ou estáveis.
- **Promovidas** — directivas desconhecidas detectadas em avaliação, que só se tornam conhecimento permanente **após revisão humana explícita**.

**Frase-chave:** a proveniência preserva-se para auditabilidade mas **não confere
privilégio semântico nem computacional**. Toda a regra é representada de forma
idêntica e segue o mesmo processo determinista. Logo reprodutibilidade,
extensibilidade e auditabilidade são **independentes de como o conhecimento foi
adquirido**.

Cada execução **substitui** a versão anterior em vez de acumular — produz um
artefacto completo e internamente consistente, identificado por digest.

---

## Bloco 4 — LLM e RAG (§2.5)

Sabe este bloco porque **86,1% das recomendações analisadas exigiram
interpretação do modelo** (§6.4.2). Vão perguntar.

### Os dois problemas dos LLM, nomeados

- **Alucinação** — produzem afirmações fluentes e plausíveis **sem suporte na evidência disponível**. Grave aqui: os benchmarks actualizam-se e exigem interpretação técnica exacta.
- **Não-determinismo** — descodificação probabilística; execuções repetidas com os mesmos *inputs* podem dar saídas diferentes.

### RAG

*Retrieval-Augmented Generation*. Combina recuperação de informação com geração:
em vez de depender só do conhecimento paramétrico, recupera-se primeiro
informação relevante de uma colecção externa e fornece-se como contexto. O modelo
**raciocina sobre material de origem recuperado**.

Mecânica: documentos preparados e indexados → consulta → componente de
recuperação identifica os fragmentos mais relevantes → incorporados no contexto
→ geração. Separar recuperação de geração permite **actualizar a base de
documentos independentemente do modelo**, sem retreino.

**Na tua tese, RAG é usado exclusivamente na fase de aquisição.** Benchmarks e
documentação técnica são a base externa de onde se recuperam passagens para
apoiar a extracção. Depois de validada e incorporada, a avaliação e o cálculo
CCSS são deterministas, **sem mais nenhuma interacção com o modelo**.

Honestidade a manter: a recuperação **não elimina a incerteza** — a qualidade
depende da relevância do contexto recuperado e da natureza probabilística da
geração.

### Os quatro mecanismos de contenção

Nenhum remove o não-determinismo; a metodologia trata-o como **propriedade a
medir e limitar, não a assumir resolvida**.
1. **Temperatura baixa** (0,1 na produção) — reduz o espaço de saídas possíveis.
2. **Saída estruturada** — limita o espaço de completações válidas e simplifica a validação automática.
3. **Fundamentação por recuperação** — reduz a dependência da memória paramétrica.
4. **Validação contra vocabulário fechado** — cada submétrica é verificada contra o vocabulário da norma; valores malformados são repetidos dentro de **orçamento limitado**; em último recurso aplica-se **omissão conservadora** e **registra-se a confiança em conformidade**.

### Avaliação intrínseca vs extrínseca

- **Intrínseca** — capacidades do modelo em si: raciocínio, conhecimento factual, *benchmarks* como MMLU.
- **Extrínseca** — eficácia dentro de uma aplicação específica.

**A tese faz avaliação extrínseca**, porque investiga a interpretação automatizada
de benchmarks, não a comparação de modelos. E há uma razão mais funda: **não
existe oráculo determinista para atribuir métricas CCSS a recomendações**. Daí
avaliar-se a **estabilidade** de execuções repetidas sobre *inputs* idênticos,
antes de incorporar.

### Os números a ter de cor

- **9,7%** resolvidos pela heurística de padrão — o único caminho que **dispensa o modelo por completo**.
- **4,2%** pela heurística de ausência — mas estes **ainda vão a confirmação do modelo**.
- **86,1%** exigiram interpretação semântica. Base: 72 secções (dos 87 do CIS Apache 2.4 v2.3.0, menos 15 que descrevem procedimentos operacionais e não directivas).
- Estabilidade: 30 controlos × 5 repetições = **150 invocações**. **29/30 (96,7%)** com vectores idênticos; **98,7%** de concordância média nos vectores completos. AC, C, I, A e GRL idênticos em todas as execuções. A única variação foi o **GEL de um controlo** — e **todos mantiveram a mesma base e a mesma categoria**. Nenhum recurso a omissões conservadoras.

**A leitura honesta, que deves ser tu a dar:** as heurísticas deterministas são
um **filtro para casos inequívocos**, não o mecanismo principal de extracção. O
que torna isso aceitável não é o modelo ser fiável — é a **base ser congelada,
validada, revista por perito e identificada por digest**. O não-determinismo fica
do lado de lá da fronteira, e **mediste-o** em vez de o assumires resolvido.

---

## Bloco 5 — Conceitos de avaliação (§6)

### As quatro validades, e o que concedes em cada

| Validade | O que é | O que concedes (§6.7) |
|---|---|---|
| **Construção** | as medidas medem o que se diz | referência DISA concentrada em **CAT II**; o mapeamento CCSS↔DISA podia ser outro; temporal só parcialmente exercitada (GRL constante) |
| **Interna** | o efeito vem do que se diz | ficheiros de teste **construídos para exercitar as regras**; desempenho medido num só ambiente |
| **Externa** | generaliza | 12 tecnologias, sobretudo CIS e DISA; artefactos controlados, não configurações de produção |
| **Conclusão** | os dados sustentam a inferência | **conjuntos pequenos**: 20 controlos, 96 achados, 30 controlos repetidos |

### Concordância ≠ discriminação

A QI1 dá **20/20** na base. Mas **todos os 20 controlos comparáveis são CAT II** —
exercita-se **uma única banda**. Logo o experimento demonstra **concordância**,
não **capacidade de discriminar** entre categorias. Diz isto antes que te
perguntem.

O funil, para o saberes sem hesitar: **105** controlos Apache ligados ao CIS →
**50** com severidade DISA reconhecida → **20** emparelháveis com regras da base.
Emparelhamento primeiro por identificador CCE, e onde não existe, pela directiva
correspondente.

Os **3 desencontros temporais (15%)**, abaixo do critério de 20% fixado *a
priori*: o ajuste temporal baixa de **4,0 para 3,5**, caindo marginalmente abaixo
do limiar CAT II. E **não se interpretam como discordância com o perito** — as
categorias DISA exprimem gravidade **intrínseca**, a temporal incorpora ajustes
dependentes da ameaça. **A base é a quantidade comparável**; a temporal é análise
secundária.

### Precisão, *recall*, F1 — e porque é que 100% não é uma vitória

- **Recall** nas configurações vulneráveis: proporção de más configurações esperadas que foram detectadas.
- **Precisão** nas configurações endurecidas: ausência de falsos positivos — como as endurecidas não têm fraquezas conhecidas, **qualquer achado é falso positivo**.
- **F1** — medida combinada.

Resultado: 10 tecnologias, pares vulnerável/endurecida, **96 achados esperados
definidos antes da execução e codificados nos *scripts***. 96 verdadeiros
positivos, 0 falsos positivos, **100/100/100**.

**A leitura correcta, que tens de dar tu:** isto é **validação da correcção do
motor de avaliação**, não uma estimativa estatística de desempenho em
configurações arbitrárias. Nestas condições controladas, **um resultado abaixo de
100% indicaria um defeito de implementação na lógica de emparelhamento**, não uma
limitação da metodologia. E o limite: cada ficheiro endurecido difere do
vulnerável **só nos valores necessários à conformidade**, enquanto *deployments*
reais têm directivas adicionais, condicionais, ficheiros incluídos e variações
por tecnologia.

### Reprodutibilidade ≠ correcção

Determinismo da avaliação: 10 configurações × 10 execuções × 2 ficheiros de base
de dados com **históricos de varrimento diferentes** = **100 execuções**. Digest
SHA-256 sobre pontuação global, achados confirmados e cadeias, **excluindo
metadados não semânticos** (*timestamps*, identificadores de varrimento). Cada
configuração produziu **exactamente um digest único**, independentemente do
ficheiro usado — logo a avaliação depende **só** da configuração e da base.

**Frase a decorar:** saídas repetidas e consistentes demonstram construção
estável, **não necessariamente atribuição correcta de métricas**. É por isso que a
revisão pericial se mantém no processo sempre que entra uma tecnologia ou
benchmark novo.

Verificação por terceiros: cada relatório inclui o **manifesto de
reprodutibilidade** — versão do *software*, ambiente de execução, digest SHA-256
da base. Recalcular o digest confirma que se usou a mesma base. **Não garante a
correcção das pontuações**; dá a evidência necessária para reproduzir e auditar.

---

## Bloco 6 — O posicionamento (§6.5)

### Trivy

Analisa **artefactos declarados**, como tu. A comparação revela diferenças de
**cobertura de conhecimento, não de metodologia de avaliação**.
- Dockerfile vulnerável: as **mesmas 4** más configurações de benchmark; o Trivy acrescentou um problema de higiene de imagem **fora do âmbito do benchmark CIS**.
- Terraform: **5 achados comuns**, os restantes exclusivos de um ou do outro.
- **A limitação que tu encontras e declaras:** atributos Terraform equivalentes (`secure_transfer_required` e `https_traffic_only_enabled`) ficaram representados por **uma única directiva** na construção, e o CASPAR falhou uma representação válida que o Trivy detectou. É **cobertura de regras** — corrige-se **sem tocar na metodologia de pontuação**.

### OpenSCAP

Distinção **diferente e mais funda**: avalia o **estado de execução** de um
sistema operativo instalado. Dentro do subconjunto de controlos Ubuntu CIS Level 1
avaliáveis a partir de ficheiros, ambos identificam classes comparáveis de
fraquezas. Mas o OpenSCAP relata **pass/fail + severidade editorial do
benchmark**; tu atribuis **pontuação CCSS contínua**, registas **o vector
responsável** e dás a informação para **reproduzir**.

O contraste que ilustra a fronteira: o conteúdo SSG disponível suportava **só
Ubuntu 22.04**, pelo que muitos controlos ficaram **não aplicáveis** na
plataforma 24.04. **Tu analisaste os mesmos ficheiros sem alteração**, porque
dependes da configuração declarada e não do ambiente de execução. Isto melhora
portabilidade e reprodutibilidade, **mas não permite avaliar estado de serviço,
permissões de ficheiros ou configuração de *kernel***.

### A frase de fecho do posicionamento

Trivy dá **cobertura ampla de regras IaC**; OpenSCAP dá **avaliação de
conformidade abrangente de sistemas a correr**; o CVM ocupa uma posição
diferente: **avaliação quantitativa reprodutível de gravidade sobre configuração
declarada**, permitindo ordenar e comparar fraquezas **independentemente do
ambiente de execução**. **Complementa, não substitui.**

### A limitação de fundo, acima de todas

**Avalia-se o que está escrito, não o que acontece.** Uma pontuação de zero nunca
significa «este sistema é seguro».

---

## Bloco 7 — Trabalho relacionado: os nomes

| Quem | O que fez | Porque te importa |
|---|---|---|
| **Wu e Wang** (ECAT) | primeiros a pôr o CCSS num protótipo de avaliação | reportam que a atribuição manual se torna **proibitivamente morosa** com centenas de recomendações — é a tua motivação, citada |
| **Krieger et al.** | uma década depois, **a mesma restrição por outro ângulo** | mostra que o problema não se resolveu em 10 anos |
| **Stöckle et al.** | avaliou várias técnicas de PLN, incluindo *transformers*, para identificar *settings* relevantes para segurança | **nenhuma atingiu *recall* suficiente para substituir análise pericial** — justifica porque não usas PLN clássico |
| **Sheyner et al.** | grafos de ataque | a linhagem de onde vêm as cadeias |
| **Wang, Singhal e Jajodia** | estendeu esse raciocínio a **configurações de rede** | o antecedente mais próximo das tuas cadeias |
| **Homer et al.** | modelo **probabilístico** para agregação | o caminho que **não** seguiste — e sabe dizer porquê |
| **Sanvito et al.** | avaliou com mais rigor a capacidade de LLM | lado académico do teu Bloco 4 |
| **Rahaman et al.** | estudo de mapeamento sistemático, 50 estudos primários | a tua referência de panorama |

---

## Auto-teste

Responde em voz alta, sem notas. Se hesitares em alguma, volta ao bloco.

1. Porque é que o CCSS exclui as métricas Environmental neste trabalho?
2. Para que serve o f(Impact), e que caso é que ele protege?
3. Porque é que a Temporal só mexe na explorabilidade e não no impacto?
4. Quais são as seis submétricas Base? E porque não são oito?
5. Porque é que AV e Au não são fixadas na construção, como C, I, A e AC?
6. O CCSS define as bandas Low/Medium/High? De onde vêm as tuas?
7. Porque é que o CCSS não pegou, se o modelo de pontuação é válido desde 2010?
8. Porque CCSS e não CVSS v4?
9. Qual é a diferença de ingestão entre um CIS Benchmark e uma STIG, e porque é que isso te obrigou a usar um LLM?
10. O que é o CCE e porque é que sem ele não tinhas QI1?
11. Porque é que a pontuação global é o máximo e não a média?
12. Quais são as **duas** condições para uma cadeia disparar?
13. Porque é que as cadeias não entram na pontuação global — e qual é a evidência experimental disso?
14. De onde vem o intervalo [1,2 ; 1,8] do φ? É da norma?
15. Porque é que evidência de exploração só pode mexer no GEL e nunca na base?
16. Que percentagem das recomendações exigiu o LLM, e porque é que isso não quebra a reprodutibilidade?
17. Qual é a diferença entre avaliação intrínseca e extrínseca, e qual fizeste?
18. 20/20 na QI1 — o que é que isso **não** demonstra?
19. 100% de *recall* e precisão — porque é que isso não é uma afirmação de desempenho?
20. Em que é que divergiste da norma no GRL, e com que duas consequências?
21. Pode a temporal exceder a base? Em quantas regras acontece?
22. O que é que o manifesto de reprodutibilidade garante — e o que é que **não** garante?
23. Qual é a diferença essencial entre o que tu avalias e o que o OpenSCAP avalia?
24. Qual foi a limitação de implementação que a comparação com o Trivy expôs, e porque é que ela não ameaça a metodologia?
