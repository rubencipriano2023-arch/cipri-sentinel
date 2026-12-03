# Rascunho de tese independente — CIPRI SENTINEL

**Título:** Conceção, Implementação e Avaliação Experimental de uma Plataforma de Priorização de Vulnerabilidades Assistida por Inteligência Artificial  
**Título em inglês:** *Design, Implementation and Experimental Evaluation of an AI-Assisted Vulnerability Prioritization Platform*  
**Área científica:** Engenharia de Software e Cibersegurança  
**Autor:** Rúben Cipriano  
**Natureza:** investigação independente, não submetida a uma universidade ou programa de grau académico.

> **Integridade científica:** este documento é um rascunho de investigação independente. Não representa uma dissertação universitária submetida, aprovada ou concluída. As secções de resultados, discussão e conclusões empíricas permanecem por preencher até existir um dataset real, auditado e avaliado segundo o protocolo pré-definido. Os dados sintéticos existentes servem exclusivamente para verificar o funcionamento do software.

## Resumo

A gestão de vulnerabilidades em infraestruturas tecnológicas exige a análise de grandes volumes de informação técnica e contextual. A severidade técnica, a probabilidade estimada de exploração, a presença em catálogos de vulnerabilidades exploradas e a criticidade dos ativos representam dimensões diferentes do problema. A utilização isolada de uma única métrica pode não refletir adequadamente as prioridades operacionais de uma organização.

Este trabalho propõe a conceção, implementação e avaliação de uma plataforma independente de apoio à priorização de vulnerabilidades, denominada CIPRI SENTINEL. A solução integra um serviço backend em Python/FastAPI, uma interface React com TypeScript, persistência relacional e mecanismos de recolha e enriquecimento de dados provenientes de fontes públicas, nomeadamente NIST NVD, FIRST EPSS e CISA KEV. Inclui ainda um pipeline experimental separado da pontuação operacional, destinado à comparação de regras de referência e modelos de Machine Learning.

A investigação propõe uma avaliação temporal com validação da disponibilidade histórica das variáveis, controlo da maturação das etiquetas de resultado e separação cronológica entre treino, validação e teste. O objetivo é avaliar se a combinação de indicadores técnicos, inteligência de exploração e contexto dos ativos melhora a priorização face a abordagens tradicionais. Não se antecipa qualquer melhoria: as hipóteses só poderão ser avaliadas com dados reais, devidamente documentados e auditados.

**Palavras-chave:** Engenharia de Software; Cibersegurança; Gestão de Vulnerabilidades; Priorização de Risco; Machine Learning; EPSS; CVSS; CISA KEV.

---

# Capítulo 1 — Introdução

## 1.1 Enquadramento

A crescente dependência de sistemas de informação e serviços digitais aumenta a importância da gestão sistemática de vulnerabilidades. As organizações recebem continuamente registos de Common Vulnerabilities and Exposures (CVE), avaliações de severidade e informação de inteligência de ameaças. A quantidade de registos pode ultrapassar a capacidade operacional de análise e correção imediata.

O Common Vulnerability Scoring System (CVSS) fornece uma avaliação da severidade técnica. O Exploit Prediction Scoring System (EPSS) estima a probabilidade de atividade de exploração observada num horizonte de 30 dias. O catálogo Known Exploited Vulnerabilities (KEV) da CISA identifica vulnerabilidades cuja exploração é conhecida. A criticidade de um ativo acrescenta contexto organizacional. Estes indicadores não são equivalentes e devem ser interpretados de acordo com o seu significado, data de observação e limitações.

## 1.2 Problema de investigação

A priorização baseada exclusivamente na severidade técnica pode não refletir a probabilidade de exploração ou o impacto contextual de uma vulnerabilidade num ativo específico. Por outro lado, a combinação de múltiplas fontes introduz desafios de qualidade, proveniência, diferenças temporais, dados em falta e potencial leakage durante a avaliação dos modelos.

O problema consiste em determinar se a integração de indicadores de vulnerabilidade, sinais de exploração e contexto dos ativos pode melhorar a priorização, sem introduzir informação que não estivesse disponível no momento da previsão.

## 1.3 Questão principal

Em que medida a combinação de indicadores de vulnerabilidade, probabilidade de exploração e contexto dos ativos melhora a priorização de CVE com evidência de exploração verificada nos 30 dias seguintes, comparativamente com abordagens tradicionais baseadas em CVSS e outras regras de referência?

## 1.4 Objetivo geral

Conceber, implementar e avaliar experimentalmente uma plataforma de software para priorização explicável de vulnerabilidades, integrando fontes públicas de inteligência, contexto de ativos e técnicas de Machine Learning.

## 1.5 Objetivos específicos

1. Analisar literatura científica e documentação técnica sobre gestão e priorização de vulnerabilidades.
2. Definir requisitos funcionais, não funcionais e requisitos de segurança.
3. Conceber uma arquitetura modular e documentar as respetivas decisões.
4. Implementar uma plataforma de registo, enriquecimento e acompanhamento de vulnerabilidades.
5. Preservar a proveniência e a disponibilidade temporal das fontes externas.
6. Definir um protocolo de recolha, auditoria e rotulagem de dados.
7. Comparar métodos tradicionais e modelos supervisionados.
8. Avaliar desempenho, calibração, incerteza e utilidade de priorização.
9. Documentar limitações, validade externa e trabalho futuro.

## 1.6 Hipóteses

- **H1:** Um modelo que combine indicadores técnicos, sinais de exploração e criticidade dos ativos apresenta maior recall@k do que uma ordenação baseada exclusivamente em CVSS, num conjunto de teste temporalmente separado.
- **H2:** Um modelo supervisionado que utilize CVSS, EPSS, KEV e criticidade dos ativos apresenta maior average precision do que as abordagens de referência pré-definidas.
- **H3 (opcional):** A apresentação de explicações dos fatores de priorização melhora a compreensão das recomendações por parte de analistas. Esta hipótese exige um estudo com participantes, protocolo próprio e análise ética; não é avaliada pela versão atual do software.

As hipóteses H1 e H2 não foram ainda testadas com uma coorte empírica real. Os resultados produzidos com dados sintéticos não podem ser utilizados para as aceitar ou rejeitar.

## 1.7 Delimitação

O âmbito inclui gestão de registos CVE, enriquecimento com fontes públicas, classificação heurística, auditoria de eventos, preparação de dados e avaliação offline. Não inclui varrimento ativo, exploração de sistemas, testes de credenciais, remediação automática ou certificação de segurança.

---

# Capítulo 2 — Revisão da Literatura

## 2.1 Gestão de vulnerabilidades

A gestão de vulnerabilidades é um processo contínuo que envolve identificação, avaliação, priorização, correção e verificação. A prioridade depende da severidade técnica, da exposição, da probabilidade de exploração, da importância do ativo e de restrições operacionais.

## 2.2 CVSS

O CVSS disponibiliza uma metodologia padronizada para caracterizar a severidade de vulnerabilidades. A versão e o grupo de métricas utilizados devem ser preservados. CVSS não representa isoladamente uma estimativa completa do risco de negócio ou da probabilidade de exploração.

## 2.3 EPSS

O EPSS, mantido pela FIRST, estima a probabilidade de atividade de exploração observada durante os 30 dias seguintes à data do score. A data do score e a geração do modelo devem ser preservadas. Alterações de modelo podem influenciar a distribuição dos valores e devem ser consideradas numa análise histórica.

## 2.4 CISA KEV

O catálogo KEV identifica vulnerabilidades cuja exploração é conhecida pela CISA. A data de entrada no catálogo não deve ser interpretada automaticamente como a data do primeiro evento de exploração. A presença numa captura KEV é uma variável de contexto, não um rótulo futuro independente.

## 2.5 Engenharia de Software e Design Science Research

A investigação segue uma orientação de Design Science Research para construir e avaliar um artefacto tecnológico. O processo inclui identificação do problema, definição de objetivos, conceção e desenvolvimento, demonstração, avaliação e comunicação.

## 2.6 Avaliação de modelos em classes desequilibradas

A exploração pública de vulnerabilidades pode ser um evento relativamente raro. Por isso, métricas como average precision, precision@k e recall@k são importantes para avaliar a qualidade de priorização. A calibração e a incerteza também devem ser reportadas. A accuracy isolada pode ocultar um desempenho fraco na classe positiva.

## 2.7 Protocolo da revisão bibliográfica

O projeto contém um protocolo de revisão em `research/literature-review/REVIEW_PROTOCOL.md`. A revisão sistemática ainda não foi executada. As pesquisas, contagens de resultados, critérios de exclusão e decisões de seleção deverão ser registadas após a realização efetiva das pesquisas. Não devem ser inventados números ou resultados de triagem.

---

# Capítulo 3 — Metodologia

## 3.1 Abordagem de investigação

A investigação combina desenvolvimento de um artefacto de software com avaliação experimental. A plataforma constitui o artefacto; o pipeline offline permite testar as hipóteses com um conjunto de dados independente da aplicação operacional.

## 3.2 Unidade de análise e instante de previsão

A versão atual do benchmark considera uma observação por CVE. O instante de previsão é `prediction_date`, momento em que se assume que a decisão de priorização seria tomada.

## 3.3 Variáveis de entrada

- CVSS: valor, versão e data de observação.
- EPSS: probabilidade, geração do modelo e data de publicação/observação.
- KEV: estado de inclusão conhecido à data da previsão e data da captura do catálogo.
- Criticidade do ativo: classificação baseada numa rubrica documentada e data de avaliação.

Cada variável não nula deve ter uma data de observação igual ou anterior a `prediction_date`. Valores atuais não podem ser retroativamente utilizados como se estivessem disponíveis no passado.

## 3.4 Variável dependente e rotulagem

A variável `exploited_within_30d` assume o valor 1 apenas quando existe evidência independente de exploração em `(prediction_date, prediction_date + 30 dias]`. Cada positivo deve conter `label_evidence_date` e `label_source`.

Uma observação só pode receber o valor 0 quando existe cobertura documentada da fonte até, pelo menos, ao fim dos 30 dias. A ausência de informação não prova ausência de exploração. Observações censuradas ou sem cobertura suficiente devem ser excluídas do benchmark binário ou tratadas através de uma metodologia específica de censura.

## 3.5 Recolha e proveniência

As ferramentas de recolha preservam os bytes originais das fontes públicas e calculam hashes SHA-256. Devem ser registados URL, data de recolha, data da fonte, versão, termos/licença, transformação e exclusões. A captura KEV atual não constitui por si só um arquivo histórico completo.

## 3.6 Estratégia de validação temporal

O protocolo define três janelas cronológicas: 60% das datas mais antigas para treino, 20% seguintes para validação e 20% mais recentes para teste. Após a divisão, são removidas observações de treino cujo horizonte de resultado ultrapasse o início da validação e observações de validação cujo horizonte ultrapasse o início do teste.

O pré-processamento é ajustado exclusivamente no conjunto de treino. O limiar de decisão do modelo é escolhido com dados de validação e aplicado uma única vez ao teste.

## 3.7 Métodos de comparação

1. Ordenação por CVSS.
2. Ordenação por EPSS.
3. KEV primeiro e depois CVSS.
4. Regra ponderada pré-definida.
5. Regressão logística com todas as variáveis.
6. Quatro experiências de ablação, removendo individualmente CVSS, EPSS, KEV e criticidade.

## 3.8 Métricas

- Average precision como métrica principal.
- Precision@k e recall@k para utilidade operacional da ordenação.
- ROC-AUC, Brier Score e precision, recall e F1 no limiar escolhido em validação.
- Curvas de calibração.
- Intervalos de confiança de 95% por bootstrap agrupado por data de previsão.

## 3.9 Reprodutibilidade

Cada execução deverá registar o hash do dataset, semente aleatória, versões de bibliotecas, períodos das partições, contagens de classes, observações removidas pelo purge, fontes, versões EPSS, métricas e desvios do protocolo. Os relatórios devem ser arquivados sem reescrever resultados depois da inspeção do conjunto de teste.

---

# Capítulo 4 — Requisitos e Arquitetura de Software

Este capítulo deverá descrever os requisitos funcionais e não funcionais, casos de utilização, modelo de domínio, diagramas UML, arquitetura modular, base de dados, APIs e decisões técnicas. A especificação e os diagramas iniciais encontram-se em `documentation/`.

# Capítulo 5 — Implementação

Este capítulo deverá documentar backend FastAPI, frontend React/TypeScript, persistência SQL, autenticação, integração com NVD/EPSS/KEV, auditoria, importação CSV, pipeline offline e infraestrutura de desenvolvimento. Devem ser distinguidas as funcionalidades implementadas das limitações conhecidas.

# Capítulo 6 — Avaliação Experimental

**Pendente de dados reais.** Deve apresentar o dataset, critérios de inclusão/exclusão, auditoria da proveniência, distribuição das classes, períodos, purging, baselines, modelos, métricas e intervalos de incerteza. Não inserir métricas do dataset sintético nesta secção como resultados científicos.

# Capítulo 7 — Discussão

**Pendente dos resultados.** A discussão deverá responder às hipóteses, comparar os resultados com a literatura, considerar a utilidade prática, explicar resultados negativos e analisar validade interna, externa e de constructo.

# Capítulo 8 — Conclusões e Trabalho Futuro

**Pendente dos resultados.** As conclusões deverão ser diretamente sustentadas pelas experiências realizadas. O trabalho futuro poderá incluir avaliação com analistas, mais fontes históricas, calibração, explicabilidade, robustez temporal, controlo de acesso e endurecimento operacional.

---

## Referências bibliográficas iniciais

1. Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I., & Roytman, M. (2021). Exploit Prediction Scoring System (EPSS). *Digital Threats: Research and Practice, 2*(3), Article 20. https://doi.org/10.1145/3436242
2. Peffers, K., Tuunanen, T., Rothenberger, M. A., & Chatterjee, S. (2007). A Design Science Research Methodology for Information Systems Research. *Journal of Management Information Systems, 24*(3), 45–77. https://doi.org/10.2753/MIS0742-1222240302
3. Hevner, A. R., March, S. T., Park, J., & Ram, S. (2004). Design Science in Information Systems Research. *MIS Quarterly, 28*(1), 75–105. https://doi.org/10.2307/25148625
4. Saito, T., & Rehmsmeier, M. (2015). The Precision-Recall Plot Is More Informative than the ROC Plot When Evaluating Binary Classifiers on Imbalanced Datasets. *PLOS ONE, 10*(3), e0118432. https://doi.org/10.1371/journal.pone.0118432
5. FIRST. (n.d.). *Exploit Prediction Scoring System*. https://www.first.org/epss/
6. FIRST. (n.d.). *Common Vulnerability Scoring System*. https://www.first.org/cvss/
7. NIST. (n.d.). *National Vulnerability Database: Vulnerability APIs*. https://nvd.nist.gov/developers/vulnerabilities
8. CISA. (n.d.). *Known Exploited Vulnerabilities Catalog*. https://www.cisa.gov/known-exploited-vulnerabilities-catalog

A lista de referências é inicial e não substitui a revisão bibliográfica sistemática. As datas de consulta e versões devem ser confirmadas antes de uma publicação académica.

## Declaração de independência

Este trabalho é desenvolvido de forma independente pelo autor. Não está afiliado, submetido, supervisionado, patrocinado ou aprovado por qualquer universidade ou instituição académica. Não representa a atribuição de um grau académico.
