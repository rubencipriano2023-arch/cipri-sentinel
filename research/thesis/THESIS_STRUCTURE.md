# Estrutura da tese — CIPRI SENTINEL

## Elementos preliminares
- Capa independente
- Declaração de autoria e independência
- Resumo e palavras-chave (PT)
- Abstract and keywords (EN)
- Índice geral, índice de figuras, tabelas e abreviaturas

## 1. Introdução
1.1 Contexto e motivação  
1.2 Problema de investigação  
1.3 Questão principal e subquestões  
1.4 Objetivos gerais e específicos  
1.5 Hipóteses de investigação  
1.6 Âmbito e delimitações  
1.7 Estrutura do documento  

## 2. Revisão da literatura
2.1 Gestão de vulnerabilidades  
2.2 CVSS e modelos de severidade  
2.3 EPSS e previsão de exploração  
2.4 CISA KEV e evidência de exploração conhecida  
2.5 Priorização contextual e criticidade de ativos  
2.6 Machine Learning e avaliação em classes desequilibradas  
2.7 Explicabilidade, calibração e incerteza  
2.8 Síntese crítica e lacuna de investigação  

## 3. Metodologia
3.1 Design Science Research  
3.2 Questões e hipóteses  
3.3 Unidade de análise e instante de previsão  
3.4 Definição da variável dependente e rotulagem  
3.5 Fontes, recolha e proveniência dos dados  
3.6 Variáveis e regras de alinhamento temporal  
3.7 Partições cronológicas e purge do horizonte de 30 dias  
3.8 Métodos de comparação e métricas  
3.9 Reprodutibilidade e validade  

## 4. Requisitos e arquitetura
4.1 Stakeholders e casos de utilização  
4.2 Requisitos funcionais  
4.3 Requisitos não funcionais  
4.4 Arquitetura lógica e física  
4.5 Modelo de domínio e base de dados  
4.6 APIs e integrações  
4.7 Segurança, STRIDE e decisões arquiteturais  

## 5. Implementação
5.1 Backend e autenticação  
5.2 Frontend e dashboard  
5.3 Persistência e auditoria  
5.4 Integrações NVD, EPSS e KEV  
5.5 Recolha histórica e proveniência  
5.6 Motor heurístico de referência  
5.7 Pipeline experimental e Machine Learning  
5.8 Testes e qualidade de software  

## 6. Avaliação experimental
6.1 Construção e auditoria do dataset real  
6.2 Descrição da amostra e qualidade  
6.3 Resultados das baselines  
6.4 Resultados do modelo completo  
6.5 Resultados das ablações  
6.6 Calibração e incerteza  
6.7 Sensibilidade e robustez  

## 7. Discussão
7.1 Resposta à questão de investigação  
7.2 Avaliação das hipóteses  
7.3 Comparação com trabalhos relacionados  
7.4 Implicações para a Engenharia de Software e Cibersegurança  
7.5 Ameaças à validade e limitações  

## 8. Conclusões e trabalho futuro
8.1 Síntese das contribuições  
8.2 Conclusões suportadas por evidência  
8.3 Limitações  
8.4 Trabalho futuro  

## Referências
## Apêndices
- Protocolo experimental pré-registado
- Dicionário de dados
- Manifestos de proveniência e hashes
- Configuração das experiências
- Resultados completos
- Casos de teste e especificação de APIs
