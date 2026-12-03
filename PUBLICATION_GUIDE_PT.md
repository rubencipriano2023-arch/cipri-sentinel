# Publicação do CIPRI SENTINEL no GitHub — Projeto independente

O CIPRI SENTINEL é um projeto independente de Engenharia de Software e Cibersegurança, com uma tese de investigação em desenvolvimento. Não está associado a uma universidade, departamento, orientador ou programa académico.

## Repositório

- Repositório preparado: https://github.com/rubencipriano2023-arch/cipri-sentinel
- Nome: `cipri-sentinel`
- Descrição recomendada: `Independent cybersecurity research software for explainable vulnerability prioritization and temporal ML evaluation.`
- Tópicos: `cybersecurity`, `vulnerability-management`, `vulnerability-prioritization`, `epss`, `cvss`, `machine-learning`, `fastapi`, `react`, `research-software`.

## Antes de tornar público

1. Confirma que aceitas a licença MIT em `LICENSE`. Com MIT, outras pessoas podem reutilizar e adaptar o código, inclusive comercialmente, preservando o aviso de copyright e a licença.
2. Revê o nome de autor em `CITATION.cff` e o contacto de segurança no perfil GitHub.
3. Mantém fora do repositório `.env`, `.local-admin-credentials.txt`, bases de dados locais, tokens, snapshots internos e dados de clientes.
4. Na primeira utilização, gera o manifesto local com `python scripts/verify_release.py --write`; em execuções posteriores, verifica-o com `python scripts/verify_release.py`.
5. Executa os testes e o build frontend no teu Mac antes de anunciar a aplicação como validada em produção.

## Enviar o código

Se estiveres a trabalhar a partir de uma cópia local já inicializada com Git:

```bash
git status --short
git add .
git commit -m "Release CIPRI SENTINEL 1.1.0 — independent research edition"
git push origin main
```

Se estiveres a configurar o remoto pela primeira vez:

```bash
git init
git add .
git commit -m "Initial independent research release"
git branch -M main
git remote add origin https://github.com/rubencipriano2023-arch/cipri-sentinel.git
git push -u origin main
```

Usa o fluxo de autenticação seguro do GitHub. Nunca coloques tokens em comandos, ficheiros do projeto ou mensagens.

## Verificação técnica antes do anúncio

```bash
python3 scripts/verify_release.py --write
python3 scripts/verify_release.py
python3 -m pip install -r backend/requirements.txt -r ml-engine/requirements.txt
python3 -m pytest -q
python3 -m compileall -q backend ml-engine scripts
bash -n scripts/bootstrap_macos.sh
cd frontend
npm install
npm run build
```

O build Docker também deve ser executado num computador com Docker: `docker compose config` e `docker compose up --build`.

## Criar uma release

Depois de o CI passar, cria uma tag `v1.1.0`, usa as notas em `RELEASE_NOTES_1.1.0.md` e anexa o ZIP da release, se desejado.

## Estado académico e científico

O trabalho é uma tese independente em desenvolvimento, sem afiliação ou aprovação universitária. O repositório publica o artefacto de software e o protocolo de investigação; não afirma que a dissertação esteja concluída ou que os resultados tenham sido validados. O dataset sintético é apenas uma fixture de teste. A publicação académica de resultados depende de uma coorte real, auditada, de experiências pré-especificadas e de resultados efetivamente observados.
