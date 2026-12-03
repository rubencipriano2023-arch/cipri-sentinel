# CIPRI SENTINEL v1.1.0 — Guia para começar (macOS / MacBook Air M1)

Este é um projeto independente de Engenharia de Software e Cibersegurança. O pacote inclui código, dashboard, motor experimental, testes e documentação. Não está associado a qualquer universidade.

## Requisitos

- macOS num Mac Apple Silicon ou Intel.
- Python 3.11 ou superior.
- Node.js 20 ou superior e npm.
- Ligação à Internet para instalar dependências e consultar fontes públicas.
- VS Code (recomendado).

## Instalação assistida

A partir da pasta principal do projeto, abre o Terminal e executa:

    ./scripts/bootstrap_macos.sh

O script instala as dependências, cria um ambiente Python e gera credenciais locais aleatórias se necessário. Guarda o ficheiro de credenciais em privado e nunca o publiques.

## Iniciar a aplicação

Terminal 1 — backend:

    cd backend
    source .venv/bin/activate
    uvicorn app.main:app --reload

Terminal 2 — frontend:

    cd frontend
    npm run dev

Abre http://localhost:5173. A documentação da API está em http://localhost:8000/docs.

## Docker Compose

Copia .env.example para .env, substitui todos os valores de exemplo por segredos únicos e executa docker compose up --build. Não publiques .env nem bases de dados locais.

## Testes

Na raiz do projeto:

    python3 -m pip install -r backend/requirements.txt -r ml-engine/requirements.txt
    python3 -m pytest -q
    python3 -m compileall -q backend ml-engine scripts
    python3 scripts/verify_release.py --write
    python3 scripts/verify_release.py

Para validar o frontend, entra em frontend e executa npm install e npm run build.

## Pipeline experimental

Executa python generate_synthetic_demo.py a partir de ml-engine para gerar localmente 300 registos artificiais para testar o pipeline. Estes dados não são evidência científica e não podem sustentar conclusões da tese.

Consulta os protocolos, dicionário de dados e checklist de prontidão antes de recolher dados reais.

## Publicação

Segue PUBLICATION_GUIDE_PT.md. O repositório está inicialmente privado; antes de o tornares público, confirma o conteúdo, licença, metadados de autor e ausência de segredos ou dados privados.
