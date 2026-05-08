# WinTrust Auditor

O WinTrust Auditor é uma aplicação web local construída em Python e JavaScript que automatiza a extração e o monitoramento de configurações de segurança em ambientes Windows. Foi projetado para auxiliar em auditorias técnicas de segurança, coletando dados do sistema sem a necessidade de instalação de agentes de terceiros.

## Visão Geral

A ferramenta executa comandos PowerShell através de um back-end Python para coletar o estado atual de recursos críticos de segurança do sistema operacional. Os resultados são armazenados localmente em um banco de dados SQLite para manter um registro histórico da conformidade do sistema ao longo do tempo, e são exibidos via uma API REST em um front-end local em HTML/JS.

## Funcionalidades Principais

* **Auditoria de Configurações de Segurança:** Verifica o status operacional dos perfis do Firewall do Windows, da Proteção em Tempo Real do Windows Defender e do Protocolo de Área de Trabalho Remota (RDP / Porta 3389).
* **Monitoramento de Portas de Rede:** Extrai todas as portas TCP ativas no modo de escuta (Listening). A ferramenta as categoriza automaticamente em dois grupos:
  * **Portas Internas:** Vinculadas a `127.0.0.1` ou `::1` (serviços locais seguros).
  * **Portas Expostas:** Vinculadas a `0.0.0.0` ou IPs externos (superfície de ataque potencial).
* **Integridade de Dados:** Gera um hash SHA-256 para cada varredura com base nos parâmetros coletados, data/hora e hostname. Isso fornece um mecanismo para verificar se os dados históricos não foram alterados manualmente no banco de dados.
* **Armazenamento Histórico Local:** Provisiona automaticamente um banco de dados SQLite (`audit_history.db`) para registrar todos os resultados das varreduras para análise de linha do tempo.

## Pré-requisitos do Sistema

* Sistema Operacional Windows (requer acesso nativo ao PowerShell).
* Python 3.8 ou superior.

## Instalação e Execução

1. **Instale os pacotes Python necessários:**
   O back-end depende do framework FastAPI e do servidor ASGI Uvicorn.
   
   Execute este comando no seu terminal:
   `pip install fastapi uvicorn`

2. **Inicie a API do Back-end:**
   Navegue até o diretório que contém o `main.py` e inicie o servidor.
   
   Execute este comando no seu terminal:
   `uvicorn main:app --reload`
   
   *A API ficará disponível em http://127.0.0.1:8000.*

3. **Acesse a Interface:**
   Abra o arquivo `index.html` em qualquer navegador web moderno.

## Estrutura do Projeto

* `main.py`: O back-end em FastAPI. Contém a inicialização do banco de dados SQLite, a lógica para executar os comandos PowerShell e os endpoints da API.
* `index.html`: O painel front-end. Utiliza JavaScript puro para interagir com o back-end e renderizar os dados dinamicamente na tela.
* `audit_history.db`: Arquivo de banco de dados SQLite (criado automaticamente na primeira execução) que armazena o histórico das varreduras.