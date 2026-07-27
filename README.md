# 🛡️ Bot CCSRV Wazuh (SOC)

Este repositório contém o **Bot CCSRV**, uma interface de Comando e Controle (C2) via Telegram desenvolvida em Python para gerenciar e interagir com o **Wazuh SIEM**. O bot atua como um braço de operações de SOC (Security Operations Center), permitindo a execução de ações críticas de resposta a incidentes diretamente pelo celular ou desktop, de forma rápida e autenticada.

---

## 🎯 Funcionalidades

O bot possui um menu interativo completo e seguro, restrito apenas a usuários autorizados (IDs do Telegram configurados). As principais funcionalidades são:

* **🖥️ Listar Agentes:** Retorna o status atual, ID e IP de todos os agentes conectados ao Wazuh Manager.
* **🔄 Reiniciar Serviço:** Permite enviar um comando para reiniciar serviços específicos (ex: `nginx`, `apache2`) em um agente ou no próprio servidor local.
* **🚫 Bloquear IP:** Bloqueia um endereço IP malicioso no firewall do agente alvo.
* **🔓 Desbloquear IP:** Remove o bloqueio de um IP previamente banido.
* **♻️ Reiniciar Agente Wazuh:** Força o restart do serviço do Wazuh no endpoint selecionado.
* **⚠️ Reiniciar Servidor (Reboot):** Aciona o reboot completo do sistema operacional do agente ou do servidor principal, com alertas de dupla confirmação de segurança.
* **📝 Auditoria e Logs:** Todas as ações executadas pelo bot (sucesso, falha ou cancelamento) são registradas detalhadamente em `/var/ossec/integrations/ccsrv-actions.log`.

---

## ⚙️ Como Funciona e Requisitos dos Agentes (Active Response)

O bot não se conecta via SSH aos endpoints. Em vez disso, ele utiliza o utilitário nativo do Wazuh Manager (`/var/ossec/bin/agent_control`) para despachar comandos de **Active Response** (AR) para os agentes. 

Para que os comandos de bloqueio, reinício de serviço e reboot do servidor funcionem corretamente, **é estritamente necessário configurar os scripts de resposta ativa (`.sh`) em cada agente (ou incluí-los no momento do setup da máquina).**

O bot envia os seguintes comandos que devem estar mapeados no `ossec.conf` (Manager e Agentes) e existir no diretório `/var/ossec/active-response/bin/` dos endpoints:

* `restart-service0` → Script para dar restart em serviços do SO.
* `firewall-drop2592000` → Script padrão do Wazuh para bloqueio de IP.
* `unblock-ip0` → Script para remover regras de bloqueio.
* `reiniciar-servidor0` → Script `.sh` contendo o comando de reboot (ex: `shutdown -r now` ou `reboot`).

*Dica: Você pode automatizar a entrega desses scripts `.sh` via Ansible, Chef ou no script de provisionamento do seu ambiente.*

---

## 🚀 Instalação e Configuração (Manager)

### 1. Preparando o Ambiente Python
Recomenda-se rodar o bot utilizando um ambiente virtual (venv) para isolar as bibliotecas.

```bash
# Atualize e instale o venv caso não tenha
sudo apt update && sudo apt install python3-venv -y

# Crie o ambiente virtual
sudo python3 -m venv /opt/ccsrv-venv

# Ative e instale o pacote do Telegram
source /opt/ccsrv-venv/bin/activate
pip install python-telegram-bot
deactivate
```

### 2. Configurando o Script
1. Clone este repositório no seu servidor Wazuh Manager.
2. Edite o arquivo `ccsrv.py` e altere as seguintes variáveis:
   * `TELEGRAM_TOKEN = "SEU_TOKEN_AQUI"` (Gerado pelo @BotFather).
   * `ALLOWED_USERS = [123456789, 987654321]` (IDs dos usuários do Telegram autorizados a operar o bot).
   * `ACTION_LOG_FILE = "/var/ossec/integrations/ccsrv-actions.log"`
3. Mova o script para o diretório de integrações do Wazuh (por exemplo `/var/ossec/integrations/ccsrv.py`).

### 3. Criando o Serviço de Inicialização (Systemd)

Para garantir que o bot rode em segundo plano, inicie automaticamente com o servidor e seja reiniciado em caso de falha, crie um arquivo de serviço do `systemd`.

Crie o arquivo:
```bash
sudo nano /etc/systemd/system/ccsrv-bot.service
```

Cole a configuração abaixo:

```ini
[Unit]
Description=Telegram SOC Bot Listener (CCSRV)
After=network.target wazuh-manager.service

[Service]
Type=simple
User=root
ExecStart=/opt/ccsrv-venv/bin/python /var/ossec/integrations/ccsrv.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### 4. Iniciando o Bot

Recarregue os daemons do systemd, ative e inicie o serviço:

```bash
sudo systemctl daemon-reload
sudo systemctl enable ccsrv-bot.service
sudo systemctl start ccsrv-bot.service
```

Verifique o status para garantir que está rodando sem erros:
```bash
sudo systemctl status ccsrv-bot.service
```

Agora basta ir no Telegram, abrir a conversa com seu bot e digitar `/start`!
