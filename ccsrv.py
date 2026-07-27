import asyncio
import logging
import os
import re
import subprocess
import ipaddress
from datetime import datetime
from typing import Dict, List

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    ConversationHandler,
    MessageHandler,
    filters,
)

# Configuração
TELEGRAM_TOKEN = "SEU_TOKEN_AQUI" #(Gerado pelo @BotFather)
ALLOWED_USERS = [123456789, 987654321] #(IDs dos usuários do Telegram autorizados a operar o bot)
LOG_LEVEL = logging.INFO

# Caminhos de Log
ACTION_LOG_FILE = "/var/ossec/integrations/ccsrv-actions.log"

# Configuração de Logging do Sistema
logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", level=LOG_LEVEL
)
logger = logging.getLogger(__name__)

# Estados da Conversa
WAIT_SERVICE_NAME, WAIT_BLOCK_IP, WAIT_UNBLOCK_IP, CONFIRM_ACTION = range(4)

# Constantes do Wazuh
WAZUH_BIN = "/var/ossec/bin/agent_control"
WAZUH_LIST_CMD = [WAZUH_BIN, "-l"]


def log_action(user_id: int, user_name: str, action: str, details: str, status: str = "SUCCESS"):
    """Registra a ação em arquivo e no logger do sistema para auditoria."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] UID:{user_id}({user_name}) | ACT:{action} | DET:{details} | ST:{status}\n"
    
    logger.info(log_entry.strip())
    
    try:
        with open(ACTION_LOG_FILE, "a") as f:
            f.write(log_entry)
    except Exception as e:
        logger.error(f"Falha ao escrever no log de auditoria: {e}")


def is_authorized(user_id: int) -> bool:
    return user_id in ALLOWED_USERS


def run_wazuh_command(args: List[str]) -> str:
    """Executa comandos do sistema/Wazuh de forma segura sem shell."""
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        output = result.stdout.strip()
        return output[:2000] if output else "Comando executado com sucesso."
    except subprocess.CalledProcessError as e:
        return f"Erro na execução:\n{e.stderr[:2000]}"
    except Exception as e:
        return f"Exceção no sistema: {str(e)}"


def get_agents() -> List[Dict]:
    """Busca agentes Wazuh e retorna lista estruturada."""
    agents = [
        {
            "id": "000",
            "name": "VPS Manager (Local)",
            "ip": "127.0.0.1",
            "status": "Active",
        }
    ]
    try:
        output = run_wazuh_command(WAZUH_LIST_CMD)
        matches = re.findall(
            r'ID:\s*(\d+),\s*Name:\s*([^,]+),\s*IP:\s*([^,]+),\s*(\w+)', output
        )
        for agent_id, name, ip, status in matches:
            if agent_id != "000":
                agents.append(
                    {
                        "id": agent_id,
                        "name": name.strip(),
                        "ip": ip.strip(),
                        "status": status.strip(),
                    }
                )
    except Exception as e:
        logger.error(f"Falha ao listar agentes: {e}")
    
    return agents


def validate_ip(ip_str: str) -> bool:
    ip_str = ip_str.strip()
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def validate_service_name(name: str) -> bool:
    return bool(re.match(r"^[a-zA-Z0-9_-]+$", name))


async def check_auth(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    user = update.effective_user
    if not is_authorized(user.id):
        if update.callback_query:
            await update.callback_query.answer("❌ Acesso Negado.", show_alert=True)
        else:
            await update.message.reply_text("❌ <b>Acesso Negado.</b> Usuário não autorizado.")
        return False
    return True


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    if not await check_auth(update, context):
        return ConversationHandler.END
    
    keyboard = get_main_menu_keyboard()
    text = (
        "🛡️ <b>SOC — CCSRV</b>\n"
        "Selecione uma ação:"
    )
    if update.callback_query:
        await update.callback_query.edit_message_text(text, reply_markup=keyboard, parse_mode="HTML")
    else:
        await update.message.reply_html(text, reply_markup=keyboard)
    return ConversationHandler.END


def get_main_menu_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [InlineKeyboardButton("🖥️ Listar Agentes", callback_data="menu_agentes")],
            [InlineKeyboardButton("🔄 Reiniciar Serviço", callback_data="menu_rst_service")],
            [InlineKeyboardButton("🚫 Bloquear IP", callback_data="menu_block_ip")],
            [InlineKeyboardButton("🔓 Desbloquear IP", callback_data="menu_unblock_ip")],
            [InlineKeyboardButton("♻️ Reiniciar Agente Wazuh", callback_data="menu_rst_agent")],
            [InlineKeyboardButton("⚠️ Reiniciar Servidor", callback_data="menu_rst_host")],
        ]
    )


async def handle_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    query = update.callback_query
    if not await check_auth(update, context):
        return ConversationHandler.END

    data = query.data
    user = query.from_user
    
    await query.answer()

    if data == "menu_main":
        await show_main_menu(query)
        return ConversationHandler.END

    elif data == "menu_agentes":
        agents = get_agents()
        text = "🖥️ <b>STATUS DA INFRAESTRUTURA SOC</b>\n───────────────────────────\n\n"
        for ag in agents:
            icon = "🟢" if "Active" in ag["status"] else "🔴"
            text += (
                f"{icon} <b>{ag['name']}</b>\n"
                f"└ <b>ID:</b> <code>{ag['id']}</code> | <b>IP:</b> <code>{ag['ip']}</code>\n\n"
            )
        keyboard = [[InlineKeyboardButton("🔙 Voltar", callback_data="menu_main")]]
        await query.edit_message_text(text, parse_mode="HTML", reply_markup=InlineKeyboardMarkup(keyboard))
        return ConversationHandler.END

    elif data == "menu_rst_service":
        text = (
            "🔄 <b>REINICIAR SERVIÇO</b>\n"
            "───────────────────────────\n"
            "✏️ <b>Digite o nome do serviço</b> (ex: nginx, apache2):"
        )
        await query.message.reply_html(text)
        return WAIT_SERVICE_NAME

    elif data == "menu_block_ip":
        text = "🚫 <b>BLOQUEIO DE IP</b>\n───────────────────────────\n✏️ <b>Digite o IP</b> para bloquear:"
        await query.message.reply_html(text)
        return WAIT_BLOCK_IP

    elif data == "menu_unblock_ip":
        text = "🔓 <b>DESBLOQUEIO DE IP</b>\n───────────────────────────\n✏️ <b>Digite o IP</b> para desbloquear:"
        await query.message.reply_html(text)
        return WAIT_UNBLOCK_IP

    elif data == "menu_rst_agent":
        agents = get_agents()
        keyboard = []
        for ag in agents:
            if ag["id"] != "000":
                keyboard.append(
                    [
                        InlineKeyboardButton(
                            f"♻️ {ag['name']} ({ag['id']})",
                            callback_data=f"act_rst_agt:{ag['id']}",
                        )
                    ]
                )
        keyboard.append([InlineKeyboardButton("❌ Cancelar", callback_data="menu_main")])
        await query.edit_message_text(
            "♻️ <b>REINICIAR AGENTE WAZUH</b>\nSelecione a máquina:",
            reply_markup=InlineKeyboardMarkup(keyboard),
            parse_mode="HTML"
        )
        return ConversationHandler.END

    # 🚨 NOVO: MENU DE REINICIAR SERVIDOR COMPLETO
    elif data == "menu_rst_host":
        agents = get_agents()
        keyboard = []
        for ag in agents:
            label = f"⚡ {ag['name']} ({ag['id']})"
            keyboard.append([InlineKeyboardButton(label, callback_data=f"prep_rst_host:{ag['id']}")])
        
        keyboard.append([InlineKeyboardButton("❌ Cancelar", callback_data="menu_main")])
        
        text = (
            "🚨 <b>REINICIAR SERVIDOR (REBOOT COMPLETO)</b>\n"
            "───────────────────────────\n"
            "👇 <b>Selecione o servidor que deseja REINICIAR:</b>"
        )
        await query.edit_message_text(text, reply_markup=InlineKeyboardMarkup(keyboard), parse_mode="HTML")
        return ConversationHandler.END

    # 🚨 PREPARAÇÃO DA CONFIRMAÇÃO DE REBOOT DO SERVIDOR
    elif data.startswith("prep_rst_host:"):
        agent_id = data.split(":")[1]
        agents = {ag["id"]: ag["name"] for ag in get_agents()}
        server_name = agents.get(agent_id, f"Agente {agent_id}")

        context.user_data['pending_action'] = {
            'type': 'REBOOT_HOST',
            'agent_id': agent_id,
            'server_name': server_name
        }
        
        text = (
            f"🚨 <b>PERIGO: CONFIRMAÇÃO DE REBOOT DO SERVIDOR</b>\n"
            f"───────────────────────────\n"
            f"Você está prestes a <b>REINICIAR O SISTEMA OPERACIONAL</b> do servidor:\n"
            f"🖥️ <b>{server_name}</b> (ID <code>{agent_id}</code>)\n\n"
            f"⚠️ <b>ATENÇÃO:</b> Isso causará <u>DOWNTIME imediato</u> em todos os serviços rodando nesta máquina.\n\n"
            f"Tem certeza absoluta de que deseja prosseguir?"
        )
        keyboard = [
            [
                InlineKeyboardButton("💥 SIM, REINICIAR AGORA", callback_data="confirm_yes"),
                InlineKeyboardButton("❌ CANCELAR", callback_data="confirm_no")
            ]
        ]
        await query.edit_message_text(text, reply_markup=InlineKeyboardMarkup(keyboard), parse_mode="HTML")
        return CONFIRM_ACTION

    elif data.startswith("act_rst_svc:"):
        _, service_name, agent_id = data.split(":")
        await execute_restart_service(query, service_name, agent_id, user)
        return ConversationHandler.END

    elif data.startswith("act_rst_agt:"):
        agent_id = data.split(":")[1]
        await execute_restart_agent(query, agent_id, user)
        return ConversationHandler.END

    elif data.startswith("act_blk_ip:"):
        _, ip_addr, agent_id = data.split(":")
        context.user_data['pending_action'] = {
            'type': 'BLOCK_IP',
            'ip': ip_addr,
            'agent_id': agent_id
        }
        text = (
            f"⚠️ <b>CONFIRMAÇÃO CRÍTICA</b>\n"
            f"───────────────────────────\n"
            f"Você está prestes a <b>BLOQUEAR</b> o IP:\n"
            f"<code>{ip_addr}</code>\n"
            f"No agente ID: <code>{agent_id}</code>\n\n"
            f"Esta ação pode derrubar conexões. Deseja prosseguir?"
        )
        keyboard = [
            [
                InlineKeyboardButton("✅ SIM, BLOQUEAR", callback_data="confirm_yes"),
                InlineKeyboardButton("❌ NÃO, CANCELAR", callback_data="confirm_no")
            ]
        ]
        await query.edit_message_text(text, reply_markup=InlineKeyboardMarkup(keyboard), parse_mode="HTML")
        return CONFIRM_ACTION

    elif data.startswith("act_unblk_ip:"):
        _, ip_addr, agent_id = data.split(":")
        context.user_data['pending_action'] = {
            'type': 'UNBLOCK_IP',
            'ip': ip_addr,
            'agent_id': agent_id
        }
        text = (
            f"⚠️ <b>CONFIRMAÇÃO CRÍTICA</b>\n"
            f"───────────────────────────\n"
            f"Você está prestes a <b>DESBLOQUEAR</b> o IP:\n"
            f"<code>{ip_addr}</code>\n"
            f"No agente ID: <code>{agent_id}</code>\n\n"
            f"Deseja prosseguir?"
        )
        keyboard = [
            [
                InlineKeyboardButton("✅ SIM, DESBLOQUEAR", callback_data="confirm_yes"),
                InlineKeyboardButton("❌ NÃO, CANCELAR", callback_data="confirm_no")
            ]
        ]
        await query.edit_message_text(text, reply_markup=InlineKeyboardMarkup(keyboard), parse_mode="HTML")
        return CONFIRM_ACTION

    return ConversationHandler.END


async def show_main_menu(query):
    keyboard = get_main_menu_keyboard()
    text = (
        "🛡️ <b>SOC — CCSRV</b>\n"
        "───────────────────────────\n"
        "Selecione uma ação no painel abaixo:"
    )
    try:
        await query.edit_message_text(text, reply_markup=keyboard, parse_mode="HTML")
    except Exception:
        await query.message.reply_html(text, reply_markup=keyboard)


async def process_service_name(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    text = update.message.text.lstrip('/').strip()
    if not validate_service_name(text):
        await update.message.reply_text("⚠️ Nome inválido. Use apenas letras, números, hífens ou underscores.")
        return WAIT_SERVICE_NAME

    agents = get_agents()
    keyboard = []
    for ag in agents:
        label = f"🖥️ {ag['name']} ({ag['id']})"
        keyboard.append(
            [
                InlineKeyboardButton(
                    label, callback_data=f"act_rst_svc:{text}:{ag['id']}"
                )
            ]
        )
    keyboard.append([InlineKeyboardButton("❌ Cancelar", callback_data="menu_main")])

    msg = (
        f"🔄 <b>REINICIAR SERVIÇO</b>\n"
        f"• Serviço: <code>{text}</code>\n\n"
        f"👇 <b>Selecione o servidor:</b>"
    )
    await update.message.reply_html(msg, reply_markup=InlineKeyboardMarkup(keyboard))
    return ConversationHandler.END


async def process_block_ip(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    ip = update.message.text.lstrip('/').strip()
    if not validate_ip(ip):
        await update.message.reply_text("⚠️ IP inválido. Verifique o formato.")
        return WAIT_BLOCK_IP

    agents = get_agents()
    keyboard = []
    for ag in agents:
        if ag["id"] != "000":
            label = f"🖥️ {ag['name']} ({ag['id']})"
            keyboard.append(
                [
                    InlineKeyboardButton(
                        label, callback_data=f"act_blk_ip:{ip}:{ag['id']}"
                    )
                ]
            )
    keyboard.append([InlineKeyboardButton("❌ Cancelar", callback_data="menu_main")])

    msg = (
        f"🚫 <b>BLOQUEIO DE IP</b>\n"
        f"• IP alvo: <code>{ip}</code>\n\n"
        f"👇 <b>Selecione onde aplicar:</b>"
    )
    await update.message.reply_html(msg, reply_markup=InlineKeyboardMarkup(keyboard))
    return ConversationHandler.END


async def process_unblock_ip(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    ip = update.message.text.lstrip('/').strip()
    if not validate_ip(ip):
        await update.message.reply_text("⚠️ IP inválido. Verifique o formato.")
        return WAIT_UNBLOCK_IP

    agents = get_agents()
    keyboard = []
    for ag in agents:
        if ag["id"] != "000":
            label = f"🖥️ {ag['name']} ({ag['id']})"
            keyboard.append(
                [
                    InlineKeyboardButton(
                        label, callback_data=f"act_unblk_ip:{ip}:{ag['id']}"
                    )
                ]
            )
    keyboard.append([InlineKeyboardButton("❌ Cancelar", callback_data="menu_main")])

    msg = (
        f"🔓 <b>DESBLOQUEIO DE IP</b>\n"
        f"• IP alvo: <code>{ip}</code>\n\n"
        f"👇 <b>Selecione onde remover:</b>"
    )
    await update.message.reply_html(msg, reply_markup=InlineKeyboardMarkup(keyboard))
    return ConversationHandler.END


async def handle_confirmation(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    
    if not await check_auth(update, context):
        return ConversationHandler.END

    action_type = query.data
    user = query.from_user
    
    if action_type == "confirm_no":
        await query.edit_message_text("🚫 <b>Ação Cancelada.</b>", parse_mode="HTML")
        log_action(user.id, user.username or "SemUsername", "CANCEL_CONFIRMATION", "Usuário cancelou operação crítica", "CANCELLED")
        context.user_data.pop('pending_action', None)
        return ConversationHandler.END

    elif action_type == "confirm_yes":
        pending = context.user_data.get('pending_action')
        if not pending:
            await query.edit_message_text("❌ Erro: Dados da ação perdidos. Tente novamente.", parse_mode="HTML")
            return ConversationHandler.END

        p_type = pending['type']
        
        if p_type == 'BLOCK_IP':
            ip = pending['ip']
            agent_id = pending['agent_id']
            await execute_block_ip(query, ip, agent_id, block=True, user=user)
            log_action(user.id, user.username or "SemUsername", "BLOCK_IP_EXECUTED", f"IP:{ip} Agent:{agent_id}")
            
        elif p_type == 'UNBLOCK_IP':
            ip = pending['ip']
            agent_id = pending['agent_id']
            await execute_block_ip(query, ip, agent_id, block=False, user=user)
            log_action(user.id, user.username or "SemUsername", "UNBLOCK_IP_EXECUTED", f"IP:{ip} Agent:{agent_id}")

        # 🚨 EXECUÇÃO DO REBOOT DO SERVIDOR
        elif p_type == 'REBOOT_HOST':
            agent_id = pending['agent_id']
            server_name = pending['server_name']
            await execute_reboot_host(query, agent_id, server_name, user)

        context.user_data.pop('pending_action', None)
        return ConversationHandler.END
    
    return ConversationHandler.END


async def execute_restart_service(query, service_name, agent_id, user):
    if agent_id == "000":
        cmd = ["systemctl", "restart", service_name]
        output = run_wazuh_command(cmd)
        server_name = "VPS Manager (Local)"
    else:
        cmd = [WAZUH_BIN, "-b", service_name, "-f", "restart-service0", "-u", agent_id]
        output = run_wazuh_command(cmd)
        agents = {ag["id"]: ag["name"] for ag in get_agents()}
        server_name = agents.get(agent_id, f"Agente {agent_id}")

    text = (
        "✅ <b>COMANDO ENVIADO</b>\n"
        f"• Serviço: <code>{service_name}</code>\n"
        f"• Servidor: <code>{server_name}</code>\n\n"
        f"📋 <b>Retorno:</b>\n<code>{output}</code>"
    )
    keyboard = [[InlineKeyboardButton("🔙 Menu Principal", callback_data="menu_main")]]
    await query.message.reply_html(text, reply_markup=InlineKeyboardMarkup(keyboard))
    
    log_action(user.id, user.username or "SemUsername", "RESTART_SERVICE", f"Service:{service_name} Agent:{agent_id}")


async def execute_block_ip(query, ip_addr, agent_id, block=True, user=None):
    action = "firewall-drop2592000" if block else "unblock-ip0"
    title = "🚫 <b>IP BLOQUEADO</b>" if block else "🔓 <b>IP DESBLOQUEADO</b>"
    
    cmd = [WAZUH_BIN, "-b", ip_addr, "-f", action, "-u", agent_id]
    output = run_wazuh_command(cmd)
    
    agents = {ag["id"]: ag["name"] for ag in get_agents()}
    server_name = agents.get(agent_id, f"Agente {agent_id}")

    text = (
        f"{title}\n"
        f"• IP: <code>{ip_addr}</code>\n"
        f"• Servidor: <code>{server_name}</code>\n\n"
        f"📋 <b>Retorno:</b>\n<code>{output}</code>"
    )
    keyboard = [[InlineKeyboardButton("🔙 Menu Principal", callback_data="menu_main")]]
    await query.message.reply_html(text, reply_markup=InlineKeyboardMarkup(keyboard))
    
    if user:
        action_name = "BLOCK_IP_EXECUTED" if block else "UNBLOCK_IP_EXECUTED"
        log_action(user.id, user.username or "SemUsername", action_name, f"IP:{ip_addr} Agent:{agent_id}")


async def execute_restart_agent(query, agent_id, user):
    cmd = [WAZUH_BIN, "-R", "-u", agent_id]
    output = run_wazuh_command(cmd)
    
    agents = {ag["id"]: ag["name"] for ag in get_agents()}
    server_name = agents.get(agent_id, f"Agente {agent_id}")

    text = (
        "♻️ <b>AGENTE REINICIADO</b>\n"
        f"• Servidor: <code>{server_name}</code>\n\n"
        f"📋 <b>Retorno:</b>\n<code>{output}</code>"
    )
    keyboard = [[InlineKeyboardButton("🔙 Menu Principal", callback_data="menu_main")]]
    await query.message.reply_html(text, reply_markup=InlineKeyboardMarkup(keyboard))
    
    log_action(user.id, user.username or "SemUsername", "RESTART_AGENT", f"Agent:{agent_id}")


# 🚨 FUNÇÃO EXECUTORA DE REBOOT DO SERVIDOR
async def execute_reboot_host(query, agent_id, server_name, user):
    log_action(user.id, user.username or "SemUsername", "REBOOT_HOST_INITIATED", f"Agent:{agent_id} Server:{server_name}")
    
    if agent_id == "000":
        text = (
            "🚨 <b>REBOOT DO SERVIDOR LOCAL EM ANDAMENTO</b>\n"
            "───────────────────────────\n"
            "• Servidor: <code>VPS Manager (Local)</code>\n\n"
            "⚠️ <b>Aviso:</b> O bot ficará offline nos próximos 1-2 minutos enquanto a máquina reinicia."
        )
        await query.edit_message_text(text, parse_mode="HTML")
        # Executa reboot do SO local com atraso de 2s para dar tempo do Telegram entregar a mensagem
        subprocess.Popen(["bash", "-c", "sleep 2 && shutdown -r now"])
    else:
        # Comando para acionar Active Response de Reboot no Agente
        cmd = [WAZUH_BIN, "-b", "0.0.0.0", "-f", "reiniciar-servidor0", "-u", agent_id]
        output = run_wazuh_command(cmd)
        
        text = (
            "💥 <b>COMANDO DE REBOOT ENVIADO AO AGENTE</b>\n"
            "───────────────────────────\n"
            f"• Servidor: <code>{server_name}</code> (ID {agent_id})\n\n"
            f"📋 <b>Retorno:</b>\n<code>{output}</code>"
        )
        keyboard = [[InlineKeyboardButton("🔙 Menu Principal", callback_data="menu_main")]]
        await query.edit_message_text(text, reply_markup=InlineKeyboardMarkup(keyboard), parse_mode="HTML")


async def cancel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    await update.message.reply_text("Operação cancelada.")
    return ConversationHandler.END


def main():
    application = Application.builder().token(TELEGRAM_TOKEN).build()

    conv_handler = ConversationHandler(
        entry_points=[
            CommandHandler(["start", "help", "menu"], start),
            CallbackQueryHandler(handle_callback),
        ],
        states={
            WAIT_SERVICE_NAME: [
                MessageHandler(filters.TEXT | filters.COMMAND, process_service_name)
            ],
            WAIT_BLOCK_IP: [
                MessageHandler(filters.TEXT | filters.COMMAND, process_block_ip)
            ],
            WAIT_UNBLOCK_IP: [
                MessageHandler(filters.TEXT | filters.COMMAND, process_unblock_ip)
            ],
            CONFIRM_ACTION: [
                CallbackQueryHandler(handle_confirmation)
            ]
        },
        fallbacks=[
            CommandHandler("cancelar", cancel),
            CallbackQueryHandler(handle_callback)
        ],
    )

    application.add_handler(conv_handler)

    logger.info("Bot iniciado com suporte a Reboot de Servidor.")
    application.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
