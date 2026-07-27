#!/bin/bash
# Script de Reboot do Sistema Operacional via Wazuh Active Response

# Executa o reboot imediatamente em segundo plano
/sbin/shutdown -r now &
