#!/bin/bash
LOCAL=$(dirname $0)
cd $LOCAL
read INPUT_JSON

# Extrai o IP do payload JSON ou do parametro $3
IP=$(echo "$INPUT_JSON" | grep -oP '"srcip":"[^"]+' | cut -d'"' -f4)
if [ -z "$IP" ]; then IP=$3; fi

if [ -n "$IP" ]; then
  iptables -D INPUT -s "$IP" -j DROP 2>/dev/null
  iptables -D wazuh-calls -s "$IP" -j DROP 2>/dev/null
  firewall-cmd --remove-rich-rule="rule family='ipv4' source address='$IP' drop" 2>/dev/null
  echo "$(date) - Desbloqueado IP: $IP" >> /var/ossec/logs/active-responses.log
fi
