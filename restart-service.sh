#!/bin/bash
LOCAL=$(dirname $0)
cd $LOCAL

read INPUT_JSON
SERVICE=$(echo "$INPUT_JSON" | grep -oP '"srcip":"\K[^"]+')

if [ -z "$SERVICE" ]; then
    SERVICE=$3
fi

if [ -n "$SERVICE" ]; then
    /bin/systemctl restart "$SERVICE" >> /var/ossec/logs/active-responses.log 2>&1
fi

