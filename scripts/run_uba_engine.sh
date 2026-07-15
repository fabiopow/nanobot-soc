#!/bin/bash
# Script di automazione per UBA Engine
# Viene eseguito periodicamente per analizzare i log di autenticazione

cd /opt/nanobot
/usr/bin/python3 modules/uba_engine.py >> /opt/nanobot/logs/uba_engine.log 2>&1
