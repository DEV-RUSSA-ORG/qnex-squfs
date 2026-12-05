#!/bin/bash
# l0-qubit-cycle.sh — цикл кубитных метрик роя: Р3 (N×N) + Р5 (GPU-эмбеддинг состояния).
# Вызывается qubit-swarm.timer (10 мин). Хост-инструмент.
set -u
/swarm/bin/l0-qubit-swarm.py
/swarm/bin/l0-qubit-embed.py
