
## Т1 — аудит ai.lan (15:03 UTC) + GPU/инференс-тесты
- podman 4.9.3 / crun 1.14.1 / conmon 2.1.10 / netavark / pasta+slirp4netns / overlay / subuid sarm:100000:65536
- nvidia-container-toolkit УСТАНОВЛЕН (nvidia-ctk, 4 пкг) → GPU в rootless-контейнере: WORKS (nvidia-smi -L в ctr → Tesla P100-PCIE-16GB)
- GPU: P100 16GB, CC 6.0, drv 580.178.04; до инференса 0MiB/0%, после: 3381MiB/89%
- ollama 0.40.16, слушает *:11434; OpenAI-совместимый API РАБОТАЕТ: /v1/models → qwen3:4b, qwen3:8b, deepseek-r1:8b, nomic-embed-text; /v1/chat/completions (qwen3:4b) — генерация ок (40 токенов, finish_reason=length)
- ресурсы: 32 CPU, 251GB RAM, /mnt/array 7.2T свободно; /mnt/array/qnex/llm: checkpoints datasets models qnex_ai vllm-configs
- ВЫВОД: собственный LLM-инференс Разума Улья ДОСТИГНУТ (ollama OpenAI-compat, GPU); vLLM-native отложен (CC 6.0 < требуемого 7.0 для vLLM≥0.3; путь — vllm 0.2.x+cu121 либо GPU-апгрейд)
