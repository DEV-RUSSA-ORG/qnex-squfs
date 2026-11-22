#!/usr/bin/env bash
# gf2sum.sh — GF(2)-свертка файла (XOR-fold байт по позициям mod 8 -> hex64).
# Дешевый детектор миграции символов рядом с HMAC-подписью карточек bus
# (подсказка Повелителя Роя; CHG-2026-11-22, A0000).
# Использование: gf2sum.sh FILE...  ->  "<hex64>  <path>"
set -euo pipefail
for f in "$@"; do
  cnt=0
  declare -a x=(0 0 0 0 0 0 0 0)
  while read -r -d ' ' -a row 2>/dev/null || [ ${#row[@]} -gt 0 ]; do
    for b in "${row[@]}"; do
      [ -z "$b" ] && continue
      i=$((cnt % 8)); x[i]=$(( x[i] ^ b )); cnt=$((cnt + 1))
    done
    row=()
  done < <(od -An -v -tu1 "$f")
  h=""
  for i in 0 1 2 3 4 5 6 7; do h+=$(printf '%02x' "${x[i]}"); done
  printf '%s  %s\n' "$h" "$f"
done
