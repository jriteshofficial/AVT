#!/bin/bash
# Sends new log lines from this machine to AVT, so AVT can watch it. Use it on systems you are responsible for.
#   ./send-logs.sh NAME            new SSH log lines of this Linux machine
#   some-command | ./send-logs.sh NAME -     any other lines, one per line
# NAME is the device's name in AVT; add the device there first.
# ~/.avt-send holds the two secrets (chmod 600):
#   user = "avt:THE GATE PASSWORD"
#   header = "X-Ingest-Key: THE INGEST KEY"
URL=${AVT_URL:-http://127.0.0.1:8080}
CONF=${AVT_SEND:-$HOME/.avt-send}
[ -n "$1" ] || { echo "usage: $0 NAME [-]" >&2; exit 2; }
[ -r "$CONF" ] || { echo "$CONF is missing; see the top of this file" >&2; exit 2; }
clean() { printf %s "$1" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g'; }
name=$(clean "$1")
journal=journalctl
id -nG | grep -qwE "root|adm|systemd-journal" || journal="sudo journalctl" # others may not read the system log
if [ "$2" = - ]; then cat; else $journal -f -n0 -o cat -u ssh -u sshd; fi | while IFS= read -r line; do
  code=$(curl -s -m 15 -K "$CONF" ${AVT_HOST:+-H "Host: $AVT_HOST"} -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data-binary "{\"asset\":\"$name\",\"src\":\"log\",\"msg\":\"$(clean "$line")\"}" "$URL/api/ingest")
  [ "$code" = 200 ] || echo "not sent ($code): $line" >&2
done
