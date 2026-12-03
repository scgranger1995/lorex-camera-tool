#!/bin/zsh
cd "${0:A:h}"
( sleep 1.2; open "http://localhost:8787/" ) &
exec python3 server.py "$@"
