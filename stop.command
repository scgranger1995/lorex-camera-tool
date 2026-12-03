#!/bin/zsh
# Stop the Lorex Camera Tool server (and its decoders) cleanly.
P=$(lsof -nP -iTCP:8787 -sTCP:LISTEN -t); [[ -n "$P" ]] && kill $P && echo "stopped server $P" || echo "server not running"
