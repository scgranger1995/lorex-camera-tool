#!/bin/sh
# Home Assistant add-on entrypoint: serve on the ingress port, keep camera logins in /data.
exec python3 /app/server.py --lan --port 8099 --data /data
