#!/bin/zsh
# Copy the app files into the add-on folder (Docker and git need real files, not symlinks).
cd "${0:A:h}" && cp server.py index.html lorex_camera_tool/ && echo "add-on files synced"
