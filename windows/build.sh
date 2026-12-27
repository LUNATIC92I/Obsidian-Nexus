#!/usr/bin/env sh
# Builds windows/dist/ONX-Installer.exe (needs Go 1.24+; runs on Linux, macOS or Windows).
# The icon and version resource (launcher/rsrc_windows_amd64.syso) is regenerated from launcher/winres with:
#   cd windows/launcher && go run github.com/tc-hib/go-winres@v0.3.3 make --arch amd64
set -eu
cd "$(dirname "$0")/launcher"
mkdir -p ../dist
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o ../dist/ONX-Installer.exe .
echo "built windows/dist/ONX-Installer.exe"
