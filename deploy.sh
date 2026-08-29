#!/bin/bash
if [ "$#" -ge 1 ]; then
    rm -f srv
    if [ -d "$1/wasm" ]; then
        echo "Building WebAssembly module for $1/wasm"
        GOOS=js GOARCH=wasm go build -o "$1/wasm/main.wasm" -ldflags="-s -w" -trimpath "$1/wasm"
        du -h "$1/wasm/main.wasm"
    fi
    echo "Building server binary for $1"
    go build -o srv -ldflags="-s -w" -trimpath $1
    du -h srv
    echo "Deploying server to srv.sovv.net"
    ssh -t root@srv.sovv.net "killall -q srv || true"
    scp srv root@srv.sovv.net:/root/srv
    echo "Server deployed, starting..."
    echo "======================================================="
    ssh -t root@srv.sovv.net "cd /root && ./srv ${@:2}"
else
    echo "error: go module path missing"
fi