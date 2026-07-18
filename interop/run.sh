#!/usr/bin/env bash
# Runs the cross-implementation interop tests:
#   Scenario 1: Go server (simonvetter/modbus)  <-  C# client (FluentModbus)   [operator + reader]
#   Scenario 2: C# server (FluentModbus)         <-  Go client (simonvetter/modbus)
set -uo pipefail
cd "$(dirname "$0")"

DC="docker compose"
fail=0

cleanup() { $DC down --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "== generating certificates =="
./gen-certs.sh

echo "== building images =="
$DC build || { echo "BUILD FAILED"; exit 1; }

echo
echo "== Scenario 1: Go server  <-  C# client =="
$DC up -d go-server
sleep 3

echo "-- operator (expect read+write PASS) --"
$DC run --rm dotnet-client
[ $? -eq 0 ] || { echo ">> scenario 1 operator FAILED"; fail=1; }

echo "-- reader (expect read OK, write denied) --"
$DC run --rm -e ROLE=reader dotnet-client
[ $? -eq 0 ] || { echo ">> scenario 1 reader FAILED"; fail=1; }

$DC stop go-server >/dev/null 2>&1

echo
echo "== Scenario 2: C# server  <-  Go client =="
$DC up -d dotnet-server
sleep 3

$DC run --rm go-client
[ $? -eq 0 ] || { echo ">> scenario 2 FAILED"; fail=1; }

$DC stop dotnet-server >/dev/null 2>&1

echo
echo "== Scenario 3: pymodbus server  <-  C# client (transport + mutual TLS) =="
$DC up -d py-server
sleep 4

$DC run --rm -e HOST=py-server dotnet-client
[ $? -eq 0 ] || { echo ">> scenario 3 FAILED"; fail=1; }

$DC stop py-server >/dev/null 2>&1

echo
echo "== Scenario 4: C# server  <-  pymodbus client (transport + mutual TLS) =="
$DC up -d dotnet-server
sleep 3

$DC run --rm py-client
[ $? -eq 0 ] || { echo ">> scenario 4 FAILED"; fail=1; }

$DC stop dotnet-server >/dev/null 2>&1

echo
if [ "$fail" -eq 0 ]; then
    echo "===================="
    echo " INTEROP: ALL PASSED"
    echo "===================="
else
    echo "===================="
    echo " INTEROP: FAILURES"
    echo "===================="
fi
exit $fail
