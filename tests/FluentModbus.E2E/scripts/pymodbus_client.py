#!/usr/bin/env python3
"""Foreign Modbus client (pymodbus) for the end-to-end tests.

Connects with TLS and a client certificate, executes the given operations and prints one line per
operation. Operations: read:<addr>:<count>  write:<addr>:<value>  writemulti:<addr>:<v1,v2,..>
readwrite:<raddr>:<rcount>:<waddr>:<v1,v2,..>

The Modbus/TCP Security specification keeps the MBAP header inside the TLS tunnel; pymodbus' TLS
framer does the same.
"""
import argparse
import logging
import ssl
import sys

from pymodbus.client import ModbusTlsClient

logging.basicConfig(level=logging.ERROR)

parser = argparse.ArgumentParser()
parser.add_argument("--port", type=int, required=True)
parser.add_argument("--ca", required=True)
parser.add_argument("--cert")
parser.add_argument("--key")
parser.add_argument("--host", default="localhost")
parser.add_argument("--unit", type=int, default=0)
parser.add_argument("ops", nargs="*")
args = parser.parse_args()

context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=args.ca)
context.minimum_version = ssl.TLSVersion.TLSv1_2

# pymodbus does not hand the host name to the TLS layer, so the name cannot be checked here. The
# certificate chain is still verified against the given CA.
context.check_hostname = False

if args.cert:
    context.load_cert_chain(args.cert, args.key)

client = ModbusTlsClient(args.host, port=args.port, sslctx=context, timeout=5, retries=0)

try:
    connected = client.connect()
except Exception as error:  # noqa: BLE001 - every failure is reported to the test
    print(f"CONNECT-ERR {type(error).__name__}: {error}")
    sys.exit(2)

if not connected:
    print("CONNECT-ERR not connected")
    sys.exit(2)

print("READY")

for op in args.ops:
    parts = op.split(":")

    try:
        if parts[0] == "read":
            result = client.read_holding_registers(int(parts[1]), count=int(parts[2]), device_id=args.unit)
        elif parts[0] == "write":
            result = client.write_register(int(parts[1]), int(parts[2]), device_id=args.unit)
        elif parts[0] == "writemulti":
            result = client.write_registers(int(parts[1]), [int(v) for v in parts[2].split(",")], device_id=args.unit)
        elif parts[0] == "readwrite":
            result = client.readwrite_registers(
                read_address=int(parts[1]), read_count=int(parts[2]),
                write_address=int(parts[3]), values=[int(v) for v in parts[4].split(",")], device_id=args.unit)
        else:
            print("ERR unknown operation")
            continue
    except Exception as error:  # noqa: BLE001
        print(f"ERR {type(error).__name__}: {error}")
        continue

    if result.isError():
        print(f"MODBUS-ERR {getattr(result, 'exception_code', '?')}")
    elif parts[0] in ("read", "readwrite"):
        print("OK " + ",".join(str(v) for v in result.registers))
    else:
        print("OK")

client.close()
