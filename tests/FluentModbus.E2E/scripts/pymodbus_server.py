#!/usr/bin/env python3
"""Foreign Modbus server (pymodbus) for the end-to-end tests.

Listens with TLS, requires a client certificate signed by the given CA and serves 100 holding
registers; register 10 holds 4711.
"""
import argparse
import asyncio
import ssl

from pymodbus.server import ModbusTlsServer
from pymodbus.simulator import DataType, SimData, SimDevice

parser = argparse.ArgumentParser()
parser.add_argument("--port", type=int, required=True)
parser.add_argument("--ca", required=True)
parser.add_argument("--cert", required=True)
parser.add_argument("--key", required=True)
args = parser.parse_args()

context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=args.ca)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.verify_mode = ssl.CERT_REQUIRED
context.load_cert_chain(args.cert, args.key)

values = [0] * 100
values[10] = 4711

store = SimDevice(1, simdata=[SimData(0, values=values, datatype=DataType.REGISTERS)])


async def main():
    server = ModbusTlsServer(store, address=("127.0.0.1", args.port), sslctx=context)
    task = asyncio.create_task(server.serve_forever())
    await asyncio.sleep(0.3)
    print("READY", flush=True)
    await task


asyncio.run(main())
