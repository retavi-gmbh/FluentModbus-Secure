"""Interop peer built on pymodbus (a second, independent Modbus/TLS stack).

pymodbus defaults to a TLS framer that carries only the PDU (no MBAP header), which is NOT
wire-compatible with the Modbus Security spec. We therefore force the SOCKET framer, which keeps
the standard MBAP header inside the TLS tunnel (mbaps) so it interoperates with FluentModbus.

Note: pymodbus has no certificate-role authorization, so this scenario validates the TLS transport
and mutual authentication only, not the role-based authorization.
"""
import os
import ssl
import sys

from pymodbus import FramerType

CERT = "/certs"


def server_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(f"{CERT}/server.cert.pem", f"{CERT}/server.key.pem")
    ctx.load_verify_locations(f"{CERT}/ca.cert.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED  # mutual TLS
    return ctx


def client_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(f"{CERT}/client-operator.cert.pem", f"{CERT}/client-operator.key.pem")
    ctx.load_verify_locations(f"{CERT}/ca.cert.pem")
    ctx.check_hostname = False  # validated via the CA; hostname is not asserted here
    return ctx


def call(fn, *args):
    # pymodbus 3.7.x uses the 'slave' argument for the unit id; target unit 0 (the C# server
    # runs in single-zero-unit mode).
    return fn(*args, slave=0)


def run_server():
    import asyncio
    from pymodbus.server import StartAsyncTlsServer
    from pymodbus.datastore import ModbusServerContext, ModbusSlaveContext, ModbusSequentialDataBlock

    block = ModbusSequentialDataBlock(0, [0] * 100)
    block.setValues(10, [4711])  # holding register 10 = 4711
    # zero_mode=True so wire address N maps directly to datastore index N (no -1 offset).
    slave = ModbusSlaveContext(hr=block, zero_mode=True)
    context = ModbusServerContext(slaves=slave, single=True)

    print("[py-server] listening on :5802", flush=True)
    asyncio.run(StartAsyncTlsServer(
        context,
        address=("0.0.0.0", 5802),
        sslctx=server_ctx(),
        framer=FramerType.SOCKET,
    ))


def run_client():
    import asyncio
    from pymodbus.client import AsyncModbusTlsClient

    if os.environ.get("PYDEBUG"):
        from pymodbus import pymodbus_apply_logging_config
        pymodbus_apply_logging_config("DEBUG")

    host = os.environ.get("HOST", "127.0.0.1")

    async def main():
        client = AsyncModbusTlsClient(host, port=5802, sslctx=client_ctx(), framer=FramerType.SOCKET, timeout=10)
        await client.connect()

        for _ in range(10):
            if client.connected:
                break
            await asyncio.sleep(1)
        else:
            print("[py-client] FAIL: could not connect", flush=True)
            return 1
        print(f"[py-client] connected to {host}:5802", flush=True)

        rr = await client.read_holding_registers(10, count=1, slave=0)
        if rr.isError():
            print(f"[py-client] FAIL read: {rr}", flush=True)
            return 1
        print(f"[py-client] read holding[10] = {rr.registers[0]}", flush=True)
        if rr.registers[0] != 4711:
            print("[py-client] FAIL: expected 4711", flush=True)
            return 1

        wr = await client.write_register(20, 1234, slave=0)
        if wr.isError():
            print(f"[py-client] FAIL write: {wr}", flush=True)
            return 1
        rb = await client.read_holding_registers(20, count=1, slave=0)
        print(f"[py-client] wrote holding[20]=1234, read back {rb.registers[0]}", flush=True)
        if rb.registers[0] != 1234:
            print("[py-client] FAIL: round-trip mismatch", flush=True)
            return 1

        client.close()
        print("[py-client] PASS", flush=True)
        return 0

    sys.exit(asyncio.run(main()))


mode = os.environ.get("MODE")
if mode == "server":
    run_server()
elif mode == "client":
    run_client()
else:
    print("MODE must be 'server' or 'client'")
    sys.exit(2)
