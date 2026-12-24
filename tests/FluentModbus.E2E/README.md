# End-to-end tests

These tests run the library in its own process (`tests/FluentModbus.E2E.Host`) and talk to it with
programs that are not this library:

| Counterpart | Used for |
|---|---|
| `pymodbus` client | reads and writes against our server, role-based rejection |
| `pymodbus` server | our client against a foreign server |
| `openssl s_client` | TLS version, cipher suite, client certificate requirement, bytes on the wire |

## Requirements

- Python with `pymodbus` 3.13 or later (`pip install --require-hashes -r tests/FluentModbus.E2E/requirements.txt` installs the version the CI uses). The interpreter is started as `python3`, on Windows as `python`; set `FLUENTMODBUS_E2E_PYTHON` to use another one.
- `openssl` 3 or later on the path (on Windows for example the one that comes with Git for Windows)

A test whose counterpart is missing is reported as skipped. Set `FLUENTMODBUS_E2E_REQUIRE_TOOLS=1`
to make a missing counterpart fail the test instead; CI does this.

## Running

```
dotnet build tests/FluentModbus.E2E/FluentModbus.E2E.csproj
DOTNET_ROLL_FORWARD=LatestMajor dotnet test --no-build tests/FluentModbus.E2E/FluentModbus.E2E.csproj
```

Certificates are generated for every test class and written to a temporary directory that is
deleted afterwards. Every server gets a free loopback port.

## Notes on the counterparts

- pymodbus treats unit identifier 0 as broadcast and does not answer it; our client therefore
  uses unit 1 against it.
- pymodbus does not pass the host name to the TLS layer, so its client cannot check the server name.
- Python 3.13 verifies certificates strictly: certificates below the root need the subject and
  authority key identifier extensions, and a CA needs the key usage extension.
