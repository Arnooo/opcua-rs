# `opcua-rs` command line

OPC UA client for the terminal: discovery, browsing, reading, writing, methods, subscriptions,
events, history, certificates, and a packet decoder (node-opcua-packet-analyzer). Crate
`opcua-rs-cli`, built on `opcua-rs-client`.

```sh
cargo install --path crates/opcua-rs-cli      # installs the command `opcua-rs`
opcua-rs --help
```

```sh
opcua-rs endpoints opc.tcp://plc:4840
opcua-rs browse    opc.tcp://plc:4840 /Objects/2:Boiler
opcua-rs crawl     opc.tcp://plc:4840 /Objects/2:Boiler --values --depth 4
opcua-rs read      opc.tcp://plc:4840 "ns=2;s=Level" alias:TT-101
opcua-rs write     opc.tcp://plc:4840 "ns=2;s=SetPoint" 12.5
opcua-rs call      opc.tcp://plc:4840 /Objects/2:Boiler Fill volume=10 "tags=[a,b]"
opcua-rs subscribe opc.tcp://plc:4840 "ns=2;s=Level" --interval 200 -n 10
opcua-rs subscribe opc.tcp://plc:4840 "ns=2;s=Level" --aggregate Average --processing 60000
opcua-rs events    opc.tcp://plc:4840 --severity 500 --conditions
opcua-rs history   opc.tcp://plc:4840 "ns=2;s=Level" --start -24h --aggregate Maximum --processing 3600000
opcua-rs decode    capture.bin
```

## Commands

| Command | |
|---|---|
| `discover URL` | servers known by a server or a discovery server (FindServers) |
| `endpoints URL` | endpoints: policy, mode, level, user tokens, certificate thumbprint |
| `browse URL [NODE]` | references of a node (`--references TYPE`, `--both`, `--max`) |
| `crawl URL [NODE]` | tree below a node (`--depth` 10, `--max-nodes` 10 000, `--values`, `--references`) |
| `read URL NODE...` | an attribute (`--attribute`, default Value) or all of them (`--all`); `--range 0:3` |
| `write URL NODE VALUE` | value converted to the type of the variable, or `--type Double` |
| `call URL OBJECT METHOD [NAME=VALUE...]` | arguments checked against the InputArguments first |
| `subscribe URL NODE...` | changes, or an `--aggregate`; until Ctrl-C, `-n COUNT` or `--duration SECONDS` |
| `events URL [NODE]` | events of the Server object or of a notifier; `--conditions` starts with the current alarms |
| `history URL NODE` | raw values or an `--aggregate`; `--start`, `--end`, `--max` |
| `pki create\|list\|trust\|reject` | certificates, see below |
| `decode [FILE]` | packet analyser, see below |

**Nodes**: a NodeId (`ns=2;s=Pump`, `i=2258`), a standard name (`ObjectsFolder`,
`Server_ServerStatus`), a browse path from the root (`/Objects/2:Pump.2:Speed`), or an alias name
(`alias:TT-101`).

**Values**: `1.5`, `true`, text, `[1,2,3]` for arrays (no comma inside a text), dates
`2026-01-31T12:00:00Z`, byte strings `0x0A0B`, status codes `BadTimeout`. Everything else in the OPC
UA JSON encoding: `json:{"UaType":11,"Value":1.5}`.

**Times** (`history`): a date, `now`, or `-90s`, `-15m`, `-24h`, `-7d` before now.

`--json` prints one JSON document per line; values use the Compact encoding of OPC 10000-6 §5.4.

## Exit codes

| Code | |
|---|---|
| 0 | success (also when the reader of the output stops, `\| head`) |
| 1 | the server refused an operation, or a value has a bad status |
| 2 | invalid arguments, value or file |
| 3 | server unreachable, connection lost, timeout |
| 4 | certificate, security or user refused |

Results go to the standard output, warnings and errors to the standard error output.

## Security

* `--policy auto` (default) takes the best endpoint offered and **never** an unprotected one;
  `--policy None` accepts it explicitly. `--policy Basic256Sha256 --mode Sign` for a given one.
* **Unknown server certificates are refused** (exit code 4). The certificate is kept in the PKI
  folder and the message gives its thumbprint and the command that trusts it, to run after having
  compared the thumbprint with the one of the server:

  ```text
  error: the certificate of the server is not trusted; no session was opened.
    subject:    CN=...
    thumbprint: 3f0c...
  Compare the thumbprint with the one given by the administrator of the server. If it is the same:
    opcua-rs pki trust 3f0c...
  ```

  There is no option to accept any certificate.
* The host name of the URL must be in the certificate; `--any-host-name` disables this check only.
* **The identity is never an argument** (other users of the machine see the arguments of a
  command). Anonymous by default; else environment variables, completed by a prompt when the
  standard input is a terminal or with `--login`:

  | Variable | |
  |---|---|
  | `OPCUA_RS_USER`, `OPCUA_RS_PASSWORD` | user name and password |
  | `OPCUA_RS_USER_CERT`, `OPCUA_RS_USER_KEY` | X.509 user: certificate (DER or PEM) and private key (PEM) files |
  | `OPCUA_RS_PKI` | PKI folder, like `--pki` |

  A password is not sent in clear: `--policy None` works with the servers that ask for its
  encryption, and their certificate is then verified.
* Text received from a server is **sanitised**: control characters (escape sequences), bidirectional
  and invisible characters are printed as `\u{1b}` (`\u001b` in JSON).

`pki` works on `--pki DIR` (default `$XDG_CONFIG_HOME/opcua-rs/pki` or `~/.config/opcua-rs/pki`), with
the layout of [API-crypto](API-crypto.md):

```sh
opcua-rs pki create [--application-uri URI] [--ecc nistP256]   # done by the first connection anyway
opcua-rs pki list
opcua-rs pki trust  3f0c1a2b      # thumbprint, 8 characters at least, or a DER / PEM file
opcua-rs pki reject 3f0c1a2b
```

## `decode`

Explains the OPC UA TCP messages of a capture: message header, security header, sequence header,
service and its fields. The input is a file or the standard input:

* the bytes of a TCP stream (`--format raw`), several messages and chunked ones included. With
  tshark: `tshark -r x.pcapng -Y opcua -T fields -e tcp.payload | opcua-rs decode`;
* hexadecimal text (`--format hex`, or `--hex TEXT`): digits, or the output of `xxd`, `hexdump -C`
  and Wireshark ("Copy as Hex Dump");
* a service alone, without its transport headers.

pcap files are not read. Encrypted messages (mode SignAndEncrypt, OpenSecureChannel with a policy)
show their headers only; for signed ones, `--signature 32` removes the signature. `--headers` leaves
the services out, `--max-body` limits their text. A capture may hold passwords sent in clear by other
clients: `decode` prints them.

Limits: 64 MiB of input, 64 MiB of decoded memory per message, 100 000 messages.

## Tests

`cargo test -p opcua-rs-cli` runs the binary against an in-process server;
`tests/interop/scenarios/tools/run.mjs` against node-opcua 2.197.1; fuzz target `decode`.
