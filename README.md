# IoT Secure Communication

A defense-in-depth IoT telemetry demonstration built for cybersecurity governance and IoT security study at the University of Basrah. The project demonstrates authenticated TLS transport, application-layer ChaCha20-Poly1305 encryption, replay protection, and an adversary simulation.

## Benchmark Highlights

- Mean telemetry latency: **1.35 ms**
- MQTT packet size: **122–127 B**
- ChaCha20-Poly1305 application-layer overhead: **28 B**
- Attack rejection: **100%** in the supplied evidence set

## Architecture
 
```mermaid
flowchart LR
    S[sensors.py<br/>Virtual telemetry]
    M[Mosquitto<br/>TLS v1.3 :8883]
    X[server.py<br/>ChaCha20-Poly1305<br/>Anti-Replay]
    N[Node-RED<br/>Dashboard :1880/ui]
    R[rogue_sensor.py<br/>Adversary simulation]

    S -->|Nonce + ciphertext| M
    M -->|Encrypted MQTT| X
    X -->|Verified JSON| N
    R -.->|Test 1: untrusted TLS| M
    M -.->|Blocked: TLS error| R
    R -.->|Test 2: forged plaintext| M
    M -.->|Forwarded to topic| X
    X -.->|Dropped: SECURITY ALERT| X
```

## Security Architecture

| Layer | Control | Threat mitigated |
| :--- | :--- | :--- |
| 1. MQTT transport | TLS v1.3 with a locally trusted CA | Passive interception and server impersonation |
| 2. Application payload | ChaCha20-Poly1305 with a 256-bit shared key | Payload disclosure and integrity tampering |
| 3. Freshness | Timestamp validation and in-memory nonce replay cache | Replay and stale-message attacks |
| 4. Observability | Verified telemetry forwarding to Node-RED | Operational visibility and dashboard separation |

The supplied broker configuration intentionally uses `allow_anonymous true` so the rogue-sensor payload-injection test can publish without MQTT credentials. Production deployments should replace this with mutual TLS client certificates and broker ACLs.

## Prerequisites

- Ubuntu, WSL, or Kali Linux
- Python 3.12+
- Eclipse Mosquitto and `mosquitto-clients`
- OpenSSL
- Node.js/npm and Node-RED with `node-red-dashboard`

## Quick Start

Run commands from the repository root.

```bash
git clone <repository-url>
cd IoT_Secure_Comm

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
openssl rand -hex 32
```

Copy the generated 64-character hex value into `IOT_SHARED_KEY=` in `.env`. The application rejects missing or malformed keys.

Generate a fresh local PKI:

```bash
./scripts/generate_certs.sh
```

The script creates `certs/ca.key`, `certs/ca.crt`, `certs/server.key`, and `certs/server.crt`, sets private-key permissions to `600`, removes temporary files, and verifies the server chain.

## Running the System

Open four terminals in the repository root.

### Terminal 1 — Mosquitto

```bash
mosquitto -c config/mosquitto.conf -v
```

Mosquitto must start from the repository root because `config/mosquitto.conf` uses relative `certs/...` paths.

### Terminal 2 — Node-RED

```bash
node-red
```

Open `http://127.0.0.1:1880`, press `Ctrl+I`, and import `config/nodered_dashboard.json`. The dashboard UI is available at `http://127.0.0.1:1880/ui`.

### Terminal 3 — Secure server

```bash
source venv/bin/activate
python3 src/server.py
```

### Terminal 4 — Virtual sensors

```bash
source venv/bin/activate
python3 src/sensors.py
```

The server prints `[OK]` lines for authenticated, fresh telemetry. If Node-RED is offline, the server continues running and prints a non-fatal `[WARN] Dashboard unreachable (...)` line.

## Adversary Simulation

With Mosquitto and `src/server.py` running:

```bash
source venv/bin/activate
python3 src/rogue_sensor.py
```

Expected outcomes:

- Test 1: `[BLOCKED] TLS Handshake rejected untrusted sensor`
- Test 2: `src/server.py` prints `[!] SECURITY ALERT: Malformed payload (...)` because the forged plaintext cannot be decrypted as ChaCha20-Poly1305 ciphertext

## Forensic Evidence

![Plaintext MQTT capture](evidence/screenshots/01_plaintext_capture.png)

Plaintext capture showing the telemetry format before application-layer encryption.

![Rogue attack blocked](evidence/screenshots/02_rogue_attack_blocked.png)

Rogue-sensor test output and server-side rejection.

![Wireshark plaintext MQTT](evidence/screenshots/03_wireshark_plaintext_mqtt.png)

Wireshark view of plaintext MQTT telemetry.

![Wireshark encrypted TLS](evidence/screenshots/04_wireshark_encrypted_tls.png)

Wireshark view of encrypted TLS transport.

The corresponding packet traces are retained in `evidence/01_plaintext_capture.pcapng` and `evidence/02_encrypted_capture.pcapng`.

## Troubleshooting

- **`IOT_SHARED_KEY` error:** Copy `.env.example` to `.env`, then run `openssl rand -hex 32` and paste the generated value into `IOT_SHARED_KEY=`.
- **Mosquitto cannot find certificates:** Start Mosquitto from the repository root.
- **TLS handshake fails:** Re-run `./scripts/generate_certs.sh`, verify `certs/server.crt` with `openssl verify -CAfile certs/ca.crt certs/server.crt`, and confirm the broker is listening on port 8883.
- **Dashboard warning:** Node-RED is optional. The server continues processing telemetry when the dashboard endpoint is unavailable.
- **Paho callback errors:** Confirm `paho-mqtt==2.2.0` is installed from `requirements.txt`.

## License

MIT License. Copyright 2026 Murtaja Haider & Ali Munther.
