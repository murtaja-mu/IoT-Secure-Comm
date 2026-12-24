import json
import ssl
import sys
import time
import urllib.request
from pathlib import Path
import paho.mqtt.client as mqtt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

sys.path.append(str(Path(__file__).resolve().parent.parent))
from config.shared_config import (
    BROKER_HOST,
    CA_CERT,
    DASHBOARD_URL,
    MAX_MSG_AGE_SECONDS,
    SECURE_PORT,
    SHARED_KEY,
    TOPIC,
)

cipher = ChaCha20Poly1305(SHARED_KEY)
seen_nonces = {}


def forward_to_dashboard(data):
    try:
        req = urllib.request.Request(
            DASHBOARD_URL,
            data=json.dumps(data).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=1)
    except (OSError, TimeoutError, ValueError) as exc:
        print(f"[WARN] Dashboard unreachable ({DASHBOARD_URL}): {exc}")


def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code == 0:
        print(f"[+] Connected securely via TLS to Broker on port {SECURE_PORT}")
        client.subscribe(TOPIC)
        print(f"[*] Subscribed to topic: {TOPIC}\n" + "-" * 55)
    else:
        print(f"[-] Connection failed with code: {reason_code}")


def on_message(client, userdata, msg):
    now = time.time()
    for nonce, received_time in list(seen_nonces.items()):
        if now - received_time > MAX_MSG_AGE_SECONDS:
            del seen_nonces[nonce]

    try:
        raw_payload = msg.payload
        if len(raw_payload) < 13:
            print("[!] Rejected: Malformed or too short payload.")
            return

        nonce = raw_payload[:12]
        ciphertext = raw_payload[12:]

        if nonce in seen_nonces:
            print("[!] SECURITY ALERT: Replay attack detected (duplicate nonce)")
            return

        decrypted_bytes = cipher.decrypt(nonce, ciphertext, None)
        data = json.loads(decrypted_bytes.decode("utf-8"))

        msg_age = now - data["timestamp"]
        if msg_age > MAX_MSG_AGE_SECONDS or msg_age < -2:
            print(f"[!] REPLAY ATTACK BLOCKED: Message age is {msg_age:.2f}s")
            return

        seen_nonces[nonce] = now
        print(
            f"[OK] Sensor: {data['sensor_id']} | "
            f"Type: {data['type']} | "
            f"Value: {data['value']} | "
            f"Latency: {msg_age*1000:.1f}ms"
        )
        forward_to_dashboard(data)

    except InvalidTag as exc:
        print(f"[!] SECURITY ALERT: Decryption or integrity check failed ({exc})")
    except json.JSONDecodeError as exc:
        print(f"[!] SECURITY ALERT: Malformed JSON payload ({exc})")
    except (ValueError, KeyError, TypeError) as exc:
        print(f"[!] SECURITY ALERT: Malformed payload ({exc})")
    except Exception as exc:
        print(f"[!] SECURITY ALERT: Unexpected processing error ({type(exc).__name__}: {exc})")


def main():
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="IoT_Main_Server")
    client.tls_set(ca_certs=CA_CERT, tls_version=ssl.PROTOCOL_TLS_CLIENT)
    client.on_connect = on_connect
    client.on_message = on_message
    connected = False

    print("[*] Starting Secure IoT Server...")
    try:
        client.connect(BROKER_HOST, SECURE_PORT, keepalive=60)
        connected = True
        client.loop_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping secure IoT server...")
    finally:
        if connected:
            client.disconnect()


if __name__ == "__main__":
    main()
