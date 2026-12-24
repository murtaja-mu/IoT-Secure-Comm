import json
import os
import random
import ssl
import sys
import time
from pathlib import Path
import paho.mqtt.client as mqtt
from paho.mqtt import MQTTException
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

sys.path.append(str(Path(__file__).resolve().parent.parent))
from config.shared_config import (
    BROKER_HOST,
    CA_CERT,
    SECURE_PORT,
    SHARED_KEY,
    TOPIC,
)

cipher = ChaCha20Poly1305(SHARED_KEY)

SENSORS = [
    {"sensor_id": "Temp_01", "type": "Temperature", "unit": "C"},
    {"sensor_id": "Hum_01", "type": "Humidity", "unit": "%"},
    {"sensor_id": "Motion_01", "type": "Motion", "unit": "state"},
]


def generate_reading(sensor):
    if sensor["type"] == "Temperature":
        val = f"{round(random.uniform(21.0, 34.5), 1)} C"
    elif sensor["type"] == "Humidity":
        val = f"{round(random.uniform(35.0, 65.0), 1)} %"
    else:
        val = random.choice(["Detected", "Clear"])

    return {
        "sensor_id": sensor["sensor_id"],
        "type": sensor["type"],
        "value": val,
        "timestamp": time.time(),
    }


def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code == 0:
        print(f"[+] Sensors connected securely via TLS on port {SECURE_PORT}\n" + "-" * 55)
    else:
        print(f"[-] Connection failed with code: {reason_code}")


def main():
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="IoT_Sensor_Node")
    client.on_connect = on_connect
    loop_started = False
    connected = False

    print("[*] Starting Virtual IoT Sensors...")
    try:
        client.tls_set(ca_certs=CA_CERT, tls_version=ssl.PROTOCOL_TLS_CLIENT)
        client.connect(BROKER_HOST, SECURE_PORT, keepalive=60)
        connected = True
        client.loop_start()
        loop_started = True

        while True:
            sensor = random.choice(SENSORS)
            reading = generate_reading(sensor)
            plaintext = json.dumps(reading).encode("utf-8")

            
            nonce = os.urandom(12)
            ciphertext = cipher.encrypt(nonce, plaintext, None)
            secure_payload = nonce + ciphertext

            publish_result = client.publish(TOPIC, secure_payload, qos=1)
            if publish_result.rc != mqtt.MQTT_ERR_SUCCESS:
                print(f"[!] Publish failed ({mqtt.error_string(publish_result.rc)})")
                continue

            print(
                f"[SENT] {reading['sensor_id']} ({reading['type']}): {reading['value']} "
                f"| Encrypted Size: {len(secure_payload)} bytes"
            )
            time.sleep(3)
    except KeyboardInterrupt:
        print("\n[*] Stopping sensors...")
    except (OSError, ValueError, MQTTException) as exc:
        print(f"[!] Broker connection or publish error ({type(exc).__name__}: {exc})")
    finally:
        if loop_started:
            client.loop_stop()
        if connected:
            client.disconnect()


if __name__ == "__main__":
    main()
