import json
import ssl
import sys
import time
from pathlib import Path
import paho.mqtt.client as mqtt
from paho.mqtt import MQTTException

sys.path.append(str(Path(__file__).resolve().parent.parent))
from config.shared_config import BROKER_HOST, CA_CERT, SECURE_PORT, TOPIC


def test_untrusted_tls():
    print("[Test 1] Rogue sensor attempting connection WITHOUT valid CA certificate...")
    rogue = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="Rogue_Untrusted_Node")
    connected = False
    try:
        rogue.tls_set(tls_version=ssl.PROTOCOL_TLS_CLIENT)
        rogue.connect(BROKER_HOST, SECURE_PORT, keepalive=10)
        connected = True
        print("[-] Unexpected: Connection succeeded!")
    except (OSError, ValueError, MQTTException) as exc:
        print(f"[BLOCKED] TLS Handshake rejected untrusted sensor: {type(exc).__name__}\n")
    finally:
        if connected:
            rogue.disconnect()


def test_fake_payload_injection():
    print("[Test 2] Rogue sensor attempting to inject unencrypted fake data...")
    rogue = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="Rogue_Injector_Node")
    loop_started = False
    connected = False
    try:
        rogue.tls_set(ca_certs=CA_CERT, tls_version=ssl.PROTOCOL_TLS_CLIENT)
        rogue.connect(BROKER_HOST, SECURE_PORT, keepalive=10)
        connected = True
        rogue.loop_start()
        loop_started = True
        time.sleep(1)

        fake_data = json.dumps({
            "sensor_id": "Temp_01",
            "type": "Temperature",
            "value": "999.9 C (HACKED)",
            "timestamp": time.time(),
        }).encode("utf-8")

        publish_result = rogue.publish(TOPIC, fake_data, qos=1)
        if publish_result.rc != mqtt.MQTT_ERR_SUCCESS:
            print(f"[!] Fake payload publish failed ({mqtt.error_string(publish_result.rc)})")
            return

        print("[SENT] Fake unencrypted payload published -> Check server.py terminal for alert!")
        time.sleep(1)
    except (OSError, ValueError, MQTTException) as exc:
        print(f"[!] Fake payload test failed ({type(exc).__name__}: {exc})")
    finally:
        if loop_started:
            rogue.loop_stop()
        if connected:
            rogue.disconnect()


if __name__ == "__main__":
    print("=== Starting Rogue Sensor Attack Simulation ===\n")
    test_untrusted_tls()
    test_fake_payload_injection()
