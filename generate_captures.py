# Create offline synthetic test captures

# Imports
from scapy.all import RadioTap, Dot11, Dot11Beacon, Dot11Elt, Dot11Deauth, Dot11Disas, wrpcap
from pathlib import Path

# Synthetic wireless network info
AP_MAC = "02:00:00:00:00:01"
CLIENT_MAC = "02:00:00:00:00:02"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"

SSID = "WIDS-Test-Network"

# Fixed starting timestamp for ease of reproducibility
START_TIME = 1700000000.0

# Dev capture output location
OUTPUT_PATH = Path("captures/development/dev_capture.pcap")


def create_beacon(timestamp):
    packet = (
        RadioTap()
        / Dot11(
            type=0,
            subtype=8,
            addr1=BROADCAST_MAC,
            addr2=AP_MAC,
            addr3=AP_MAC
        )
        / Dot11Beacon() / Dot11Elt(ID="SSID", info=SSID.encode())
    )

    packet.time = timestamp

    return packet


def create_deauth(timestamp, reason=3):
    packet = (
        RadioTap()
        / Dot11(
            type=0,
            subtype=12,
            addr1=CLIENT_MAC,
            addr2=AP_MAC,
            addr3=AP_MAC
        )
        / Dot11Deauth(reason=reason)
    )

    packet.time = timestamp

    return packet


def create_disassoc(timestamp, reason=8):
    packet = (
        RadioTap()
        / Dot11(
            type=0,
            subtype=10,
            addr1=CLIENT_MAC,
            addr2=AP_MAC,
            addr3=AP_MAC
        )
        / Dot11Disas(reason=reason)
    )

    packet.time = timestamp

    return packet


def main():
    packets = []

    # Generate 10 beacon frames
    for i in range(10):
        timestamp = START_TIME + (i * 0.1)
        packets.append(create_beacon(timestamp))


    # Generate sample deauth frames
    packets.append(create_deauth(START_TIME + 2.0))
    packets.append(create_deauth(START_TIME + 4.0))

    # Generate sample disassoc frames
    packets.append(create_disassoc(START_TIME + 6.0))
    packets.append(create_disassoc(START_TIME + 8.0))

    # Ensure output directory exists
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    # Save packets to pcap
    wrpcap(str(OUTPUT_PATH), packets)

    print(f"Capture saved to: {OUTPUT_PATH}")
    print(f"Total packets generated: {len(packets)}")


if __name__ == "__main__":
    main()