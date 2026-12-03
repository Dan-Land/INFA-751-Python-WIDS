# Read captures and extract relevant frame info
from scapy.all import PcapReader, Dot11, Dot11Deauth, Dot11Disas
from pathlib import Path
from pprint import pprint

# IEEE 802.11 management frame ids
MANAGEMENT_TYPE = 0
DISASSOC_SUBTYPE = 10
DEAUTH_SUBTYPE = 12

FRAME_TYPES = {DISASSOC_SUBTYPE: "Disassociation", DEAUTH_SUBTYPE: "Deauthentication"}

def parse_packet(packet, packet_number, start_time):
    # ignore packets w/o an IEEE 802.11 layer
    if not packet.haslayer(Dot11):
        return None

    dot11 = packet[Dot11]

    # ignore non-management frames
    if dot11.type != MANAGEMENT_TYPE:
        return None

    # ignore unrelated management frames
    if dot11.subtype not in FRAME_TYPES:
        return None

    # determine protected flag status
    protected = bool(int(dot11.FCfield) & 0x40)

    # extract reason code
    reason_code = None

    if not protected:
        if packet.haslayer(Dot11Deauth):
            reason_code = packet[Dot11Deauth].reason
        elif packet.haslayer(Dot11Disas):
            reason_code = packet[Dot11Disas].reason

    # extract relevant packet info
    record = {
        "packet_number": packet_number,
        "timestamp": float(packet.time),
        "relative_time": float(packet.time - start_time),
        "subtype": int(dot11.subtype),
        "frame_type": FRAME_TYPES[dot11.subtype],
        "source": dot11.addr2,
        "destination": dot11.addr1,
        "bssid": dot11.addr3,
        "reason_code": reason_code,
        "sequence_number": int(dot11.SC) >> 4,
        "protected": protected
    }

    return record


def parse_capture(capture_path):
    records = []
    start_time = None
    end_time = None
    total_packets = 0

    # read packets individually from capture
    with PcapReader(str(capture_path)) as reader:
        for packet_number, packet in enumerate(reader, start=1):
            total_packets += 1

            # establish capture's starting timestamp
            if start_time is None:
                start_time = packet.time

            end_time = packet.time

            # parse individual packets
            record = parse_packet(packet, packet_number, start_time)

            # retain only relevant packet records
            if record is not None:
                records.append(record)

    # calc capture duration
    duration = 0.0

    if start_time is not None:
        duration = float(end_time - start_time)

    return {
        "total_packets": total_packets,
        "relevant_packets": len(records),
        "ignored_packets": total_packets - len(records),
        "duration": duration,
        "records": records
    }

def main():
    capture_path = Path("captures/development/dev_capture.pcap")

    # parse dev capture
    result = parse_capture(capture_path)

    # display capture stats
    print("=== Capture Summary ===")
    print(f"Total Packets: {result['total_packets']}")
    print(f"Relevant Packets: {result['relevant_packets']}")
    print(f"Ignored Packets: {result['ignored_packets']}")
    print(f"Capture Duration: {result['duration']:.2f} seconds")

    # display extracted packet info
    print("\n=== Parsed Packet Records ===")

    for record in result["records"]:
        pprint(record, sort_dicts=False)
        print()


if __name__ == "__main__":
    main()