# Implement observation windows and detection rules
from collections import defaultdict
from math import ceil
from pathlib import Path
from pprint import pprint
from packet_parser import parse_capture

# default detection params
DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW_SIZE = 2.0

def group_packets(records, window_size):
    grouped_packets = defaultdict(list)

    for record in records:
        bssid = record["bssid"]

        # ignore records w/o bssid
        if bssid is None:
            continue

        # determine observation window index
        window_index = int(record["relative_time"] // window_size)

        # group packets by BSSID and window index
        key = (bssid, window_index)

        grouped_packets[key].append(record)

    return grouped_packets


def detect_activity(capture_result, threshold=DEFAULT_THRESHOLD, window_size=DEFAULT_WINDOW_SIZE, observation_duration=None, monitored_bssids=None):
    # validate detection params
    if threshold < 1:
        raise ValueError("Threshold must be at least 1.")

    if window_size <= 0:
        raise ValueError("Window size must be greater than 0.")

    records = capture_result["records"]

    # group relevant packets
    grouped_packets = group_packets(records, window_size)

    # ID monitored wireless networks
    if monitored_bssids is None:
        monitored_bssids = {
            record["bssid"]
            for record in records
            if record["bssid"] is not None
        }

    # determine # of observation windows
    if observation_duration is None:
        # include the window containing the last packet
        num_windows = int(capture_result["duration"] // window_size) + 1
    else:
        if observation_duration <= 0:
            raise ValueError("Observation duration must be greater than 0.")

        num_windows = ceil(observation_duration / window_size)


    windows = []
    alerts = []

    # analyze every observ. window for each BSSID
    for bssid in sorted(monitored_bssids):
        for window_index in range(num_windows):
            key = (bssid, window_index)
            packets = grouped_packets.get(key, [])
            
            # count relevant management frames
            deauth_count = sum(packet["subtype"] == 12 for packet in packets)
            disassoc_count = sum(packet["subtype"] == 10 for packet in packets)

            total_count = deauth_count + disassoc_count

            # apply detection rule
            suspicious = total_count >= threshold

            window_start = window_index * window_size
            window_end = window_start + window_size

            # construct window result
            result = {
                "bssid": bssid,
                "window_index": window_index,
                "window_start": window_start,
                "window_end": window_end,
                "deauth_count": deauth_count,
                "disassoc_count": disassoc_count,
                "total_count": total_count,
                "threshold": threshold,
                "suspicious": suspicious,
                "packet_numbers": [packet["packet_number"] for packet in packets]
            }

            windows.append(result)

            # retain supporting evidence for alerts
            if suspicious:
                alert = result.copy()
                alert["packets"] = packets
                alerts.append(alert)

    return {
        "threshold": threshold,
        "window_size": window_size,
        "total_windows": len(windows),
        "total_alerts": len(alerts),
        "windows": windows,
        "alerts": alerts
    }

def main():
    capture_path = "captures/development/dev_capture.pcap"

    # parse dev capture
    capture_result = parse_capture(capture_path)

    # run detection
    detection_result = detect_activity(capture_result, threshold=DEFAULT_THRESHOLD, window_size=DEFAULT_WINDOW_SIZE)

    # display detection summary
    print("=== Detection Summary ===")
    print(f"Detection Threshold: {detection_result['threshold']} frames")
    print(f"Observation Window: {detection_result['window_size']} seconds")
    print(f"Total Windows: {detection_result['total_windows']}")
    print(f"Total Alerts: {detection_result['total_alerts']}")

    # display individual observation windows
    print("\n=== Observation Windows ===")

    for window in detection_result["windows"]:
        pprint(window, sort_dicts=False)
        print()

    # display generated alerts
    print("=== Alerts ===")

    if not detection_result["alerts"]:
        print("No suspicious activity detected.")
    else:
        for alert in detection_result["alerts"]:
            pprint(alert, sort_dicts=False)
            print()


if __name__ == "__main__":
    main()