# Create offline synthetic test captures
from scapy.all import RadioTap, Dot11, Dot11Beacon, Dot11Elt, Dot11Deauth, Dot11Disas, wrpcap
from pathlib import Path
import json
import random

# synthetic wireless network info
AP_MAC = "02:00:00:00:00:01"
CLIENT_MAC = "02:00:00:00:00:02"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"

SSID = "WIDS-Test-Network"

# fixed starting timestamp for ease of reproducibility
START_TIME = 1700000000.0

# dev capture output location relic
# OUTPUT_PATH = Path("captures/development/dev_capture.pcap")

# experimental dataset config
OBSERVATION_DURATION = 60
BEACON_INTERVAL = 0.1

# dataset directories
CAPTURE_DIRECTORY = Path("captures")
LABEL_DIRECTORY = Path("labels")

# random seed for reproduction
DEVELOPMENT_SEED = 751
TESTING_SEED = 1751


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


def generate_background():
    entries = []

    beacon_count = int(OBSERVATION_DURATION / BEACON_INTERVAL)

    for i in range(beacon_count):
        relative_time = round(i * BEACON_INTERVAL, 6)
        packet = create_beacon(START_TIME + relative_time)
        entries.append({
            "packet": packet,
            "ground_truth": "benign",
            "frame_type": "Beacon"
        })

    return entries

def create_labeled_frame(relative_time, frame_type, ground_truth):
    timestamp = START_TIME + round(relative_time, 6)

    if frame_type == "Deauthentication":
        packet = create_deauth(timestamp)
    elif frame_type == "Disassociation":
        packet = create_disassoc(timestamp)
    else:
        raise ValueError(f"Unsupported frame type: {frame_type}")

    return({
        "packet": packet,
        "ground_truth": ground_truth,
        "frame_type": frame_type
    })


def generate_frame_group(start, end, count, frame_type, ground_truth, rng):
    entries = []

    for i in range(count):
        relative_time = rng.uniform(start, end)

        # alternate frame types for mixed activity
        if frame_type == "Mixed":
            selected_type = (
                "Deauthentication" if i % 2 == 0 else "Disassociation"
            )
        else:
            selected_type = frame_type

        entry = create_labeled_frame(relative_time, selected_type, ground_truth)

        entries.append(entry)

    return entries       


def generate_isolated_disconnects(count, rng):
    entries = []

    spacing = OBSERVATION_DURATION / (count + 1)

    for i in range(count):
        relative_time = (spacing * (i+1) + rng.uniform(-0.5, 0.5))

        frame_type = rng.choice(["Deauthentication", "Disassociation"])

        entries.append(create_labeled_frame(relative_time, frame_type, "benign"))

    return entries

def generate_scenario(scenario, dataset, rng):
    # every scenario begins w/ background traffic
    entries = generate_background()

    testing = dataset == "testing"

    # Scenario 1: Background traffic only
    if scenario == "01_background":
        pass

    # Scenario 2: Isolated legitimate disconnects
    elif scenario == "02_isolated":
        count = 5 if testing else 4
        entries.extend(generate_isolated_disconnects(count, rng))

    # Scenario 3: Clustered legitimate disconnects
    elif scenario == "03_clustered":
        count = 8 if testing else 6
        entries.extend(generate_frame_group(15.2, 16.8, count, "Mixed", "benign", rng))

    # Scenario 4: Deauthentication activity
    elif scenario == "04_deauth":
        count = 28 if testing else 24
        entries.extend(
            generate_frame_group(
                20.2, 21.8,
                count,
                "Deauthentication",
                "suspicious",
                rng
            )
        )

    # Scenario 5: Disassociation activity
    elif scenario == "05_disassoc":
        count = 22 if testing else 18
        entries.extend(
            generate_frame_group(
                30.2, 31.8,
                count,
                "Disassociation",
                "suspicious",
                rng
            )
        )

    # Scenario 6: Mixed suspicious activity
    elif scenario == "06_mixed":
        count = 19 if testing else 16
        entries.extend(
            generate_frame_group(
                40.2, 41.8,
                count,
                "Mixed",
                "suspicious",
                rng
            )
        )

    # Scenario 7: Low freq. suspicious activity
    elif scenario == "07_low_frequency":
        count = 10 if testing else 8
        entries.extend(
            generate_frame_group(
                10.2, 49.8,
                count,
                "Mixed",
                "suspicious",
                rng
            )
        )

    # Scenario 8: Boundary-crossing activity
    elif scenario == "08_boundary":
        count = 10 if testing else 8

        first_half = count // 2
        second_half = count - first_half

        entries.extend(
            generate_frame_group(
                19.5, 19.9,
                first_half,
                "Mixed",
                "suspicious",
                rng
            )
        )

        entries.extend(
            generate_frame_group(
                20.1, 20.5,
                second_half,
                "Mixed",
                "suspicious",
                rng
            )
        )

    else:
        raise ValueError(f"Unknown scenario: {scenario}")

    # add ordinary disconnects to suspicious scenarios
    if scenario in ("04_deauth", "05_disassoc", "06_mixed", "07_low_frequency", "08_boundary"):
        entries.extend(generate_isolated_disconnects(3, rng))

    return entries


def save_scenario(entries, scenario, dataset, seed):
    prefix = "test" if dataset == "testing" else "dev"

    filename = f"{prefix}_{scenario}"

    capture_path = (CAPTURE_DIRECTORY/dataset/f"{filename}.pcap")

    label_path = (LABEL_DIRECTORY/dataset/f"{filename}.json")

    # ensure output directories exist
    capture_path.parent.mkdir(parents=True, exist_ok=True)
    label_path.parent.mkdir(parents=True, exist_ok=True)

    # sort packets chronologically before numbering
    entries.sort(key=lambda entry: entry["packet"].time)

    packets = []
    labels = []

    for packet_number, entry in enumerate(entries, start=1):
        packet = entry["packet"]
        packets.append(packet)

        # only relevant management frames need labels
        if entry["frame_type"] == "Beacon":
            continue

        labels.append({
            "packet_number": packet_number,
            "relative_time": round(float(packet.time - START_TIME), 6),
            "bssid": AP_MAC,
            "frame_type": entry["frame_type"],
            "ground_truth": entry["ground_truth"]
        })

    # write packet capture
    wrpcap(str(capture_path), packets)

    # construct ground-truth metadata
    ground_truth = {
        "capture": capture_path.name,
        "dataset": dataset,
        "scenario": scenario,
        "random_seed": seed,
        "observation_duration": OBSERVATION_DURATION,
        "monitored_bssids": [AP_MAC],
        "total_packets": len(packets),
        "relevant_packets": len(labels),
        "benign_frames": sum(label["ground_truth"] == "benign" for label in labels),
        "suspicious_frames": sum(label["ground_truth"] == "suspicious" for label in labels),
        "labels": labels
    }

    # write corresponding ground-truth file
    with open(label_path, "w", encoding="utf-8") as file:
        json.dump(ground_truth, file, indent=4)


    print(
        f"{filename}: {len(packets)} total packets | "
        f"{ground_truth['benign_frames']} benign | "
        f"{ground_truth['suspicious_frames']} suspicious"
    )

def main():
    scenarios = [
        "01_background",
        "02_isolated",
        "03_clustered",
        "04_deauth",
        "05_disassoc",
        "06_mixed",
        "07_low_frequency",
        "08_boundary"
    ]

    datasets = {"development": DEVELOPMENT_SEED, "testing": TESTING_SEED}

    for dataset, base_seed in datasets.items():
        print(f"\n=== {dataset.title()} Dataset ===")

        for index, scenario in enumerate(scenarios):
            # assign reproducible seed
            seed = base_seed + index
            rng = random.Random(seed)

            # generate experimental scenario
            entries = generate_scenario(scenario, dataset, rng)

            # export capture and ground-truth labels
            save_scenario(entries, scenario, dataset, seed)

    print("\nExperimental dataset generation complete.")


if __name__ == "__main__":
    main()