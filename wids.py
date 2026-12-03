# Main program w/ CLI
import argparse
import json
import math

from pathlib import Path
from packet_parser import parse_capture
from detector import detect_activity

def load_config(config_path):
    # open and load the JSON config
    with open(config_path, "r", encoding="utf-8") as file:
        config = json.load(file)

    return config


def parse_arguments():
    parser = argparse.ArgumentParser(
        description=("Python-based Wireless Intrusion Detection System for offline IEEE 802.11 analysis.")
    )

    parser.add_argument(
        "--capture",
        type=Path,
        required=True,
        help="Path to the packet capture file."
    )

    parser.add_argument(
        "--config",
        type=Path,
        default=Path("config.json"),
        help="Path to the JSON configuration file."
    )

    parser.add_argument(
        "--threshold",
        type=int,
        help="Minimum frame count required for an alert."
    )

    parser.add_argument(
        "--window-size",
        type=float,
        help="Observation window size in seconds."
    )

    parser.add_argument(
        "--duration",
        type=float,
        help="Explicit observation duration in seconds."
    )

    parser.add_argument(
        "--bssid",
        action="append",
        help="BSSID to monitor. Can be specified multiple times"
    )

    parser.add_argument(
        "--output",
        type=Path,
        help="Optional path for JSON detection results."
    )

    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Display all observation windows."
    )

    return parser.parse_args()


def resolve_config(config, args):
    # copying the config to avoid modifying the original
    settings = config.copy()

    # override settings when CLI values are present
    if args.threshold is not None:
        settings["threshold"] = args.threshold

    if args.window_size is not None:
        settings["window_size"] = args.window_size

    if args.duration is not None:
        settings["observation_duration"] = args.duration

    if args.bssid is not None:
        settings["monitored_bssids"] = args.bssid

    return settings

def validate_config(settings):
    threshold = settings.get("threshold")
    window_size = settings.get("window_size")
    duration = settings.get("observation_duration")
    bssids = settings.get("monitored_bssids")

    # validate threshold
    if type(threshold) is not int or threshold < 1:
        raise ValueError("Threshold must be a positive integer.")

    # validate observation window size
    if (type(window_size) not in (int, float) or not math.isfinite(window_size) or window_size <= 0):
        raise ValueError("Window size must be a positive number.")

    # validate explicit observation duration
    if duration is not None:
        if (type(duration) not in (int, float) or not math.isfinite(duration) or duration <= 0):
            raise ValueError("Observation duration must be a positive number.")

    # validate monitored bssid list
    if bssids is not None:
        if (not isinstance(bssids, list) or not bssids or not all(
            isinstance(bssid, str) and bssid.strip() for bssid in bssids
        )):
            raise ValueError("Monitored BSSIDs must be a non-empty list of strings.")

        # normalize addresses and remove dupes
        settings["monitored_bssids"] = sorted({bssid.strip().lower() for bssid in bssids})


def display_results(capture_path, capture_result, detection_result, verbose=False):
    print("\n=== Wireless Intrusion Detection System ===")

    print("\n--- Capture Summary ---")
    print(f"Capture: {capture_path}")
    print(f"Total Packets: {capture_result['total_packets']}")
    print(f"Relevant Packets: {capture_result['relevant_packets']}")
    print(f"Ignored Packets: {capture_result['ignored_packets']}")
    print(f"Capture Duration: {capture_result['duration']:.2f} seconds")

    print("\n--- Detection Summary ---")
    print(f"Detection Threshold: {detection_result['threshold']} frames")
    print(f"Observation Window: {detection_result['window_size']} seconds")
    print(f"Total Windows: {detection_result['total_windows']}")
    print(f"Total Alerts: {detection_result['total_alerts']}")

    # display individual observation windows if verbose
    if verbose:
        print("\n--- Observation Windows ---")

        for window in detection_result['windows']:
            status = ("SUSPICIOUS" if window['suspicious'] else "NO ALERT")

            print(
                f"BSSID: {window['bssid']} | "
                f"Window: {window['window_start']:.2f}-"
                f"{window['window_end']:.2f}s | "
                f"Deauth: {window['deauth_count']} | "
                f"Disassoc: {window['disassoc_count']} | "
                f"Total: {window['total_count']} | "
                f"{status}"
            )

    # display generated alerts
    print("\n--- Alerts ---")

    if not detection_result["alerts"]:
        print("No suspicious activity detected.")
        return

    for alert_number, alert in enumerate(detection_result["alerts"], start=1):
        print(f"\n[ALERT {alert_number}]")
        print("Suspicious management frame frequency detected.")
        print(f"BSSID: {alert['bssid']}")
        
        print(f"Observation Window: {alert['window_start']:.2f}-{alert['window_end']:.2f} seconds")

        print(f"Deauthentication Frames: {alert['deauth_count']}")
        print(f"Disassociation Frames: {alert['disassoc_count']}")
        print(f"Total Frames: {alert['total_count']}")
        print(f"Threshold: {alert['threshold']}")

        print("Supporting Packets:")

        for packet in alert["packets"]:
            print(
                f"Packet {packet['packet_number']} | "
                f"{packet['relative_time']:.2f}s | "
                f"{packet['frame_type']} | "
                f"{packet['source']} -> "
                f"{packet['destination']} | "
                f"Reason: {packet['reason_code']}"
            )


def export_results(output_path, capture_path, capture_result, detection_result, settings):
    # ensure output directory exists
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # construct output dictionary
    results = {
        "capture": str(capture_path),
        "configuration": settings,
        "capture_summary": {
            "total_packets": capture_result["total_packets"],
            "relevant_packets": capture_result["relevant_packets"],
            "ignored_packets": capture_result["ignored_packets"],
            "duration": capture_result["duration"],
        },
        "detection_result": detection_result
    }

    # export results as formatted JSON
    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    print(f"\nResults exported to: {output_path}")


def main():
    args = parse_arguments()

    try:
        # load and resolve config settings
        config = load_config(args.config)
        settings = resolve_config(config, args)

        # validate effective settings
        validate_config(settings)

        # verify that capture file exists
        if not args.capture.is_file():
            raise FileNotFoundError(f"Capture file not found: {args.capture}")

        # parse the capture
        capture_result = parse_capture(args.capture)

        # reject empty captures
        if capture_result["total_packets"] == 0:
            raise ValueError("The capture contains no packets.")

        # validate explicit observation period
        duration = settings.get("observation_duration")

        if (duration is not None and duration <= capture_result["duration"]):
            raise ValueError("Observation duration must extend beyond the final packet timestamp.")

        # run detection
        detection_result = detect_activity(
            capture_result,
            threshold=settings["threshold"],
            window_size=settings["window_size"],
            observation_duration=duration,
            monitored_bssids=settings.get("monitored_bssids")
        )

        # display detection results
        display_results(args.capture, capture_result, detection_result, verbose=args.verbose)

        # export results if requested
        if args.output is not None:
            export_results(args.output, args.capture, capture_result, detection_result, settings)

    except (OSError, ValueError, TypeError) as error:
        print(f"\nError: {error}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())