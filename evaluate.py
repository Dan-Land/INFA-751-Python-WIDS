# Calculate performance metrics and compare configs
import argparse
import json
import math
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path
from packet_parser import parse_capture
from detector import detect_activity

# experimental detection config
THRESHOLDS = [3, 5, 10, 20]
WINDOW_SIZES = [1, 2, 5, 10]

# dataset config
DATASETS = ["development", "testing"]

# project directories
CAPTURE_DIRECTORY = Path("captures")
LABEL_DIRECTORY = Path("labels")
RESULTS_DIRECTORY = Path("results")

# timestamp comparison tolerance
TIMESTAMP_TOLERANCE = 0.000002

# expected scenarios per dataset
EXPECTED_SCENARIOS = 8


def load_ground_truth(label_path):
    with open(label_path, "r", encoding="utf-8") as file:
        return json.load(file)


def validate_ground_truth(capture_path, capture_result, ground_truth):
    records = capture_result["records"]
    labels = ground_truth["labels"]

    # validate capture filename
    if capture_path.name != ground_truth["capture"]:
        raise ValueError("Capture filename mismatch.")

    # validate total packet count
    if (capture_result["total_packets"] != ground_truth["total_packets"]):
        raise ValueError("Total packet count mismatch.")

    # validate relevant packet count
    if (len(records) != len(labels) or len(labels) != ground_truth["relevant_packets"]):
        raise ValueError("Relevant packet count mismatch.")

    # validate ground-truth classification
    for label in labels:
        if label["ground_truth"] not in ("benign", "suspicious"):
            raise ValueError("Invalid ground-truth label.")

    # validate individual packet alignment
    for record, label in zip(records, labels):
        if (record["packet_number"] != label["packet_number"]):
            raise ValueError("Packet number mismatch.")

        if (record["bssid"] != label["bssid"]):
            raise ValueError("BSSID mismatch.")

        if (record["frame_type"] != label["frame_type"]):
            raise ValueError("Frame type mismatch.")

        if not math.isclose(
            record["relative_time"],
            label["relative_time"],
            rel_tol=0,
            abs_tol=TIMESTAMP_TOLERANCE
        ):
            raise ValueError("Packet timestamp mismatch.")

    # validate label counts
    benign_count = sum(label["ground_truth"] == "benign" for label in labels)
    suspicious_count = sum(label["ground_truth"] == "suspicious" for label in labels)

    if benign_count != ground_truth["benign_frames"]:
        raise ValueError("Benign frame count mismatch.")

    if suspicious_count != ground_truth["suspicious_frames"]:
        raise ValueError("Suspicious frame count mismatch.")

    # validate observation duration
    duration = ground_truth["observation_duration"]

    if duration <= capture_result["duration"]:
        raise ValueError("Invalid observation duration.")

    for window_size in WINDOW_SIZES:
        if duration % window_size != 0:
            raise ValueError("Observation duration creates partial windows.")

    # validate monitored networks and frame timestamps
    monitored_bssids = ground_truth["monitored_bssids"]

    if not monitored_bssids:
        raise ValueError("No monitored BSSIDs specified.") 

    for record in records:
        if record["bssid"] not in monitored_bssids:
            raise ValueError("Unexpected BSSID.")

        if not 0 <= record["relative_time"] < duration:
            raise ValueError("Packet outside observation period.")


def get_suspicious_packet_numbers(ground_truth):
    return {label["packet_number"] for label in ground_truth["labels"] if label["ground_truth"] == "suspicious"}


def classify_actual_window(window, suspicious_packet_numbers):
    return any(packet_number in suspicious_packet_numbers for packet_number in window["packet_numbers"])


def evaluate_capture(capture_result, ground_truth, threshold, window_size):
    # run existing WIDS detection
    detection_result = detect_activity(
        capture_result,
        threshold=threshold,
        window_size=window_size,
        observation_duration=ground_truth["observation_duration"],
        monitored_bssids=ground_truth["monitored_bssids"]
    )

    suspicious_packet_numbers = get_suspicious_packet_numbers(ground_truth)

    counts = {
        "tp": 0,
        "tn": 0,
        "fp": 0,
        "fn": 0
    }

    window_results = []

    # compare actual and predicted classifications
    for window in detection_result["windows"]:
        actual = classify_actual_window(window, suspicious_packet_numbers)
        predicted = window["suspicious"]

        if actual and predicted:
            counts["tp"] += 1
            outcome = "TP"
        elif not actual and not predicted:
            counts["tn"] += 1
            outcome = "TN"
        elif not actual and predicted:
            counts["fp"] += 1
            outcome = "FP"
        else:
            counts["fn"] += 1
            outcome = "FN"

        window_results.append({
            "dataset": ground_truth["dataset"],
            "scenario": ground_truth["scenario"],
            "capture": ground_truth["capture"],
            "threshold": threshold,
            "window_size": window_size,
            "bssid": window["bssid"],
            "window_index": window["window_index"],
            "window_start": window["window_start"],
            "window_end": window["window_end"],
            "deauth_count": window["deauth_count"],
            "disassoc_count": window["disassoc_count"],
            "total_count": window["total_count"],
            "actual_suspicious": actual,
            "predicted_suspicious": predicted,
            "outcome": outcome
        })

    # verify expected # of observation windows
    expected_windows = (int(ground_truth["observation_duration"] / window_size) * len(ground_truth["monitored_bssids"]))

    if len(window_results) != expected_windows:
        raise ValueError("Unexpected observation window count.")

    return counts, window_results


def safe_divide(numerator, denominator):
    if denominator == 0:
        return float("nan")

    return numerator / denominator


def calculate_metrics(counts):
    tp = counts["tp"]
    tn = counts["tn"]
    fp = counts["fp"]
    fn = counts["fn"]

    total = tp + tn + fp + fn

    return {
        "total_windows": total,
        "actual_suspicious": tp + fn,
        "actual_benign": tn + fp,
        "total_alerts": tp + fp,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": safe_divide(tp + tn, total),
        "precision": safe_divide(tp, tp + fp),
        "recall": safe_divide(tp, tp + fn),
        "false_positive_rate": safe_divide(fp, fp + tn),
        "f1_score": safe_divide(2 * tp, 2 * tp + fp + fn)
    }


def load_dataset(dataset):
    label_directory = LABEL_DIRECTORY / dataset
    label_paths = sorted(label_directory.glob("*.json"))

    if len(label_paths) != EXPECTED_SCENARIOS:
        raise ValueError(f"Expected {EXPECTED_SCENARIOS} label files for {dataset}, found {len(label_paths)}.")

    captures = []

    for label_path in label_paths:
        ground_truth = load_ground_truth(label_path)
        if ground_truth["dataset"] != dataset:
            raise ValueError("Dataset metadata mismatch.")

        capture_path = (CAPTURE_DIRECTORY/dataset/ground_truth["capture"])

        # parse output
        capture_result = parse_capture(capture_path)

        # validate ground-truth alignment
        validate_ground_truth(capture_path, capture_result, ground_truth)

        captures.append({"capture_result": capture_result, "ground_truth": ground_truth})

        print(f"Validated: {capture_path.name}")

    return captures


def evaluate_dataset(dataset, captures):
    summary_results = []
    scenario_results = []
    all_window_results = []

    for window_size in WINDOW_SIZES:
        for threshold in THRESHOLDS:
            aggregate_counts = {
                "tp": 0,
                "tn": 0,
                "fp": 0,
                "fn": 0
            }

            for capture in captures:
                capture_result = capture["capture_result"]
                ground_truth = capture["ground_truth"]

                counts, window_results = evaluate_capture(
                    capture_result,
                    ground_truth,
                    threshold,
                    window_size
                )

                # aggregate confusion matrix counts
                for key in aggregate_counts:
                    aggregate_counts[key] += counts[key]

                # retain scario-level metrics
                scenario_results.append({
                    "dataset": dataset,
                    "scenario": ground_truth["scenario"],
                    "threshold": threshold,
                    "window_size": window_size,
                    **calculate_metrics(counts)
                })

                all_window_results.extend(window_results)

            # calc dataset-level metrics
            metrics = calculate_metrics(aggregate_counts)

            summary_results.append({
                "dataset": dataset,
                "threshold": threshold,
                "window_size": window_size,
                **metrics
            })

            print(
                f"Threshold: {threshold:2d} | "
                f"Window: {window_size:2d} | "
                f"Accuracy: {metrics['accuracy']:.2%} | "
                f"Recall: {metrics['recall']:.2%} | "
                f"FPR: {metrics['false_positive_rate']:.2%}"
            )

    return (pd.DataFrame(summary_results), pd.DataFrame(scenario_results), pd.DataFrame(all_window_results))


def export_results(dataset, summary_df, scenario_df, window_df):
    output_directory = RESULTS_DIRECTORY / dataset

    output_directory.mkdir(parents=True, exist_ok=True)

    summary_df.to_csv(output_directory/"summary_metrics.csv", index=False, na_rep="NaN")
    scenario_df.to_csv(output_directory/"scenario_metrics.csv", index=False, na_rep="NaN")
    window_df.to_csv(output_directory/"window_results.csv", index=False)

    print(f"\nResults exported to: {output_directory}")


def generate_plots(dataset, summary_df):
    output_directory = RESULTS_DIRECTORY / dataset

    metrics = {
        "accuracy": "Accuracy",
        "precision": "Precision",
        "recall": "Recall",
        "false_positive_rate": "False Positive Rate",
        "f1_score": "F1 Score",
    }

    for metric, title in metrics.items():
        plt.figure(figsize=(9, 5))

        for window_size in WINDOW_SIZES:
            subset = summary_df[summary_df["window_size"] == window_size].sort_values("threshold")

            plt.plot(subset["threshold"], subset[metric] * 100, marker="o", label=f"{window_size}s Window")
            plt.title(f"{dataset.title()} Dataset: {title}")
            plt.xlabel("Detection Threshold (Frames)")
            plt.ylabel(f"{title} (%)")
            plt.xticks(THRESHOLDS)
            plt.ylim(0, 105)
            plt.grid(alpha=0.3)
            plt.legend(title="Observation Window")
            plt.tight_layout()
            plt.savefig(output_directory/f"{metric}.png", dpi=300, bbox_inches="tight")
            plt.close()


def parse_arguments():
    parser = argparse.ArgumentParser(description="Evaluate WIDS detection performance.")

    parser.add_argument(
        "--dataset",
        choices=DATASETS + ["all"],
        default="development",
        help="Experimental dataset to evaluate."
    )

    return parser.parse_args()


def main():
    args = parse_arguments()

    selected_datasets = (DATASETS if args.dataset == "all" else [args.dataset])

    for dataset in selected_datasets:
        print(f"\n=== {dataset.title()} Dataset Validation ===")

        captures = load_dataset(dataset)

        print(f"\n=== {dataset.title()} Dataset Evaluation ===")

        (summary_df, scenario_df, window_df) = evaluate_dataset(dataset, captures)

        export_results(dataset, summary_df, scenario_df, window_df)

        generate_plots(dataset, summary_df)

        print("\n=== Evaluation Summary ===")
        print(f"Captures: {len(captures)}")
        print(f"Configurations: {len(summary_df)}")
        print(f"Scenario Results: {len(scenario_df)}")
        print(f"Window Classifications: {len(window_df)}")

    print("\nExperimental evaluation complete.")


if __name__ == "__main__":
    main()