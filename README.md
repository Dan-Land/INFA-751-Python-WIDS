# Python-Based Wireless Intrusion Detection System (WIDS)
Author: Daniel Coffland
Course: INFA 751 - Wireless Security

## Project Overview
    This project implements and evaluates a Python-based Wireless Intrusion Detection System (WIDS) designed to identify suspicious IEEE 802.11 deauthentication and disassociation activity through frequency-based detection.

    The system analyzes offline packet captures (PCAPs), extracts relevant wireless management frames, and generates alerts when the number of relevant frames associated with a BSSID meets or exceeds a configurable threshold within a specific observation window.

## Research Objective
    The objective of this project is to investigate how detection thresholds and observation-window sizes affect the detection performance and false-positive rate of a frequency-based WIDS.

## Core Components
wids.py - Main command-line application
packet_parser.py - Extracts relevant management frame info from pcap files
detector.py - Implements frequency-based detection and alert generation
generate_captures.py - Generates reproducible synthetic captures and ground-truth labels
evaluate.py - Validates datasets, evaluates detection configurations, and exports performance metrics and visualizations
config.json - Stores default detection settings
requirements.txt - Specifies project dependencies
