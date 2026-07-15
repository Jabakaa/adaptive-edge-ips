# Adaptive Edge Intrusion Prevention System (IPS) 🛡️

This repository contains the source code for a multi-engine cybersecurity framework designed for localized network anomaly detection at the edge.

## Core Defensive Engines
* **Layer 7 DPI:** Rule-based deep packet inspection for payload interception.
* **Layer 4 Reconnaissance:** Statistical entropy analysis for aggressive port scan mitigation.
* **Layer 3 ML Engine:** Volumetric DDoS detection utilizing a hyperparameter-tuned Random Forest algorithm (evaluating Gini impurity).
* **Layer 2 ARP Protection:** Active MAC/IP consistency tracking to prevent cache poisoning.

## Core Technology Stack
* `Python 3` (Scapy, Joblib, Pandas)
* `Flask` & `Tailwind CSS` (SOC Command Center)
* `Linux Netfilter` (iptables / arptables)
* `Telegram API` (Automated Telemetry)
