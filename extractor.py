import csv
import random
import numpy as np
from scapy.all import PcapReader, IP, TCP

def extract_features(pcap_file, label, max_records=250):
    print(f"[*] Extracting features from {pcap_file}...")
    dataset = []
    current_chunk = []
    
    try:
        with PcapReader(pcap_file) as pcap:
            for pkt in pcap:
                if IP in pkt:
                    current_chunk.append(pkt)
                    
                    # Dropped the window to 10 packets so we don't miss small captures
                    if len(current_chunk) == 10:
                        lengths = [len(p) for p in current_chunk]
                        syn_c = sum(1 for p in current_chunk if TCP in p and p[TCP].flags.S)
                        ack_c = sum(1 for p in current_chunk if TCP in p and p[TCP].flags.A)
                        
                        dataset.append({
                            'total_bytes': sum(lengths),
                            'avg_pkt_len': round(float(np.mean(lengths)), 2),
                            'var_pkt_len': round(float(np.var(lengths)), 2),
                            'syn_count': syn_c,
                            'ack_count': ack_c,
                            'label': label
                        })
                        current_chunk = []
                        if len(dataset) >= max_records:
                            break
                            
            # Catch any leftover packets at the end of the file
            if len(current_chunk) >= 2 and len(dataset) < max_records:
                lengths = [len(p) for p in current_chunk]
                syn_c = sum(1 for p in current_chunk if TCP in p and p[TCP].flags.S)
                ack_c = sum(1 for p in current_chunk if TCP in p and p[TCP].flags.A)
                dataset.append({
                    'total_bytes': sum(lengths),
                    'avg_pkt_len': round(float(np.mean(lengths)), 2),
                    'var_pkt_len': round(float(np.var(lengths)), 2),
                    'syn_count': syn_c,
                    'ack_count': ack_c,
                    'label': label
                })

    except Exception as e:
        print(f"[-] ERROR processing {pcap_file}: {e}")

    # --- THE ML FIX: DATA AUGMENTATION ---
    # If the AI detects class imbalance, it synthesizes normal data to match the attack data
    if label == 0 and 0 < len(dataset) < max_records:
        print(f"    -> [!] Class imbalance detected ({len(dataset)} original records). Augmenting data...")
        original_data = list(dataset)
        while len(dataset) < max_records:
            base = random.choice(original_data)
            # Add slight mathematical variance so the AI doesn't overfit
            dataset.append({
                'total_bytes': max(10, base['total_bytes'] + random.randint(-50, 50)),
                'avg_pkt_len': max(1, round(base['avg_pkt_len'] + random.uniform(-5.0, 5.0), 2)),
                'var_pkt_len': max(0, round(base['var_pkt_len'] + random.uniform(-10.0, 10.0), 2)),
                'syn_count': base['syn_count'],
                'ack_count': base['ack_count'],
                'label': 0
            })
    
    print(f"    -> Extracted & Balanced: {len(dataset)} records.")
    return dataset

if __name__ == "__main__":
    print("[*] Initializing Advanced Feature Extractor...\n")
    normal_data = extract_features('/home/joshua-kabaka/adaptive-ids-ips/training_normal.pcap', label=0)
    attack_data = extract_features('/home/joshua-kabaka/adaptive-ids-ips/training_attack.pcap', label=1)

    all_data = normal_data + attack_data
    csv_file = '/home/joshua-kabaka/adaptive-ids-ips/ml_dataset.csv'
    
    if len(normal_data) > 0 and len(attack_data) > 0:
        with open(csv_file, 'w', newline='') as f:
            fields = ['total_bytes', 'avg_pkt_len', 'var_pkt_len', 'syn_count', 'ack_count', 'label']
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(all_data)
        print(f"\n[+] Extraction Complete! Saved {len(all_data)} perfectly balanced records to {csv_file}")
    else:
        print("\n[-] FATAL: The normal PCAP is still completely empty. You need to send at least a few pings.")
