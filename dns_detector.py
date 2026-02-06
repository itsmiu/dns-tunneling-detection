#!/usr/bin/env python3
"""
DNS Tunneling Detection System
Course: CMSC 5323 - Network Security
Student: Imam Uddin Mohammed
Project: Detecting Data Exfiltration Over DNS Tunneling

This script analyzes DNS traffic and detects tunneling based on:
1. Subdomain length
2. Shannon entropy
3. Query frequency
4. Character distribution
5. Machine Learning (Decision Tree Classifier)
"""

import sys
from scapy.all import rdpcap, DNS, DNSQR
import pandas as pd
import numpy as np
from collections import Counter
import math
import matplotlib.pyplot as plt
from datetime import datetime
from sklearn.tree import DecisionTreeClassifier, plot_tree
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

class DNSTunnelDetector:
    def __init__(self, pcap_file, label="Unknown"):
        """Initialize detector with a PCAP file"""
        self.pcap_file = pcap_file
        self.label = label
        self.packets = []
        self.features = []
        
    def calculate_entropy(self, string):
        """Calculate Shannon entropy of a string"""
        if not string:
            return 0
        
        # Count character frequencies
        prob = [float(string.count(c)) / len(string) for c in dict.fromkeys(list(string))]
        
        # Calculate entropy
        entropy = -sum([p * math.log2(p) for p in prob])
        return entropy
    
    def extract_subdomain(self, domain):
        """Extract the leftmost subdomain from a domain"""
        if not domain:
            return ""
        
        parts = domain.split('.')
        if len(parts) > 0:
            return parts[0]
        return ""
    
    def analyze_pcap(self):
        """Extract DNS queries and analyze features"""
        print(f"\n[*] Analyzing: {self.pcap_file}")
        print(f"[*] Label: {self.label}")
        
        try:
            packets = rdpcap(self.pcap_file)
            print(f"[*] Total packets loaded: {len(packets)}")
        except Exception as e:
            print(f"[!] Error reading PCAP: {e}")
            return None
        
        dns_queries = []
        timestamps = []
        
        # Extract DNS queries
        for packet in packets:
            if packet.haslayer(DNS) and packet.haslayer(DNSQR):
                if packet[DNS].qr == 0:  # Query (not response)
                    query_name = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                    timestamp = float(packet.time)
                    
                    dns_queries.append(query_name)
                    timestamps.append(timestamp)
        
        print(f"[*] DNS queries found: {len(dns_queries)}")
        
        if len(dns_queries) == 0:
            print("[!] No DNS queries found in PCAP")
            return None
        
        # Analyze each query
        for i, query in enumerate(dns_queries):
            subdomain = self.extract_subdomain(query)
            
            # Calculate features
            features = {
                'query': query,
                'subdomain': subdomain,
                'subdomain_length': len(subdomain),
                'total_length': len(query),
                'entropy': self.calculate_entropy(subdomain),
                'num_dots': query.count('.'),
                'has_numbers': int(any(c.isdigit() for c in subdomain)),
                'uppercase_ratio': sum(1 for c in subdomain if c.isupper()) / len(subdomain) if len(subdomain) > 0 else 0,
                'label': self.label,
                'timestamp': timestamps[i]
            }
            
            self.features.append(features)
        
        # Convert to DataFrame
        df = pd.DataFrame(self.features)
        
        # Calculate query frequency (queries per second)
        if len(timestamps) > 1:
            time_span = max(timestamps) - min(timestamps)
            if time_span > 0:
                df['query_frequency'] = len(timestamps) / time_span
            else:
                df['query_frequency'] = 0
        else:
            df['query_frequency'] = 0
        
        return df
    
    def detect_tunneling(self, df):
        """Apply detection rules to identify tunneling"""
        if df is None or len(df) == 0:
            return df
        
        # Detection thresholds (based on research)
        SUBDOMAIN_LENGTH_THRESHOLD = 20
        ENTROPY_THRESHOLD = 3.5
        QUERY_FREQ_THRESHOLD = 10  # queries per second
        
        # Apply detection rules
        df['is_suspicious'] = (
            (df['subdomain_length'] > SUBDOMAIN_LENGTH_THRESHOLD) |
            (df['entropy'] > ENTROPY_THRESHOLD) |
            (df['query_frequency'] > QUERY_FREQ_THRESHOLD)
        )
        
        return df
    
    def print_statistics(self, df):
        """Print statistical summary"""
        if df is None or len(df) == 0:
            print("[!] No data to analyze")
            return
        
        print(f"\n{'='*60}")
        print(f"STATISTICS - {self.label}")
        print(f"{'='*60}")
        print(f"Total queries analyzed: {len(df)}")
        print(f"\nSubdomain Length:")
        print(f"  Min: {df['subdomain_length'].min()}")
        print(f"  Max: {df['subdomain_length'].max()}")
        print(f"  Mean: {df['subdomain_length'].mean():.2f}")
        print(f"  Median: {df['subdomain_length'].median():.2f}")
        
        print(f"\nEntropy:")
        print(f"  Min: {df['entropy'].min():.2f}")
        print(f"  Max: {df['entropy'].max():.2f}")
        print(f"  Mean: {df['entropy'].mean():.2f}")
        print(f"  Median: {df['entropy'].median():.2f}")
        
        print(f"\nQuery Frequency:")
        print(f"  {df['query_frequency'].iloc[0]:.2f} queries/second")
        
        suspicious_count = df['is_suspicious'].sum()
        suspicious_percent = (suspicious_count / len(df)) * 100
        
        print(f"\nDetection Results:")
        print(f"  Suspicious queries: {suspicious_count}/{len(df)} ({suspicious_percent:.1f}%)")
        
        if suspicious_percent > 50:
            print(f"  ⚠️  VERDICT: Likely DNS TUNNELING detected!")
        else:
            print(f"  ✓ VERDICT: Normal DNS traffic")
        
        print(f"{'='*60}\n")


def compare_traffic(baseline_df, tunnel_dfs, output_dir="./analysis_results"):
    """Compare baseline vs tunnel traffic and generate visualizations"""
    import os
    os.makedirs(output_dir, exist_ok=True)
    
    print("\n[*] Generating comparison visualizations...")
    
    # Combine all dataframes
    all_data = [baseline_df] + tunnel_dfs
    combined_df = pd.concat(all_data, ignore_index=True)
    
    # 1. Subdomain Length Comparison
    plt.figure(figsize=(14, 6))
    labels = combined_df['label'].unique()
    positions = range(len(labels))
    
    data_to_plot = [combined_df[combined_df['label'] == label]['subdomain_length'] for label in labels]
    
    plt.boxplot(data_to_plot, labels=labels)
    plt.ylabel('Subdomain Length (characters)', fontsize=12)
    plt.xlabel('Traffic Type', fontsize=12)
    plt.title('Subdomain Length Distribution', fontsize=14, fontweight='bold')
    plt.grid(axis='y', alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"{output_dir}/subdomain_length_comparison.png", dpi=300)
    print(f"[+] Saved: {output_dir}/subdomain_length_comparison.png")
    plt.close()
    
    # 2. Entropy Comparison
    plt.figure(figsize=(14, 6))
    data_to_plot = [combined_df[combined_df['label'] == label]['entropy'] for label in labels]
    
    plt.boxplot(data_to_plot, labels=labels)
    plt.ylabel('Shannon Entropy', fontsize=12)
    plt.xlabel('Traffic Type', fontsize=12)
    plt.title('Entropy Distribution', fontsize=14, fontweight='bold')
    plt.grid(axis='y', alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"{output_dir}/entropy_comparison.png", dpi=300)
    print(f"[+] Saved: {output_dir}/entropy_comparison.png")
    plt.close()
    
    # 3. Scatter plot: Length vs Entropy
    plt.figure(figsize=(12, 8))
    colors = {'Normal': 'green', 'Iodine': 'red', 'Dnscat2': 'blue', 'Dns2tcp': 'orange'}
    
    for label in labels:
        subset = combined_df[combined_df['label'] == label]
        plt.scatter(subset['subdomain_length'], subset['entropy'], 
                   alpha=0.6, label=label, c=colors.get(label, 'gray'), s=50)
    
    plt.xlabel('Subdomain Length (characters)', fontsize=12)
    plt.ylabel('Shannon Entropy', fontsize=12)
    plt.title('Subdomain Length vs Entropy', fontsize=14, fontweight='bold')
    plt.legend(fontsize=10)
    plt.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"{output_dir}/length_vs_entropy_scatter.png", dpi=300)
    print(f"[+] Saved: {output_dir}/length_vs_entropy_scatter.png")
    plt.close()
    
    # 4. Detection Summary Bar Chart
    plt.figure(figsize=(12, 6))
    detection_summary = []
    
    for label in labels:
        subset = combined_df[combined_df['label'] == label]
        suspicious_percent = (subset['is_suspicious'].sum() / len(subset)) * 100
        detection_summary.append(suspicious_percent)
    
    colors_list = [colors.get(label, 'gray') for label in labels]
    bars = plt.bar(labels, detection_summary, color=colors_list)
    plt.ylabel('Suspicious Queries (%)', fontsize=12)
    plt.xlabel('Traffic Type', fontsize=12)
    plt.title('Detection Rate by Traffic Type', fontsize=14, fontweight='bold')
    plt.ylim(0, 100)
    
    # Add value labels on bars
    for bar in bars:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height,
                f'{height:.1f}%', ha='center', va='bottom', fontsize=10)
    
    plt.grid(axis='y', alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"{output_dir}/detection_summary.png", dpi=300)
    print(f"[+] Saved: {output_dir}/detection_summary.png")
    plt.close()
    
    print(f"\n[+] All visualizations saved to: {output_dir}/")


def apply_ml_detection(results, output_dir="./analysis_results"):
    """Apply machine learning detection using decision tree"""
    print("\n" + "="*60)
    print("MACHINE LEARNING DETECTION")
    print("="*60)
    
    # Combine all dataframes
    all_dfs = []
    for key, df in results.items():
        all_dfs.append(df)
    
    combined_df = pd.concat(all_dfs, ignore_index=True)
    
    # Prepare features and labels
    features = ['subdomain_length', 'entropy', 'query_frequency']
    X = combined_df[features]
    y = combined_df['label']
    
    print(f"\n[*] Training ML classifier on {len(combined_df)} samples")
    print(f"[*] Features: {features}")
    print(f"[*] Labels: {y.unique().tolist()}")
    
    # Split data (80% train, 20% test)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"\n[*] Training set: {len(X_train)} samples")
    print(f"[*] Test set: {len(X_test)} samples")
    
    # Train decision tree
    clf = DecisionTreeClassifier(max_depth=4, random_state=42)
    clf.fit(X_train, y_train)
    
    # Predict on test set
    y_pred = clf.predict(X_test)
    
    # Calculate accuracy
    accuracy = accuracy_score(y_test, y_pred)
    
    print(f"\n{'='*60}")
    print(f"ML CLASSIFICATION RESULTS")
    print(f"{'='*60}")
    print(f"Accuracy: {accuracy*100:.2f}%")
    print(f"\nClassification Report:")
    print(classification_report(y_test, y_pred))
    
    print(f"\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    
    # Feature importance
    print(f"\nFeature Importance:")
    for feat, importance in zip(features, clf.feature_importances_):
        print(f"  {feat}: {importance:.4f}")
    
    # Visualize decision tree
    plt.figure(figsize=(20, 10))
    plot_tree(clf, feature_names=features, class_names=clf.classes_.tolist(),
              filled=True, rounded=True, fontsize=10)
    plt.title('Decision Tree for DNS Tunnel Detection', fontsize=16, fontweight='bold')
    plt.tight_layout()
    tree_file = f"{output_dir}/decision_tree.png"
    plt.savefig(tree_file, dpi=300, bbox_inches='tight')
    print(f"\n[+] Saved decision tree visualization: {tree_file}")
    plt.close()
    
    # Compare rule-based vs ML detection
    print(f"\n{'='*60}")
    print("RULE-BASED vs ML COMPARISON")
    print(f"{'='*60}")
    
    for label in y.unique():
        subset = combined_df[combined_df['label'] == label]
        rule_based = (subset['is_suspicious'].sum() / len(subset)) * 100
        print(f"{label}:")
        print(f"  Rule-based detection: {rule_based:.1f}%")
    
    print(f"\n  ML Overall Accuracy: {accuracy*100:.2f}%")
    print(f"{'='*60}\n")
    
    return clf


def main():
    """Main analysis function"""
    print("="*60)
    print("DNS TUNNELING DETECTION SYSTEM")
    print("="*60)
    
    # File paths
    captures_dir = "/home/seed/dns_tunnel_project/captures"
    
    pcap_files = {
        'baseline': f"{captures_dir}/baseline_normal_traffic.pcap",
        'iodine': f"{captures_dir}/iodine_tunnel_traffic.pcap",
        'dnscat2': f"{captures_dir}/dnscat2_tunnel_traffic.pcap",
        'dns2tcp': f"{captures_dir}/dns2tcp_tunnel_traffic.pcap",
    }
    
    # Analyze each capture
    results = {}
    
    # Baseline
    print("\n[1/4] Analyzing Baseline Traffic...")
    detector = DNSTunnelDetector(pcap_files['baseline'], label="Normal")
    df_baseline = detector.analyze_pcap()
    if df_baseline is not None:
        df_baseline = detector.detect_tunneling(df_baseline)
        detector.print_statistics(df_baseline)
        results['baseline'] = df_baseline
    
    # Iodine
    print("\n[2/4] Analyzing Iodine Tunnel Traffic...")
    detector = DNSTunnelDetector(pcap_files['iodine'], label="Iodine")
    df_iodine = detector.analyze_pcap()
    if df_iodine is not None:
        df_iodine = detector.detect_tunneling(df_iodine)
        detector.print_statistics(df_iodine)
        results['iodine'] = df_iodine
    
    # Dnscat2
    print("\n[3/4] Analyzing Dnscat2 Tunnel Traffic...")
    detector = DNSTunnelDetector(pcap_files['dnscat2'], label="Dnscat2")
    df_dnscat2 = detector.analyze_pcap()
    if df_dnscat2 is not None:
        df_dnscat2 = detector.detect_tunneling(df_dnscat2)
        detector.print_statistics(df_dnscat2)
        results['dnscat2'] = df_dnscat2
    
    # Dns2tcp
    print("\n[4/4] Analyzing Dns2tcp Tunnel Traffic...")
    detector = DNSTunnelDetector(pcap_files['dns2tcp'], label="Dns2tcp")
    df_dns2tcp = detector.analyze_pcap()
    if df_dns2tcp is not None:
        df_dns2tcp = detector.detect_tunneling(df_dns2tcp)
        detector.print_statistics(df_dns2tcp)
        results['dns2tcp'] = df_dns2tcp
    
    # Generate comparison visualizations
    if len(results) >= 2:
        tunnel_dfs = [df for key, df in results.items() if key != 'baseline']
        compare_traffic(results['baseline'], tunnel_dfs)
    
    # Save results to CSV
    output_dir = "/home/seed/dns_tunnel_project/analysis_results"
    import os
    os.makedirs(output_dir, exist_ok=True)
    
    for key, df in results.items():
        csv_file = f"{output_dir}/{key}_analysis.csv"
        df.to_csv(csv_file, index=False)
        print(f"[+] Saved: {csv_file}")
    
    # Apply machine learning detection
    if len(results) >= 2:
        apply_ml_detection(results, output_dir)
    
    print("\n" + "="*60)
    print("ANALYSIS COMPLETE!")
    print("="*60)
    print(f"Results saved to: {output_dir}/")


if __name__ == "__main__":
    main()
