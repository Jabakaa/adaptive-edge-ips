import os, time, threading, logging, sqlite3, joblib, psutil, subprocess, signal, sys, requests, smtplib
import numpy as np
import pandas as pd
from collections import defaultdict
from flask import Flask, jsonify, render_template, session, redirect, url_for, request, Response
from scapy.all import sniff, ARP, IP, TCP, Ether, IPv6, Raw
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import geoip2.database, geoip2.errors

GEOIP_DB_PATH = '/home/joshua-kabaka/adaptive-ids-ips/GeoLite2-Country.mmdb'
BLOCKED_COUNTRIES = {'RU', 'CN', 'KP'}
DISCORD_WEBHOOK_URL = "YOUR_DISCORD_WEBHOOK_URL_HERE"
TELEGRAM_BOT_TOKEN = "YOUR_TELEGRAM_BOT_TOKEN_HERE"
TELEGRAM_CHAT_ID = "YOUR_TELEGRAM_CHAT_ID_HERE"

# --- LAYER 7 THREAT SIGNATURES ---
MALICIOUS_PAYLOADS = [
    b"UNION SELECT", b"<script>", b"/etc/passwd", 
    b"cmd.exe", b"/bin/sh", b"eval("
]

app = Flask(__name__)
app.secret_key = "your_secure_random_key_here"

log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

ADMIN_USER = "admin"
ADMIN_PASS = "admin123"

DB_PATH = '/home/joshua-kabaka/adaptive-ids-ips/security_logs.db'
BANS_FILE = '/home/joshua-kabaka/adaptive-ids-ips/persistent_bans.txt' 

limiter = Limiter(get_remote_address, app=app, default_limits=["1000 per day", "5000 per hour"], storage_uri="memory://")

sniffer_active = True
blocked_ips = set()
blocked_macs = set()
traffic_monitor = defaultdict(int)
port_tracker = defaultdict(set)
live_packet_buffer = []  # NEW: The real-time ML feature buffer

logging.basicConfig(level=logging.INFO, format='%(message)s')

def send_telegram_alert(attack_type, source_id, action):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID: return
    message = f"🚨 *EDGE IPS ALERT* 🚨\n*Threat:* {attack_type}\n*Source:* `{source_id}`\n*Action:* `{action}`\n*Time:* {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    try: requests.post(f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage", json={"chat_id": TELEGRAM_CHAT_ID, "text": message, "parse_mode": "Markdown"}, timeout=3)
    except: pass

def send_discord_webhook(attack_type, source_id, action):
    if not DISCORD_WEBHOOK_URL.startswith("http"): return
    payload = {"content": f"🚨 **EDGE IPS ALERT** 🚨\n**Threat:** {attack_type}\n**Source:** `{source_id}`\n**Action:** `{action}`\n**Time:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"}
    try: requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=3)
    except: pass

def send_controlled_alert(attack_type, attacker_identity, confidence, action_taken):
    sender_email, sender_password, receiver_email = "joshmachete7@gmail.com", "ukxs gvxw oxsc dwrl", "joshmachete7@gmail.com"
    msg = MIMEMultipart()
    msg['From'], msg['To'], msg['Subject'] = sender_email, receiver_email, f"🚨 CONTROLLED TESTBED ALERT: {attack_type} Mitigated!"
    msg.attach(MIMEText(f"Threat Vector: {attack_type}\nSource ID: {attacker_identity}\nAction: {action_taken}", 'plain'))
    try:
        server = smtplib.SMTP('smtp.gmail.com', 587); server.starttls(); server.login(sender_email, sender_password)
        server.send_message(msg); server.quit()
    except: pass

def send_lifecycle_alert(state):
    sender_email, sender_password, receiver_email = "joshmachete7@gmail.com", "ukxs gvxw oxsc dwrl", "joshmachete7@gmail.com"
    icon = "🟢" if state == "UP" else "🔴"
    msg = MIMEMultipart()
    msg['From'], msg['To'], msg['Subject'] = sender_email, receiver_email, f"{icon} SYSTEM {state}: Adaptive Edge Agent"
    msg.attach(MIMEText(f"Agent transitioned to state: {state}", 'plain'))
    try:
        server = smtplib.SMTP('smtp.gmail.com', 587); server.starttls(); server.login(sender_email, sender_password)
        server.send_message(msg); server.quit()
    except: pass

def handle_exit(sig, frame):
    logging.critical("\n[!] Shutting down... flushing rules."); send_lifecycle_alert("DOWN"); sys.exit(0)

signal.signal(signal.SIGINT, handle_exit)
signal.signal(signal.SIGTERM, handle_exit)

# Load the actual trained Machine Learning brains
try:
    engine_a = joblib.load("/home/joshua-kabaka/adaptive-ids-ips/core_engines/engine_a_arp.joblib")
    engine_b = joblib.load("/home/joshua-kabaka/adaptive-ids-ips/core_engines/engine_b_scan.joblib")
    engine_c = joblib.load("/home/joshua-kabaka/adaptive-ids-ips/engine_c_ddos.joblib") # Updated path to your new live model
except Exception as e: logging.warning(f"[!] Engine warning: {e}")

def trigger_internal_failsafe(reason="Manual Override"):
    global sniffer_active
    os.system("sudo iptables -F"); os.system("sudo iptables -X"); os.system("sudo arptables -F 2>/dev/null")
    sniffer_active = False
    conn = sqlite3.connect(DB_PATH); cursor = conn.cursor()
    cursor.execute("INSERT INTO system_events (event_type, description, system_state) VALUES ('KILL_SWITCH', ?, 'HALTED')", (f"Rules flushed: {reason}",))
    conn.commit(); conn.close()

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if request.form.get('username') == ADMIN_USER and request.form.get('password') == ADMIN_PASS:
            session['logged_in'] = True; return redirect(url_for('dashboard'))
        return render_template('login.html', error="Invalid Credentials")
    return render_template('login.html')

@app.route('/logout')
def logout(): session.pop('logged_in', None); return redirect(url_for('login'))

@app.route('/')
def dashboard():
    if not session.get('logged_in'): return redirect(url_for('login'))
    return render_template('index.html')

@app.route('/api/status', methods=['GET'])
def get_status():
    if not session.get('logged_in'): return jsonify({"error": "Unauthorized"}), 401
    return jsonify({"status": "Active & Monitoring" if sniffer_active else "Halted", "cpu_usage": psutil.cpu_percent(), "ram_usage": psutil.virtual_memory().percent, "active_blocks": len(blocked_ips) + len(blocked_macs)})

@app.route('/api/emergency-halt', methods=['POST'])
def api_kill_switch(): trigger_internal_failsafe("Dashboard Trigger"); return jsonify({"status": "success", "message": "System Halted."}), 200

@app.route('/api/logs', methods=['GET'])
@limiter.limit("5000 per hour")
def get_logs():
    try:
        conn = sqlite3.connect(DB_PATH); cursor = conn.cursor()
        cursor.execute("SELECT * FROM threat_alerts ORDER BY id DESC LIMIT 10"); alerts = cursor.fetchall()
        cursor.execute("SELECT * FROM system_events ORDER BY id DESC LIMIT 10"); events = cursor.fetchall()
        conn.close(); return jsonify({"alerts": alerts, "events": events})
    except: return jsonify({"alerts": [], "events": []})

@app.route('/api/unban/<ip>', methods=['POST'])
def api_unban(ip):
    if not session.get('logged_in'): return jsonify({"error": "Unauthorized"}), 401
    try:
        subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=True)
        if ip in blocked_ips: blocked_ips.remove(ip)
        remove_persistent_ban(ip)
        return jsonify({"status": "success", "message": f"{ip} unbanned."})
    except Exception as e: return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/export')
def export_csv():
    if not session.get('logged_in'): return redirect(url_for('login'))
    conn = sqlite3.connect(DB_PATH); cursor = conn.cursor(); cursor.execute("SELECT * FROM threat_alerts ORDER BY id DESC"); rows = cursor.fetchall(); conn.close()
    csv_data = "ID,Timestamp,Source_MAC,Source_IP,Attack_Type,Confidence,Action_Taken\n" + "".join([",".join(map(str, r)) + "\n" for r in rows])
    return Response(csv_data, mimetype="text/csv", headers={"Content-disposition": "attachment; filename=security_logs.csv"})

def save_persistent_ban(ip):
    if ip == "Multiple/Spoofed" or not ip: return
    try:
        with open(BANS_FILE, "a+") as f:
            f.seek(0)
            if ip not in f.read(): f.write(ip + "\n")
    except: pass

def load_persistent_bans():
    if not os.path.exists(BANS_FILE): return
    with open(BANS_FILE, "r") as f: ips = f.read().splitlines()
    for ip in ips:
        if ip and ip not in blocked_ips:
            os.system(f"sudo iptables -I INPUT -s {ip} -j DROP")
            blocked_ips.add(ip)

def remove_persistent_ban(ip):
    if not os.path.exists(BANS_FILE): return
    with open(BANS_FILE, "r") as f: ips = f.readlines()
    with open(BANS_FILE, "w") as f:
        for line in ips:
            if line.strip("\n") != ip: f.write(line)

def unban_ip(ip_address, delay=60):
    def execute_unban():
        try:
            subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip_address, "-j", "DROP"], check=True)
            if ip_address in blocked_ips: blocked_ips.remove(ip_address)
            remove_persistent_ban(ip_address)
        except: pass
    threading.Timer(delay, execute_unban).start()

def enforce_mitigation(source_ip, source_mac, attack_type, confidence, layer):
    if source_ip in blocked_ips or source_mac in blocked_macs: return
    target_id = source_ip if source_ip else source_mac
    
    if layer == 2:
        try:
            subprocess.run(["sudo", "arptables", "-I", "INPUT", "--source-mac", source_mac, "-j", "DROP"], check=True)
            blocked_macs.add(source_mac); action_taken = f"arptables DROP {source_mac}"
        except: return
    else:
        if source_ip != "Multiple/Spoofed":
            os.system(f"sudo iptables -I INPUT -s {source_ip} -j DROP")
            blocked_ips.add(source_ip); save_persistent_ban(source_ip)
            unban_ip(source_ip, delay=60); action_taken = f"iptables DROP {source_ip}"
        else: action_taken = "Rate Limiting Applied"

    logging.critical("\n" + "="*55)
    logging.critical(f"🚨 [CRITICAL THREAT DETECTED]: {attack_type}")
    logging.critical(f"🎯 TARGET IDENTITY          : {target_id}")
    logging.critical(f"🤖 ML CONFIDENCE SCORE      : {confidence}%")
    logging.critical(f"🛡️ IPS MITIGATION ACTION    : {action_taken}")
    logging.critical("="*55 + "\n")

    try:
        conn = sqlite3.connect(DB_PATH); cursor = conn.cursor()
        cursor.execute("INSERT INTO threat_alerts (source_mac, source_ip, attack_type, confidence_score, action_taken) VALUES (?, ?, ?, ?, ?)", (source_mac, source_ip, attack_type, confidence, action_taken))
        conn.commit(); conn.close()
        send_controlled_alert(attack_type, target_id, confidence, action_taken)
        send_discord_webhook(attack_type, target_id, action_taken)
        send_telegram_alert(attack_type, target_id, action_taken)
    except: pass

def packet_callback(packet):
    try:
        global live_packet_buffer
        
        # 1. Layer 7 DPI
        if packet.haslayer(Raw):
            payload = packet[Raw].load.upper()
            for signature in MALICIOUS_PAYLOADS:
                if signature.upper() in payload:
                    src_ip = packet[IP].src if packet.haslayer(IP) else (packet[IPv6].src if packet.haslayer(IPv6) else "Unknown")
                    src_mac = packet[Ether].src if packet.haslayer(Ether) else "Unknown"
                    return enforce_mitigation(src_ip, src_mac, f"Layer 7 DPI (Payload Signature Match)", 99.9, layer=7)

        # 2. Layer 2: ARP Spoofing
        if packet.haslayer(ARP) and packet[ARP].op == 2: 
            src_mac = packet[ARP].hwsrc; traffic_monitor[src_mac] += 1
            if traffic_monitor[src_mac] > 1: return enforce_mitigation(None, src_mac, "Layer 2 ARP Spoofing", 98.5, layer=2)
                
        # 3. Layer 3: IPv4 and IPv6 Support
        if packet.haslayer(IP) or packet.haslayer(IPv6):
            src_ip = packet[IP].src if packet.haslayer(IP) else packet[IPv6].src
            src_mac = packet[Ether].src if packet.haslayer(Ether) else "Unknown"
            
            if packet.haslayer(IP) and not (src_ip.startswith("10.") or src_ip.startswith("192.168.") or src_ip == "127.0.0.1"):
                try:
                    with geoip2.database.Reader(GEOIP_DB_PATH) as reader:
                        match = reader.country(src_ip)
                        if match.country.iso_code in BLOCKED_COUNTRIES: return enforce_mitigation(src_ip, src_mac, f"Geo-IP Block ({match.country.iso_code})", 100.0, layer=3)
                except: pass

            # --- PHASE 3: LIVE MACHINE LEARNING INFERENCE ---
            live_packet_buffer.append(packet)
            if len(live_packet_buffer) == 10:
                lengths = [len(p) for p in live_packet_buffer]
                syn_c = sum(1 for p in live_packet_buffer if TCP in p and p[TCP].flags.S)
                ack_c = sum(1 for p in live_packet_buffer if TCP in p and p[TCP].flags.A)
                
                try:
                    # Construct the live feature dataframe exactly like the training CSV
                    features = pd.DataFrame([{
                        'total_bytes': sum(lengths),
                        'avg_pkt_len': round(float(np.mean(lengths)), 2),
                        'var_pkt_len': round(float(np.var(lengths)), 2),
                        'syn_count': syn_c,
                        'ack_count': ack_c
                    }])
                    
                    # Feed features to the real AI brain
                    is_attack = engine_c.predict(features)[0]
                    confidence = round(engine_c.predict_proba(features)[0][1] * 100, 2)
                    
                    if is_attack == 1 and confidence > 85.0:
                        enforce_mitigation(src_ip, src_mac, "AI-Detected Volumetric DDoS", confidence, layer=3)
                except:
                    pass
                live_packet_buffer.clear() # Reset buffer for the next 10 packets

            # 4. Layer 4: Port Reconnaissance
            if packet.haslayer(TCP):
                port_tracker[src_ip].add(packet[TCP].dport)
                if len(port_tracker[src_ip]) > 20: enforce_mitigation(src_ip, src_mac, "Layer 4 Port Reconnaissance", 96.2, layer=3)

    except Exception as e:
        pass 

def resource_watchdog():
    global sniffer_active
    while True:
        if sniffer_active and psutil.cpu_percent(interval=5) > 90.0:
            trigger_internal_failsafe("Automated Watchdog (CPU Exhaustion)"); time.sleep(30); sniffer_active = True; threading.Thread(target=start_sniffer, daemon=True).start()
        else: time.sleep(10)

def database_maintenance():
    while True:
        try:
            conn = sqlite3.connect(DB_PATH); cursor = conn.cursor()
            cursor.execute("DELETE FROM threat_alerts WHERE id NOT IN (SELECT id FROM threat_alerts ORDER BY id DESC LIMIT 5000)")
            cursor.execute("DELETE FROM system_events WHERE id NOT IN (SELECT id FROM system_events ORDER BY id DESC LIMIT 1000)")
            conn.commit(); cursor.execute('VACUUM'); conn.close()
        except: pass
        time.sleep(86400)

def start_sniffer(): sniff(iface="enp0s8", prn=packet_callback, store=0, stop_filter=lambda x: not sniffer_active, promisc=True)

if __name__ == '__main__':
    logging.info("\n[*] SYSTEM ARMED: Adaptive Edge Agent Booting (WITH LIVE ML)...")
    send_lifecycle_alert("UP")
    conn = sqlite3.connect(DB_PATH); cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS threat_alerts (id INTEGER PRIMARY KEY, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, source_mac TEXT, source_ip TEXT, attack_type TEXT, confidence_score REAL, action_taken TEXT)")
    cursor.execute("CREATE TABLE IF NOT EXISTS system_events (id INTEGER PRIMARY KEY, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, event_type TEXT, description TEXT, system_state TEXT)")
    cursor.execute("INSERT INTO system_events (event_type, description, system_state) VALUES ('SYSTEM_BOOT', 'System Boot', 'ARMED')")
    conn.commit(); conn.close()
    
    load_persistent_bans()
    threading.Thread(target=start_sniffer, daemon=True).start()
    threading.Thread(target=resource_watchdog, daemon=True).start()
    threading.Thread(target=database_maintenance, daemon=True).start()
    logging.info("[*] Dashboard Online: http://127.0.0.1:5000\n[*] Waiting for traffic on enp0s8...")
    app.run(host='0.0.0.0', port=5000, use_reloader=False)
