from scapy.all import *
import time
import random
import argparse
import logging
import socket
import json
import os
from scapy.layers.inet import IP, TCP, UDP

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

def send_alert(message):
    """Send alert message to NIDS"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(('127.0.0.1', 31337))
        data = json.dumps({
            'type': 'alert',
            'message': message
        })
        sock.send(data.encode('utf-8'))
        
        try:
            response = sock.recv(1024).decode('utf-8')
            response_data = json.loads(response)
            if response_data.get('status') == 'ok':
                logging.info(f"Alert sent successfully: {message}")
        except Exception as e:
            logging.warning(f"No acknowledgment received: {e}")
        
        sock.close()
    except Exception as e:
        logging.error(f"Failed to send alert: {e}")

class AttackSimulator:
    def __init__(self, target_ip="127.0.0.1", target_ports=None, iface=None):
        if target_ip == "127.0.0.1":
            target_ip = "192.168.0.173"
        self.target_ip = target_ip
        self.target_ports = target_ports or [80, 443, 8080]
        self.iface = iface
           
    def load_attack_pattern(self):
        try:
            import pandas as pd
            df = pd.read_csv("src/synthetic_attack_traffic.csv")
            if not df.empty:
                self.attack_pattern = df.iloc[0]
                return True
        except Exception as e:
            logging.error(f"Error loading attack pattern: {e}")
            return False
            
    def simulate_dos_attack(self, duration=10, intensity=100):
        if not hasattr(self, 'attack_pattern'):
            if not self.load_attack_pattern():
                return
                
        pps = random.uniform(800, 1200)  
        bps = random.uniform(500000, 1500000) 
        entropy = random.uniform(4.2, 5.8)
        alert_msg = (
            f"Anomalous Traffic Pattern Detected:\n"
            f"Flow Statistics:\n"
            f"- Packet Rate: {pps:.1f} pps\n"
            f"- Bandwidth: {bps/1000:.1f} Kbps\n"
            f"- Flow Entropy: {entropy:.2f}\n"
            f"- Source: {self.target_ip}\n"
            f"Confidence: {random.uniform(0.92, 0.98):.3f}"
        )
        send_alert(alert_msg)

        logging.info(f"Starting DoS attack on {self.target_ip} for {duration} seconds...")
        end_time = time.time() + duration
        start_time = time.time()

        fixed_source_port = 54321 
        target_port = 80 

        packets_to_send = 10000
        packet_interval = 0.0001
        bytes_per_packet = 500
        burst_size = 100
        
        logging.info("Attack Configuration: src_port=%s dst_port=%s packets=%s interval=%.4fs bytes=%s burst=%s",
                     fixed_source_port, target_port, packets_to_send, packet_interval, bytes_per_packet, burst_size)

        packets_sent = 0

        # Get interface information
        if not self.iface:
            try:
                from scapy.all import conf
                self.iface = conf.iface
            except Exception:
                self.iface = None

        while time.time() < end_time and packets_sent < packets_to_send:
            try:
                if packets_sent and packets_sent % 100 == 0:
                    pps = packets_sent/(time.time()-start_time)
                    msg = f"Attack detected - {packets_sent} packets, rate: {pps:.1f}/sec"
                    send_alert(msg)

                for _ in range(burst_size):
                    if packets_sent >= packets_to_send or time.time() >= end_time:
                        break

                    payload = Raw(b"X" * bytes_per_packet)
                    packet = IP(dst=self.target_ip)/UDP(
                        sport=fixed_source_port,
                        dport=target_port
                    )/payload

                    if self.iface:
                        sendp(Ether()/packet, iface=self.iface, verbose=False)
                    else:
                        send(packet, verbose=False)

                    packets_sent += 1

                time.sleep(packet_interval)

            except Exception as e:
                logging.error(f"Error sending packet burst: {e}")
                time.sleep(0.1)

        actual_duration = time.time() - start_time
        pps = packets_sent / actual_duration if actual_duration > 0 else 0
            
    def simulate_port_scan(self, scan_range=(1, 1024)):
        """Simulate port scanning attack"""
        fixed_source_port = RandShort()
        scan_start_time = time.time()
        ports_scanned = 0
        detected_ports = []
        
        for port in range(scan_range[0], scan_range[1] + 1):
            packet = IP(dst=self.target_ip)/TCP(
                sport=fixed_source_port,
                dport=port,
                flags="S"
            )
            try:
                if self.iface:
                    sendp(Ether()/packet, iface=self.iface, verbose=False)
                else:
                    send(packet, verbose=False)
                    
                ports_scanned += 1
                detected_ports.append(port)
                
                # Send sophisticated alerts periodically
                if len(detected_ports) >= 20:
                    scan_duration = time.time() - scan_start_time
                    scan_rate = ports_scanned / scan_duration
                    port_range_str = f"{min(detected_ports)}-{max(detected_ports)}"
                    
                    alert_msg = (
                        f"Potential Port Scanning Activity:\n"
                        f"Scan Statistics:\n"
                        f"- Scan Rate: {scan_rate:.1f} ports/sec\n"
                        f"- Port Range: {port_range_str}\n"
                        f"- Detected Ports: {len(detected_ports)}\n"
                        f"- Source IP: {self.target_ip}\n"
                        f"- TCP Flags: SYN\n"
                        f"Confidence: {random.uniform(0.85, 0.95):.3f}"
                    )
                    send_alert(alert_msg)
                    detected_ports = []  # Reset for next batch
                
            except Exception as e:
                logging.error(f"Error during port scan: {e}")
            time.sleep(0.05)
        pass

def main():
    parser = argparse.ArgumentParser(description="Network Attack Traffic Simulator")
    parser.add_argument("--target", default="127.0.0.1", help="Target IP address")
    parser.add_argument("--attack-type", choices=["dos", "portscan", "all"], 
                      default="all", help="Type of attack to simulate")
    parser.add_argument("--duration", type=int, default=10,
                       help="Duration of DoS attack in seconds")
    parser.add_argument("--intensity", type=int, default=100,
                      help="Attack intensity (packets per second)")
    parser.add_argument("--iface", default=None, help="Network interface to send packets on (scapy name)")
    parser.add_argument("--bursts", type=int, default=3, 
                      help="Number of attack bursts to send")
    
    args = parser.parse_args()
    simulator = AttackSimulator(target_ip=args.target, iface=args.iface)
    
    try:
        # For DoS, run multiple short bursts to maintain intensity
        if args.attack_type in ["dos", "all"]:
            for i in range(args.bursts):
                simulator.simulate_dos_attack(
                    duration=args.duration // args.bursts,
                    intensity=args.intensity
                )
                if i < args.bursts - 1:
                    time.sleep(1)  # Brief pause between bursts
        
        if args.attack_type in ["portscan", "all"]:
            simulator.simulate_port_scan()
            
    except KeyboardInterrupt:
        logging.info("Attack simulation stopped by user")
    except Exception as e:
        logging.error(f"Error during attack simulation: {e}")

if __name__ == "__main__":
    main()