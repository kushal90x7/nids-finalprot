import time
import pandas as pd
import numpy as np
import joblib
import os
import threading
import queue
from datetime import datetime
import logging
import argparse
import sys
from scapy.all import sniff, IP, IPv6, TCP, UDP
from nids_ui import NIDSUI
from ml_model import NIDSModel
from feature_extractor import FlowFeatureExtractor 

import socket
import threading
import json

class NetworkIDS:
    def __init__(self, interface=None, model_path="models/nids_demo_model.pkl", mode="local"): 
        script_dir_logs = os.path.dirname(__file__) if '__file__' in locals() else os.getcwd()
        log_dir = os.path.join(script_dir_logs, '..', 'logs')
        os.makedirs(log_dir, exist_ok=True)
        logging.basicConfig(
            filename=os.path.join(log_dir, 'nids_local.log'),
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s'   
        )
        
        # Store paths and configuration
        self.interface = interface
        # Ensure model path is relative to the project root
        current_file_dir = os.path.dirname(os.path.abspath(__file__))
        project_root = os.path.dirname(current_file_dir)
        self.model_path = os.path.join(project_root, model_path)
        self.stop_threads = False
        self.start_time = None
        self.trigger_port = 31337
        self.packets_analyzed = 0
        
        # Initialize queues and core components
        self.alert_queue = queue.Queue()
        self.model = NIDSModel(model_path=self.model_path)
        self.flow_extractor = FlowFeatureExtractor(timeout=5)
        
        # Initialize UI
        self.ui = NIDSUI()
        self.ui.set_emergency_stop_callback(self.emergency_stop)

        self.trigger_thread = threading.Thread(target=self._run_trigger_server, daemon=True)
        self.trigger_thread.start()

    def _run_trigger_server(self):
        try:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(('127.0.0.1', self.trigger_port))
            server.listen(5)
            server.settimeout(1)
            
            while not self.stop_threads:
                try:
                    client, addr = server.accept()
                    self._log(f"Accepted connection from {addr}", "info")
                    data = client.recv(1024).decode('utf-8')
                    self._log(f"Received data from {addr}: {data}", "info")
                    
                    try:
                        msg = json.loads(data)
                        if msg.get('type') == 'alert':
                            alert_msg = msg.get('message')
                            self.alert_queue.put(alert_msg)
                            self._alert(alert_msg)
                            self._log(f"Processed alert: {alert_msg}", "alert")
                            client.send(b'{"status": "ok"}')
                    except json.JSONDecodeError:
                        self._log(f"Invalid trigger message: {data}", "error")
                        client.send(b'{"status": "error", "message": "Invalid JSON"}')
                    finally:
                        client.close()
                except socket.timeout:
                    continue
                except Exception as e:
                    self._log(f"Error in trigger server: {e}", "error")
                    time.sleep(1)
            
            server.close()
            self._log("Trigger server stopped", "info")
        except Exception as e:
            self._log(f"Failed to start trigger server: {e}", "error")

    def _log(self, message, level="info"):
        # Always log to file first
        if level == "info": 
            logging.info(message)
        elif level == "alert": 
            logging.warning(message)
        elif level == "error": 
            logging.error(message)
            
        # Then update UI if available
        if self.ui and self.ui.root:
            try:
                self.ui.root.after(0, lambda: self.ui.add_log(f"[{datetime.now().strftime('%H:%M:%S')}] {message}", level))
            except Exception as e:
                logging.error(f"Failed to update UI log: {e}")

    def _alert(self, alert_msg):
        if self.ui and self.ui.root:
            try:
                self.ui.alert_queue.put(alert_msg)
                self.ui.root.event_generate('<<NewAlert>>')
                logging.info(f"Alert sent to UI: {alert_msg}")
            except Exception as e:
                logging.error(f"Failed to send alert to UI: {e}")

    def _update_stats(self, count): 
        if self.ui and self.ui.root:
            self.ui.root.after(0, lambda: self.ui.update_packets_count(count))

    def start_capture(self):
        try:
            self.model.load() 
            self.ui.update_model_status(f"Loaded")
            self.ui.update_status("Starting...")
            self.start_time = datetime.now()
            self._log(f"Starting capture at {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}", "info")

            capture_thread = threading.Thread(target=self._capture_packets_thread, daemon=True)
            analysis_thread = threading.Thread(target=self._analyze_flows_thread, daemon=True)
            alert_thread = threading.Thread(target=self._process_alerts_thread, daemon=True) 
            
            capture_thread.start()
            analysis_thread.start()
            alert_thread.start()
            
            self.ui.update_capture_status("Running")
            self.ui.update_status("Monitoring network traffic")
            self._log("NIDS started successfully", "success")
            
        except Exception as e:
            error_msg = f"Error starting NIDS: {e}"
            logging.error(error_msg, exc_info=True)
            self.ui.add_error(error_msg)

    def _capture_packets_thread(self):
        self._log("Capture thread started.")
        
        def nested_packet_handler(packet):
            if self.stop_threads: return
            
            # Handle both IPv4 and IPv6
            ip_layer = None
            if packet.haslayer(IP):
                ip_layer = packet[IP]
            elif packet.haslayer(IPv6):
                ip_layer = packet[IPv6]
            else:
                return
                
            self.packets_analyzed += 1
            if self.packets_analyzed % 50 == 0:
                self._update_stats(self.packets_analyzed)
            
            try:
                if not (packet.haslayer(TCP) or packet.haslayer(UDP)): return
                
                # Update port activity in UI
                if packet.haslayer(TCP) or packet.haslayer(UDP):
                    sport = packet.sport
                    dport = packet.dport
                    proto = "TCP" if packet.haslayer(TCP) else "UDP"
                    src_ip = ip_layer.src
                    dst_ip = ip_layer.dst
                    self.ui.update_port_activity(sport, proto, src_ip=src_ip, dst_ip=dst_ip)
                    self.ui.update_port_activity(dport, proto, src_ip=dst_ip, dst_ip=src_ip)

                finished_flow_features_df, flow_obj, new_flow = self.flow_extractor.process_packet(packet)
                
                if new_flow and flow_obj:
                    # Log new flows with protocol info
                    proto = "TCP" if packet.haslayer(TCP) else "UDP" if packet.haslayer(UDP) else "OTHER"
                    log_msg = (f"New Flow Started: {flow_obj.flow_key[0]}:{flow_obj.flow_key[1]} -> "
                             f"{flow_obj.flow_key[2]}:{flow_obj.flow_key[3]} ({proto})")
                    self._log(log_msg, "info")

                if finished_flow_features_df is not None and flow_obj is not None:
                    proto = "TCP" if packet.haslayer(TCP) else "UDP" if packet.haslayer(UDP) else "OTHER"
                    log_msg = (f"Flow Ended: {flow_obj.flow_key[0]}:{flow_obj.flow_key[1]} -> "
                             f"{flow_obj.flow_key[2]}:{flow_obj.flow_key[3]} ({proto})")
                    self._log(log_msg, "info")
                    self.alert_queue.put(finished_flow_features_df)
            except Exception as e:
                self._log(f"Error in packet handler: {e}", "error")
        
        try:
            sniff(
                iface=self.interface,
                prn=nested_packet_handler, 
                store=0,
                stop_filter=lambda p: self.stop_threads
            )
        except Exception as e:
            self._log(f"FATAL: Packet capture error: {e}. Check permissions/interface.", "error")
        self._log("Capture thread finished.")
    
    # Duplicate init removed - already defined at top of file

    def _is_duplicate_alert(self, flow_info, confidence):
        current_time = time.time()
        
        # Create a more specific key including packet counts
        alert_key = (f"{flow_info['proto']}_{flow_info['state']}_"
                    f"{flow_info['spkts']}_{flow_info['dpkts']}")
        
        # Use a shorter window for deduplication
        if alert_key in self.recent_alerts:
            last_time = self.recent_alerts[alert_key]
            if current_time - last_time < 5:  # 5 second window
                return True
                
        # Update the last seen time
        self.recent_alerts[alert_key] = current_time
        
        # Clean up old alerts
        self.recent_alerts = {k: v for k, v in self.recent_alerts.items() 
                            if current_time - v < 5}
        
        return False

    def _process_and_predict(self, features_df):
        if not self.model or not self.model.is_trained:
            self._log("Model not loaded, skipping prediction.", "warning")
            return

        try:
            # Get flow info for logging
            flow_info = features_df.iloc[0]
            
            # Always log flow details for debugging
            self._log(
                f"Flow Analysis: "
                f"Duration={flow_info['dur']:.2f}s, "
                f"Packets(s→d)={flow_info['spkts']}→{flow_info['dpkts']}, "
                f"Bytes(s→d)={flow_info['sbytes']}→{flow_info['dbytes']}, "
                f"Proto={flow_info['proto']}, "
                f"State={flow_info['state']}", 
                "info"
            )
            
            # Make prediction
            prediction = self.model.predict(features_df)
            confidence = self.model.predict_proba(features_df)[0][1]
            
            # Log prediction details
            self._log(f"Prediction: {prediction}, Confidence: {confidence:.2%}", "info")
            
            # Only use ML model predictions
            alert_condition = (
                prediction == 1 and 
                confidence > 0.95 and
                not self._is_duplicate_alert(flow_info, confidence)
            )
            
            if alert_condition:
                alert_msg = (f"ML Model Alert! "
                           f"Source: {flow_info['proto'].upper()} {flow_info['state']}, "
                           f"Confidence: {confidence:.1%}, "
                           f"Packets: {flow_info['spkts']}→{flow_info['dpkts']}")
                
                # Use the standard alert mechanism
                self.alert_queue.put(alert_msg)
                self._alert(alert_msg)  # This will handle UI update
                self._log(alert_msg, "alert") 

        except ValueError as ve:
             self._log(f"Prediction ValueError (feature mismatch): {ve}", "error")
        except Exception as e:
            self._log(f"Prediction error: {e}", "error")
            
    def _analyze_flows_thread(self):
        """Thread target for checking flow timeouts."""
        self._log("Analysis thread (timeout checker) started.")
        while not self.stop_threads:
            try:
                timed_out_features_list, timed_out_flows = self.flow_extractor.check_timeouts()
                
                if timed_out_features_list:
                    for i, features_df in enumerate(timed_out_features_list):
                        flow_obj = timed_out_flows[i]
                        log_msg = f"Flow Timed Out: {flow_obj.flow_key[0]} -> {flow_obj.flow_key[2]}. Processing..."
                        self._log(log_msg, "info")
                        self.alert_queue.put(features_df) 
                
                time.sleep(1) # Check timeouts every second
            except Exception as e:
                self._log(f"Analysis loop error: {e}", "error")
                time.sleep(5)
        self._log("Analysis thread finished.")

    def _format_packet_info(self, packet):
        """Format packet information for display"""
        # Get IP layer (v4 or v6)
        ip_layer = None
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            ip_ver = "IPv4"
        elif packet.haslayer(IPv6):
            ip_layer = packet[IPv6]
            ip_ver = "IPv6"
        else:
            return "Non-IP packet"
            
        # Get transport layer info
        if packet.haslayer(TCP):
            proto = "TCP"
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            flags = packet[TCP].flags
            flags_str = f"[{flags}]"
        elif packet.haslayer(UDP):
            proto = "UDP"
            sport = packet[UDP].sport
            dport = packet[UDP].dport
            flags_str = ""
        else:
            proto = "Other"
            sport = "N/A"
            dport = "N/A"
            flags_str = ""
            
        return (f"{ip_ver} {proto} {flags_str} "
                f"{ip_layer.src}:{sport} -> {ip_layer.dst}:{dport}")

    def _process_alerts_thread(self):
        """Pulls items (features OR alert strings) from the queue, predicts if needed, and sends alerts to the UI."""
        while not self.stop_threads:
            try:
                item = self.alert_queue.get(timeout=1)
                
                if isinstance(item, pd.DataFrame):
                    # This is a feature set, needs prediction
                    self._process_and_predict(item) 
                elif isinstance(item, str):
                    # This is a formatted alert string, send to UI
                    self._log(item, "alert") 
                    if self.ui:
                        self.ui.alert_queue.put(item) 
                        self.ui.root.event_generate('<<NewAlert>>') 
                
            except queue.Empty:
                continue
            except Exception as e:
                self._log(f"Alert processing error: {e}", "error")
        self._log("Alert thread finished.")

    def emergency_stop(self):
        self._log("Emergency stop triggered!", "alert")
        self.stop_threads = True
        self.ui.update_status("Shutting Down")
        self.ui.update_capture_status("Stopped")
        if self.start_time:
            self.ui.root.after(1500, self.ui.root.destroy)
            
    def stop(self):
        self.stop_threads = True
        self._log("NIDS stopping...", "info")
        self.ui.update_status("Stopped")
        self.ui.update_capture_status("Stopped")
        self.ui.root.after(100, self.ui.root.quit)

    def run(self):
        try:
            self.start_capture()
            self.ui.start()
        except KeyboardInterrupt:
            self.stop()
        except Exception as e:
            self.ui.add_error(f"Runtime error: {e}")
            self.ui.update_status("Error")
            self.stop()

if __name__ == "__main__":
    if not tkinter_available or NIDSUI is None:
        print("CRITICAL ERROR: Tkinter or nids_ui.py not found.")
        sys.exit(1)

    parser = argparse.ArgumentParser(description='Network Intrusion Detection System (Local UI Version)')
    parser.add_argument('--interface', help='Network interface to monitor (optional)')
    parser.add_argument('--model', default='balanced_nids_model.pkl',
                        help='Name of the model file in the ../models/ directory')
    parser.add_argument('--mode', choices=['normal', 'local'], default='normal',
                        help='Run mode: normal or local (with TCP trigger server)')
    
    args = parser.parse_args()

    script_dir = os.path.dirname(__file__) if '__file__' in locals() else os.getcwd()
    model_file_path = os.path.join(script_dir, '..', 'models', args.model)

    if not os.path.exists(model_file_path):
         print(f"FATAL ERROR: Specified model file not found: {model_file_path}")
         sys.exit(1)

    try:
        nids_instance = NetworkIDS(
            interface=args.interface, 
            model_path=model_file_path,
            mode=args.mode
        )
        nids_instance.run()
    except Exception as main_e:
        print(f"An error occurred: {main_e}")
    finally:
        stop_threads = True
        print("Shutting down NIDS...")