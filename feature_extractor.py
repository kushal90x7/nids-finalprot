import time
import numpy as np
import pandas as pd
from scapy.all import IP, TCP, UDP
import logging

# Define the features required by the balanced model
BALANCED_FEATURE_ORDER = [
    'dur', 'proto', 'service', 'state', 'spkts', 'dpkts',
    'sbytes', 'dbytes', 'sttl', 'dttl', 'smean', 'dmean', 'is_sm_ips_ports',
    'ct_srv_dst', 'ct_dst_src_ltm', 'ct_srv_src', 'sloss', 'tcprtt', 'sinpkt'
]

class Flow:
    """Represents and calculates features for a single network flow."""
    def __init__(self, packet, flow_key):
        self.flow_key = flow_key # (src_ip, sport, dst_ip, dport, proto)
        self.start_time = packet.time
        self.last_time = packet.time
        self.protocol_num = flow_key[4]
        self.protocol_str = packet.getlayer(IP).get_field('proto').i2s[self.protocol_num].lower() if packet.haslayer(IP) else 'other'
        self.packets_ts = [] # Timestamps for inter-arrival time
        self.spkts = 0
        self.dpkts = 0
        self.sbytes = 0
        self.dbytes = 0
        self.sttl = 0
        self.dttl = 0
        self.state = 'INT' # Initial state
        self.service = '-' # Placeholder
        
        # --- FIX: Pass the initial direction ('fwd') to the update method ---
        self.update(packet, 'fwd') # Process the first packet

    def update(self, packet, direction):
        """Update flow statistics with a new packet."""
        self.last_time = packet.time
        self.packets_ts.append(packet.time)
        packet_len = len(packet)

        # Direction is now provided by the packet handler
        if direction == 'fwd':
            self.spkts += 1
            self.sbytes += packet_len
            if packet.haslayer(IP): self.sttl = packet[IP].ttl
        else: # Reverse packet
            self.dpkts += 1
            self.dbytes += packet_len
            if packet.haslayer(IP): self.dttl = packet[IP].ttl

        if packet.haslayer(TCP):
             self.state = 'CON' # Assume established after initial packet
             flags = packet.sprintf('%TCP.flags%')
             if 'F' in flags or 'R' in flags:
                  self.state = 'FIN' if 'F' in flags else 'RST'

    def get_features(self):
        """Calculate and return features for the completed flow as a DataFrame."""
        dur = self.last_time - self.start_time
        dur = max(dur, 1e-6) # Avoid zero duration

        smean = self.sbytes / self.spkts if self.spkts > 0 else 0
        dmean = self.dbytes / self.dpkts if self.dpkts > 0 else 0

        sinpkt = 0.0
        if len(self.packets_ts) > 1:
             inter_arrival_times = np.diff(sorted(self.packets_ts))
             sinpkt = np.mean(inter_arrival_times) if len(inter_arrival_times) > 0 else 0.0

        # --- Placeholders for Complex Features ---
        ct_srv_dst = 0
        ct_dst_src_ltm = 0
        ct_srv_src = 0
        sloss = 0 
        tcprtt = 0 

        features = {
            'dur': dur, 'proto': self.protocol_str, 'service': self.service, 'state': self.state,
            'spkts': self.spkts, 'dpkts': self.dpkts, 'sbytes': self.sbytes, 'dbytes': self.dbytes,
            'sttl': self.sttl, 'dttl': self.dttl, 'smean': smean, 'dmean': dmean,
            'is_sm_ips_ports': 1 if self.flow_key[0] == self.flow_key[2] and self.flow_key[1] == self.flow_key[3] else 0,
            'ct_srv_dst': ct_srv_dst, 'ct_dst_src_ltm': ct_dst_src_ltm, 'ct_srv_src': ct_srv_src,
            'sloss': sloss, 'tcprtt': tcprtt, 'sinpkt': float(sinpkt)
        }
        
        feature_row = pd.DataFrame([features])
        for col in BALANCED_FEATURE_ORDER:
            if col not in feature_row.columns:
                feature_row[col] = 0
        
        return feature_row[BALANCED_FEATURE_ORDER] # Enforce column order

class FlowFeatureExtractor:
    """Manages active flows and extracts features when they complete."""
    def __init__(self, timeout=30):
        self.active_flows = {}
        self.flow_timeout = timeout

    def process_packet(self, packet):
        """Updates or creates a flow. Returns features if a flow is terminated."""
        # This function is now also called from nids_local.py, so it needs the IP check
        if not packet.haslayer(IP) or not (packet.haslayer(TCP) or packet.haslayer(UDP)):
            return None, None, False # Return tuple to match nids_local.py expected output

        try:
            proto = packet[IP].proto
            sport = packet.sport
            dport = packet.dport

            key_fwd = (packet[IP].src, sport, packet[IP].dst, dport, proto)
            key_rev = (packet[IP].dst, dport, packet[IP].src, sport, proto)

            flow_key_to_check = None
            flow_obj_to_process = None
            flow_created = False 

            if key_fwd in self.active_flows:
                # --- FIX: Pass 'fwd' ---
                self.active_flows[key_fwd].update(packet, 'fwd') 
                flow_key_to_check = key_fwd
            elif key_rev in self.active_flows:
                # --- FIX: Pass 'rev' ---
                self.active_flows[key_rev].update(packet, 'rev') 
                flow_key_to_check = key_rev
            else: # New flow
                self.active_flows[key_fwd] = Flow(packet, key_fwd)
                flow_key_to_check = key_fwd
                flow_created = True

            # Check for TCP FIN or RST to end flow immediately
            if flow_key_to_check and TCP in packet and (packet[TCP].flags.F or packet[TCP].flags.R):
                 flow_obj_to_process = self.active_flows.pop(flow_key_to_check, None)

            if flow_obj_to_process:
                 # Return features *and* a flag indicating if it was a new flow
                 return flow_obj_to_process.get_features(), flow_obj_to_process, flow_created

        except AttributeError:
             pass 
        except Exception as e:
            logging.error(f"Error handling packet in FlowFeatureExtractor: {e}")

        # Return None, the flow object (if any), and the created flag
        return None, self.active_flows.get(flow_key_to_check), flow_created

    def check_timeouts(self):
        """Checks for timed-out flows and returns their features."""
        current_time = time.time()
        timed_out_features_list = []
        timed_out_flows = []
        timed_out_keys = [
            key for key, flow in self.active_flows.items()
            if current_time - flow.last_time > self.flow_timeout
        ]

        for key in timed_out_keys:
            flow_obj = self.active_flows.pop(key, None)
            if flow_obj:
                timed_out_features_list.append(flow_obj.get_features())
                timed_out_flows.append(flow_obj) # Also return the flow object for logging

        # Return two lists, even if empty
        return timed_out_features_list, timed_out_flows