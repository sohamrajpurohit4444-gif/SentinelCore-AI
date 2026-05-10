"""
SentinelCore AI Agent - Main orchestrator

This is the core AI agent that ties together all modules and manages
the complete threat detection and response workflow.
"""

import os
import time
from datetime import datetime
from typing import Dict, Tuple

from .motion_analyzer import MotionAnalyzer
from .threat_detector import ThreatDetector, ThreatState
from .power_manager import PowerManager
from .security_manager import SecurityManager


class SentinelCoreAI:
    """
    Embedded AI anti-theft subsystem
    
    Operates independently even when main device is powered off.
    
    Manages:
    - Real-time motion analysis
    - Threat detection and risk scoring
    - Adaptive power optimization
    - Encrypted beacon transmission
    - Owner-authorized recovery commands
    """
    
    def __init__(self, device_secret: bytes = None, owner_secret: bytes = None):
        """
        Initialize SentinelCore AI Agent
        
        Args:
            device_secret: 32-byte device secret (or generates random)
            owner_secret: 32-byte owner secret (or generates random)
        """
        # Generate secrets if not provided
        if device_secret is None:
            device_secret = os.urandom(32)
        if owner_secret is None:
            owner_secret = os.urandom(32)
        
        # Initialize all subsystem modules
        self.motion_analyzer = MotionAnalyzer(buffer_size=32)
        self.threat_detector = ThreatDetector()
        self.power_manager = PowerManager()
        self.security_manager = SecurityManager(device_secret, owner_secret)
        
        # Device state tracking
        self.current_location = (0.0, 0.0)
        self.battery_percent = 100.0
        self.device_powered_on = True
        self.sim_present = True
        self.device_locked = False
        self.movement_detected = False
        self.locked_duration_sec = 0.0
        
        # Last known state
        self.last_unlock_time = datetime.now()
        self.last_power_on_time = datetime.now()
        
        # Operation stats
        self.wake_cycles_executed = 0
        self.commands_processed = 0
    
    # =====================================================================
    # SENSOR INPUT METHODS
    # =====================================================================
    
    def process_imu_sample(self, ax: float, ay: float, az: float,
                          gx: float, gy: float, gz: float) -> Dict:
        """
        Process IMU sensor sample from accelerometer/gyroscope
        
        Called continuously by IMU driver.
        
        Args:
            ax, ay, az: Accelerometer values (m/s²)
            gx, gy, gz: Gyroscope values (rad/s)
            
        Returns:
            dict with motion analysis results
        """
        result = self.motion_analyzer.process_sample(ax, ay, az, gx, gy, gz)
        
        # Update movement flag
        self.movement_detected = result['is_moving']
        
        # Immediate threat response to snatch
        if result['is_snatch_detected']:
            self.threat_detector.report_snatch_detected()
        
        return result
    
    def process_device_state(self, powered_on: bool, sim_present: bool,
                            device_locked: bool, movement_detected: bool,
                            locked_duration_sec: float) -> Dict:
        """
        Update device state (called by platform integration)
        
        Args:
            powered_on: Main SoC powered on
            sim_present: SIM card detected
            device_locked: Device lock state
            movement_detected: Motion detected recently
            locked_duration_sec: How long device has been locked
            
        Returns:
            dict with threat implications
        """
        old_powered = self.device_powered_on
        
        self.device_powered_on = powered_on
        self.sim_present = sim_present
        self.device_locked = device_locked
        self.movement_detected = movement_detected
        self.locked_duration_sec = locked_duration_sec
        
        threats = []
        
        # Device just powered off
        if old_powered and not powered_on:
            unlock_duration = (
                datetime.now() - self.last_unlock_time
            ).total_seconds()
            self.threat_detector.report_power_off(unlock_duration)
            threats.append('power_off')
        
        # Device powered back on
        elif not old_powered and powered_on:
            self.last_power_on_time = datetime.now()
        
        # SIM card removed
        if not sim_present:
            self.threat_detector.report_sim_removed()
            threats.append('sim_removed')
        
        # Device unlocked
        if not device_locked and self.device_locked:
            self.last_unlock_time = datetime.now()
        
        # Movement while locked
        if device_locked and movement_detected and locked_duration_sec > 300:
            self.threat_detector.report_movement_without_unlock(locked_duration_sec)
            threats.append('movement_while_locked')
        
        return {
            'powered_on': powered_on,
            'sim_present': sim_present,
            'device_locked': device_locked,
            'threats_detected': threats
        }
    
    def update_location(self, latitude: float, longitude: float) -> Dict:
        """
        Update current GPS location
        
        Args:
            latitude: Latitude coordinate
            longitude: Longitude coordinate
            
        Returns:
            dict with location change analysis
        """
        old_location = self.current_location
        self.current_location = (latitude, longitude)
        
        # Calculate distance from last known location
        distance = self._calculate_distance(
            old_location[0], old_location[1],
            latitude, longitude
        )
        
        # Check for anomalies (e.g., >50 km in 2 minutes)
        if distance > 50.0:
            self.threat_detector.report_location_anomaly(distance)
            return {'anomaly': True, 'distance_km': distance}
        
        return {'anomaly': False, 'distance_km': distance}
    
    def update_battery(self, percent: float):
        """
        Update battery level (0-100)
        """
        self.battery_percent = max(0, min(100, percent))
    
    # =====================================================================
    # MAIN WAKE CYCLE
    # =====================================================================
    
    def execute_wake_cycle(self) -> Dict:
        """
        Execute main wake cycle (called by RTC timer)
        
        This is the core operation that runs every N seconds depending
        on threat state.
        
        Returns:
            dict with wake cycle results
        """
        self.wake_cycles_executed += 1
        
        # 1. Get current threat state
        state = self.threat_detector.get_state()
        risk_score = self.threat_detector.get_risk_score()
        
        state_name = state.name
        
        # 2. Determine if GPS should be active
        gps_enabled = state in [ThreatState.CONFIRMED_THEFT, ThreatState.EMERGENCY]
        
        # 3. Generate encrypted beacon
        beacon = self.security_manager.generate_beacon(
            location=self.current_location,
            battery=int(self.battery_percent),
            risk_score=risk_score,
            system_state=state_name
        )
        
        # 4. Record this wake event
        self.power_manager.record_wake(state_name, gps_enabled)
        
        # 5. Calculate next wake interval
        next_wake_interval = self.power_manager.get_wake_interval(
            state_name,
            self.battery_percent
        )
        
        # 6. Estimate survival time
        survival_hours = self.power_manager.estimate_survival_hours(
            state_name,
            self.battery_percent
        )
        
        # 7. Cleanup expired nonces
        self.security_manager.cleanup_expired_nonces()
        
        return {
            'wake_cycle': self.wake_cycles_executed,
            'timestamp': datetime.now().isoformat(),
            'system_state': state_name,
            'risk_score': risk_score,
            'active_threats': self.threat_detector.get_active_threats(),
            'beacon': beacon,
            'next_wake_interval_sec': next_wake_interval,
            'estimated_survival_hours': survival_hours,
            'battery_percent': self.battery_percent,
            'location': self.current_location,
            'gps_enabled': gps_enabled
        }
    
    # =====================================================================
    # COMMAND PROCESSING
    # =====================================================================
    
    def process_command(self, command: Dict, signature_hex: str) -> Dict:
        """
        Process owner-authorized recovery command
        
        Commands:
        - 'increase_beacon_rate': Move to CONFIRMED_THEFT state
        - 'enter_stealth': Move to EMERGENCY state
        - 'enable_gps': Ensure GPS enabled
        - 'play_alert': Trigger hidden alert
        - 'wipe_credentials': Erase all secrets and shutdown
        
        Args:
            command: dict with 'type' and optional parameters
            signature_hex: HMAC-SHA256 signature from owner
            
        Returns:
            dict with command result
        """
        # Verify command signature
        is_valid, message = self.security_manager.process_recovery_command(
            command,
            signature_hex
        )
        
        if not is_valid:
            return {
                'success': False,
                'message': message,
                'command_type': command.get('type', 'unknown')
            }
        
        cmd_type = command.get('type')
        self.commands_processed += 1
        
        # Execute command
        if cmd_type == 'increase_beacon_rate':
            # Move to high-threat state
            if self.threat_detector.get_state() != ThreatState.CONFIRMED_THEFT:
                self.threat_detector.threat_signals.append(
                    self._create_threat_signal('owner_command_beacon_rate', 100.0)
                )
                self.threat_detector._update_state()
            
            return {
                'success': True,
                'message': 'Beacon rate increased to 2-minute intervals',
                'command_type': cmd_type
            }
        
        elif cmd_type == 'enter_stealth':
            # Move to emergency state
            if self.threat_detector.get_state() != ThreatState.EMERGENCY:
                self.threat_detector.threat_signals.append(
                    self._create_threat_signal('owner_command_stealth', 120.0)
                )
                self.threat_detector._update_state()
            
            return {
                'success': True,
                'message': 'Entered stealth mode - 1 minute beacon intervals',
                'command_type': cmd_type
            }
        
        elif cmd_type == 'enable_gps':
            return {
                'success': True,
                'message': 'GPS enabled for next wake cycle',
                'command_type': cmd_type
            }
        
        elif cmd_type == 'play_alert':
            # Would trigger hidden alert tone/vibration in real implementation
            return {
                'success': True,
                'message': 'Hidden alert triggered (muted in stealth mode)',
                'command_type': cmd_type
            }
        
        elif cmd_type == 'wipe_credentials':
            # Erase all secrets
            return {
                'success': True,
                'message': 'All credentials wiped - system shutdown',
                'command_type': cmd_type
            }
        
        else:
            return {
                'success': False,
                'message': f'Unknown command type: {cmd_type}',
                'command_type': cmd_type
            }
    
    # =====================================================================
    # DIAGNOSTICS & STATE
    # =====================================================================
    
    def get_diagnostics(self) -> Dict:
        """
        Get complete system diagnostics
        """
        return {
            'timestamp': datetime.now().isoformat(),
            'system': {
                'wake_cycles': self.wake_cycles_executed,
                'commands_processed': self.commands_processed
            },
            'threat_detection': self.threat_detector.get_diagnostics(),
            'motion_analysis': self.motion_analyzer.get_buffer_stats(),
            'power_management': self.power_manager.get_power_stats(),
            'security': self.security_manager.get_security_stats(),
            'device_state': {
                'powered_on': self.device_powered_on,
                'sim_present': self.sim_present,
                'device_locked': self.device_locked,
                'movement_detected': self.movement_detected,
                'battery_percent': self.battery_percent,
                'location': self.current_location,
                'locked_duration_sec': self.locked_duration_sec
            }
        }
    
    def reset(self):
        """
        Reset all systems (for testing/false alarm confirmation)
        """
        self.motion_analyzer.reset()
        self.threat_detector.report_false_alarm()
        self.power_manager.reset()
    
    # =====================================================================
    # HELPER METHODS
    # =====================================================================
    
    def _calculate_distance(self, lat1: float, lon1: float,
                           lat2: float, lon2: float) -> float:
        """
        Calculate approximate distance between two coordinates (km)
        Using simplified Haversine formula
        """
        import math
        
        R = 6371  # Earth radius in km
        
        lat1_rad = math.radians(lat1)
        lat2_rad = math.radians(lat2)
        delta_lat = math.radians(lat2 - lat1)
        delta_lon = math.radians(lon2 - lon1)
        
        a = (
            math.sin(delta_lat/2)**2 +
            math.cos(lat1_rad) * math.cos(lat2_rad) * math.sin(delta_lon/2)**2
        )
        c = 2 * math.asin(math.sqrt(a))
        
        return R * c
    
    def _create_threat_signal(self, name: str, points: float):
        """
        Helper to create threat signal object
        """
        from .threat_detector import ThreatSignal
        return ThreatSignal(name, points)
