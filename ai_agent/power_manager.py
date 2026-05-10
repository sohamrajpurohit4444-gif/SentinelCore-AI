"""
Power Manager - Adaptive wake cycle scheduling
"""

from enum import Enum
from datetime import datetime, timedelta
from typing import Dict


class PowerState(Enum):
    """Power/wake states"""
    DEEP_SLEEP = 0
    WAKE_CYCLE = 1
    LISTENING = 2
    GPS_ACTIVE = 3
    EMERGENCY = 4


class PowerManager:
    """
    Manages adaptive power consumption and wake scheduling
    
    Wake Intervals (configurable):
    - NORMAL: 30 minutes
    - SUSPICIOUS: 10 minutes
    - CONFIRMED_THEFT: 2 minutes
    - EMERGENCY: 1 minute
    - CRITICAL_BATTERY: 1 hour (override)
    """
    
    def __init__(self):
        self.current_state = PowerState.DEEP_SLEEP
        self.battery_percent = 100.0
        self.last_wake = datetime.now()
        self.wake_history = []
        
        # Wake intervals (in seconds)
        self.wake_intervals = {
            'NORMAL': 1800,              # 30 minutes
            'SUSPICIOUS': 600,           # 10 minutes
            'CONFIRMED_THEFT': 120,     # 2 minutes
            'EMERGENCY': 60,            # 1 minute
            'CRITICAL_BATTERY': 3600    # 1 hour
        }
        
        # Power consumption estimates (mA)
        self.power_draw = {
            'sleep': 0.001,             # 1 µA
            'ble_idle': 0.5,            # 500 µA
            'ble_transmit': 10.0,       # 10 mA
            'gps_search': 50.0,         # 50 mA
            'gps_fix': 20.0,            # 20 mA
            'imu': 1.0                  # 1 mA
        }
    
    def get_wake_interval(self, threat_state: str, battery: float) -> int:
        """
        Calculate next wake interval based on threat state and battery
        
        Args:
            threat_state: 'NORMAL', 'SUSPICIOUS', 'CONFIRMED_THEFT', 'EMERGENCY'
            battery: Battery percentage (0-100)
            
        Returns:
            Wake interval in seconds
        """
        self.battery_percent = battery
        
        # Critical battery override - extend sleep
        if battery < 5:
            return self.wake_intervals['CRITICAL_BATTERY']
        
        # Low battery - extend intervals
        if battery < 15:
            return int(self.wake_intervals.get(threat_state, 1800) * 1.5)
        
        return self.wake_intervals.get(threat_state, 1800)
    
    def estimate_survival_hours(self, threat_state: str, battery: float) -> float:
        """
        Estimate how long the device can operate in current state
        
        Args:
            threat_state: Current threat state
            battery: Current battery percentage
            
        Returns:
            Estimated survival time in hours
        """
        # Simplified calculation
        # Assumes 1000 mAh backup cell
        backup_capacity_mah = 1000
        current_battery_mah = (battery / 100.0) * backup_capacity_mah
        
        # Average power draw during wake cycle
        wake_interval = self.get_wake_interval(threat_state, battery)
        
        # Wake cycle: 2 seconds of activity, rest is sleep
        ble_time = 1.0  # 1 second BLE
        imu_time = 0.5  # 0.5 second IMU
        gps_time = 0.5  # 0.5 second GPS (if enabled)
        
        if threat_state in ['CONFIRMED_THEFT', 'EMERGENCY']:
            # GPS enabled
            activity_power = (
                (ble_time * self.power_draw['ble_transmit']) +
                (imu_time * self.power_draw['imu']) +
                (gps_time * self.power_draw['gps_fix'])
            )
        else:
            # GPS disabled
            activity_power = (
                (ble_time * self.power_draw['ble_transmit']) +
                (imu_time * self.power_draw['imu'])
            )
        
        # Idle period
        idle_time = wake_interval - 2
        idle_power = idle_time * self.power_draw['sleep']
        
        # Average power per cycle
        avg_power_cycle = (activity_power + idle_power) / wake_interval
        
        # Survival time
        hours = (current_battery_mah / avg_power_cycle) / 60.0
        
        return max(0.1, hours)  # At least 0.1 hours
    
    def record_wake(self, threat_state: str, gps_enabled: bool = False):
        """
        Record a wake cycle event
        
        Args:
            threat_state: Threat state during this wake
            gps_enabled: Whether GPS was used
        """
        self.current_state = PowerState.WAKE_CYCLE
        self.last_wake = datetime.now()
        
        self.wake_history.append({
            'timestamp': self.last_wake.isoformat(),
            'threat_state': threat_state,
            'battery': self.battery_percent,
            'gps_enabled': gps_enabled
        })
    
    def get_power_stats(self) -> Dict:
        """
        Get power management statistics
        """
        if not self.wake_history:
            return {}
        
        recent_wakes = self.wake_history[-10:]
        
        return {
            'total_wakes': len(self.wake_history),
            'recent_wakes': len(recent_wakes),
            'current_battery': self.battery_percent,
            'last_wake': self.last_wake.isoformat(),
            'average_interval': self._calculate_avg_interval(recent_wakes)
        }
    
    def _calculate_avg_interval(self, wakes: list) -> float:
        """
        Calculate average time between wakes
        """
        if len(wakes) < 2:
            return 0
        
        intervals = []
        for i in range(1, len(wakes)):
            t1 = datetime.fromisoformat(wakes[i-1]['timestamp'])
            t2 = datetime.fromisoformat(wakes[i]['timestamp'])
            intervals.append((t2 - t1).total_seconds())
        
        return sum(intervals) / len(intervals) if intervals else 0
    
    def reset(self):
        """
        Reset power manager
        """
        self.current_state = PowerState.DEEP_SLEEP
        self.battery_percent = 100.0
        self.last_wake = datetime.now()
        self.wake_history.clear()
