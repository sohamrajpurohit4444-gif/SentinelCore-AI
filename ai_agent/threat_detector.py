"""
Threat Detector - Risk scoring engine with state machine
"""

from enum import Enum
from datetime import datetime, timedelta
from typing import List, Tuple


class ThreatState(Enum):
    """System state based on threat level"""
    NORMAL = 0              # Risk < 30%
    SUSPICIOUS = 1          # Risk 30-60%
    CONFIRMED_THEFT = 2     # Risk 60-80%
    EMERGENCY = 3           # Risk > 80%


class ThreatSignal:
    """Represents a detected threat signal"""
    
    def __init__(self, name: str, points: float, timestamp: datetime = None):
        self.name = name
        self.points = points
        self.timestamp = timestamp or datetime.now()
        self.age_weight = 1.0  # Decays with time
    
    def update_age_weight(self, current_time: datetime):
        """Decay weight based on age (exponential decay)"""
        age_seconds = (current_time - self.timestamp).total_seconds()
        # Decay factor: weight = e^(-age/300)
        # Half-life: 5 minutes
        self.age_weight = math.exp(-age_seconds / 300.0)


class ThreatDetector:
    """
    Multi-signal threat detection with weighted scoring
    
    Threat Signals:
    - Sudden snatch/acceleration: +40
    - Power-off within 60s: +35
    - SIM removal: +25
    - Unfamiliar location: +15
    - Movement without unlock: +10
    """
    
    def __init__(self):
        self.threat_signals: List[ThreatSignal] = []
        self.state = ThreatState.NORMAL
        self.risk_score = 0.0
        self.state_changed_at = datetime.now()
        
        # Threat signal history (for diagnostics)
        self.state_history = []
        
    def report_snatch_detected(self):
        """Report sudden acceleration/snatch event"""
        self.threat_signals.append(ThreatSignal('snatch_detected', 40.0))
        self._update_state()
    
    def report_power_off(self, seconds_since_unlock: float):
        """
        Report device power-off
        
        Args:
            seconds_since_unlock: How long since device was unlocked
        """
        # More suspicious if powered off shortly after snatch
        if seconds_since_unlock < 60:
            self.threat_signals.append(ThreatSignal('power_off_soon', 35.0))
        else:
            self.threat_signals.append(ThreatSignal('power_off', 20.0))
        self._update_state()
    
    def report_sim_removed(self):
        """Report SIM card removal"""
        self.threat_signals.append(ThreatSignal('sim_removed', 25.0))
        self._update_state()
    
    def report_location_anomaly(self, km_distance: float):
        """
        Report unexpected location change
        
        Args:
            km_distance: Distance traveled since last check
        """
        # Higher threat if traveled far in short time
        points = min(20.0, km_distance / 10.0)  # Cap at 20 points
        self.threat_signals.append(ThreatSignal(f'location_anomaly_{km_distance:.1f}km', points))
        self._update_state()
    
    def report_movement_without_unlock(self, seconds_moving: float):
        """
        Report movement while device locked
        
        Args:
            seconds_moving: How long device has been moving while locked
        """
        if seconds_moving > 300:  # > 5 minutes
            self.threat_signals.append(ThreatSignal('prolonged_movement_locked', 15.0))
            self._update_state()
    
    def report_false_alarm(self):
        """User confirmed false alarm - clear threat signals"""
        self.threat_signals.clear()
        self.state = ThreatState.NORMAL
        self.risk_score = 0.0
        self._update_state()
    
    def _update_state(self):
        """
        Calculate composite risk score and update state
        """
        import math
        
        current_time = datetime.now()
        
        # Update age weights for all signals
        for signal in self.threat_signals:
            signal.update_age_weight(current_time)
        
        # Remove stale signals (weight < 0.05)
        self.threat_signals = [
            s for s in self.threat_signals if s.age_weight > 0.05
        ]
        
        # Calculate composite risk (weighted average)
        if self.threat_signals:
            weighted_sum = sum(
                signal.points * signal.age_weight
                for signal in self.threat_signals
            )
            total_weight = sum(signal.age_weight for signal in self.threat_signals)
            self.risk_score = weighted_sum / total_weight
        else:
            self.risk_score = 0.0
        
        # Update state based on risk
        old_state = self.state
        
        if self.risk_score < 30:
            self.state = ThreatState.NORMAL
        elif self.risk_score < 60:
            self.state = ThreatState.SUSPICIOUS
        elif self.risk_score < 80:
            self.state = ThreatState.CONFIRMED_THEFT
        else:
            self.state = ThreatState.EMERGENCY
        
        # Record state change
        if old_state != self.state:
            self.state_changed_at = current_time
            self.state_history.append({
                'timestamp': current_time.isoformat(),
                'old_state': old_state.name,
                'new_state': self.state.name,
                'risk_score': self.risk_score
            })
    
    def get_state(self) -> ThreatState:
        """
        Get current threat state
        """
        return self.state
    
    def get_risk_score(self) -> float:
        """
        Get current risk score (0-100)
        """
        return min(100.0, self.risk_score)
    
    def get_active_threats(self) -> List[dict]:
        """
        Get list of currently active threats
        """
        return [
            {
                'name': signal.name,
                'points': signal.points,
                'age_weight': signal.age_weight,
                'effective_points': signal.points * signal.age_weight
            }
            for signal in self.threat_signals
        ]
    
    def get_diagnostics(self) -> dict:
        """
        Get detailed diagnostic information
        """
        return {
            'current_state': self.state.name,
            'risk_score': self.risk_score,
            'active_threats': self.get_active_threats(),
            'state_changed_at': self.state_changed_at.isoformat(),
            'state_history': self.state_history[-10:]  # Last 10 changes
        }


import math
