"""
Motion Analyzer - Processes IMU sensor data and detects threat patterns
"""

import math
from collections import deque
from typing import Tuple


class MotionAnalyzer:
    """
    Analyzes accelerometer and gyroscope data to detect:
    - Sudden snatch events
    - Movement patterns
    - Motion signatures
    """
    
    def __init__(self, buffer_size: int = 32):
        self.buffer_size = buffer_size
        self.accel_samples = deque(maxlen=buffer_size)
        self.gyro_samples = deque(maxlen=buffer_size)
        
        # Thresholds (calibrated for typical phone handling)
        self.snatch_threshold = 50.0  # m/s² - sudden grab
        self.movement_threshold = 2.0  # m/s² - general movement
        
    def process_sample(self, ax: float, ay: float, az: float,
                       gx: float, gy: float, gz: float) -> dict:
        """
        Process a single IMU sample
        
        Args:
            ax, ay, az: Accelerometer values (m/s²)
            gx, gy, gz: Gyroscope values (rad/s)
            
        Returns:
            dict with detection results
        """
        # Store sample
        self.accel_samples.append((ax, ay, az))
        self.gyro_samples.append((gx, gy, gz))
        
        # Analyze
        accel_mag = math.sqrt(ax*ax + ay*ay + az*az)
        gyro_mag = math.sqrt(gx*gx + gy*gy + gz*gz)
        
        is_snatch = self._detect_snatch(accel_mag)
        is_moving = accel_mag > self.movement_threshold
        pattern = self._classify_movement()
        
        return {
            'accel_magnitude': accel_mag,
            'gyro_magnitude': gyro_mag,
            'is_snatch_detected': is_snatch,
            'is_moving': is_moving,
            'movement_pattern': pattern,
            'buffer_size': len(self.accel_samples)
        }
    
    def _detect_snatch(self, accel_mag: float) -> bool:
        """
        Detect sudden snatch/grab events
        
        Snatch characterized by:
        - Rapid acceleration (>50 m/s²)
        - Brief duration
        - High magnitude spike
        """
        if accel_mag > self.snatch_threshold:
            # Confirm with recent history
            if len(self.accel_samples) >= 2:
                prev_mag = math.sqrt(
                    self.accel_samples[-2][0]**2 +
                    self.accel_samples[-2][1]**2 +
                    self.accel_samples[-2][2]**2
                )
                
                # Sudden jump = snatch
                if accel_mag > prev_mag * 1.5:
                    return True
        
        return False
    
    def _classify_movement(self) -> str:
        """
        Classify movement pattern from buffer
        
        Returns:
            'stationary', 'walking', 'running', 'vehicle'
        """
        if len(self.accel_samples) < 10:
            return 'unknown'
        
        # Calculate average acceleration magnitude
        avg_accel = 0
        for ax, ay, az in list(self.accel_samples)[-10:]:
            avg_accel += math.sqrt(ax*ax + ay*ay + az*az)
        avg_accel /= 10
        
        # Classify
        if avg_accel < 1.5:
            return 'stationary'
        elif avg_accel < 5.0:
            return 'walking'
        elif avg_accel < 15.0:
            return 'running'
        else:
            return 'vehicle'
    
    def get_buffer_stats(self) -> dict:
        """
        Get statistics from current buffer
        """
        if not self.accel_samples:
            return {}
        
        mags = [
            math.sqrt(ax*ax + ay*ay + az*az)
            for ax, ay, az in self.accel_samples
        ]
        
        return {
            'buffer_size': len(mags),
            'max_accel': max(mags),
            'min_accel': min(mags),
            'avg_accel': sum(mags) / len(mags),
            'variance': self._calculate_variance(mags)
        }
    
    def _calculate_variance(self, values: list) -> float:
        """
        Calculate variance of values
        """
        if not values:
            return 0
        mean = sum(values) / len(values)
        return sum((x - mean)**2 for x in values) / len(values)
    
    def reset(self):
        """
        Reset buffers
        """
        self.accel_samples.clear()
        self.gyro_samples.clear()
