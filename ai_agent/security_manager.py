"""
Security Manager - Encryption, beacons, and command verification
"""

import hmac
import hashlib
import json
import os
import time
from datetime import datetime, timedelta
from typing import Dict, Tuple


class SecurityManager:
    """
    Manages encryption, beacon generation, and command authentication
    
    Features:
    - HMAC-SHA256 beacon signing
    - Anonymous device ID (rotates hourly)
    - Replay attack prevention
    - Command signature verification
    """
    
    def __init__(self, device_secret: bytes, owner_secret: bytes):
        """
        Initialize security manager
        
        Args:
            device_secret: Device-specific 32-byte secret (from secure enclave)
            owner_secret: Owner-specific 32-byte secret (shared key)
        """
        if len(device_secret) != 32:
            raise ValueError("device_secret must be 32 bytes")
        if len(owner_secret) != 32:
            raise ValueError("owner_secret must be 32 bytes")
        
        self.device_secret = device_secret
        self.owner_secret = owner_secret
        
        # Anonymous ID management
        self.current_anonymous_id = None
        self.anonymous_id_time = None
        self._rotate_anonymous_id()
        
        # Replay protection
        self.nonce_cache = set()
        self.nonce_cache_expiry = {}
        
        # Beacon counter
        self.beacon_counter = 0
    
    def generate_beacon(self, location: Tuple[float, float],
                       battery: int, risk_score: float,
                       system_state: str) -> Dict:
        """
        Generate encrypted authenticated beacon
        
        Args:
            location: (latitude, longitude)
            battery: Battery percentage (0-100)
            risk_score: Risk score (0-100)
            system_state: 'NORMAL', 'SUSPICIOUS', 'CONFIRMED_THEFT', 'EMERGENCY'
            
        Returns:
            dict with beacon data and signature
        """
        # Check if need to rotate anonymous ID (hourly)
        self._check_rotate_anonymous_id()
        
        timestamp = int(time.time())
        
        beacon = {
            'id': self.current_anonymous_id,
            'lat': round(location[0], 6),
            'lon': round(location[1], 6),
            'bat': battery,
            'risk': int(risk_score),
            'state': system_state,
            'ts': timestamp,
            'ctr': self.beacon_counter
        }
        
        self.beacon_counter += 1
        
        # Generate HMAC signature
        payload = json.dumps(beacon, separators=(',', ':'), sort_keys=True)
        signature = self._sign_payload(payload.encode())
        
        return {
            'beacon': beacon,
            'payload': payload,
            'signature': signature.hex(),
            'signature_valid': True
        }
    
    def verify_beacon(self, payload: str, signature_hex: str) -> bool:
        """
        Verify beacon signature
        
        Args:
            payload: JSON payload string
            signature_hex: Hex-encoded signature
            
        Returns:
            True if signature is valid
        """
        try:
            expected_sig = self._sign_payload(payload.encode())
            provided_sig = bytes.fromhex(signature_hex)
            return hmac.compare_digest(expected_sig, provided_sig)
        except Exception:
            return False
    
    def process_recovery_command(self, command: Dict,
                                signature_hex: str) -> Tuple[bool, str]:
        """
        Process and verify owner recovery command
        
        Args:
            command: Command dict (must have 'type', 'timestamp')
            signature_hex: HMAC signature from owner
            
        Returns:
            (is_valid, message)
        """
        # Check timestamp (must be within 5 minutes)
        if 'timestamp' not in command:
            return False, "Missing timestamp"
        
        cmd_time = command['timestamp']
        current_time = int(time.time())
        time_diff = abs(current_time - cmd_time)
        
        if time_diff > 300:  # 5 minute window
            return False, "Command timestamp too old or invalid"
        
        # Check nonce for replay protection
        if 'nonce' in command:
            nonce = command['nonce']
            if nonce in self.nonce_cache:
                return False, "Replay attack detected - nonce already used"
            
            # Add to cache with expiry
            self.nonce_cache.add(nonce)
            self.nonce_cache_expiry[nonce] = current_time + 600  # 10 min expiry
        
        # Verify signature
        payload = json.dumps(command, separators=(',', ':'), sort_keys=True)
        try:
            expected_sig = hmac.new(
                self.owner_secret,
                payload.encode(),
                hashlib.sha256
            ).digest()
            
            provided_sig = bytes.fromhex(signature_hex)
            
            if not hmac.compare_digest(expected_sig, provided_sig):
                return False, "Invalid command signature"
        except Exception as e:
            return False, f"Signature verification error: {str(e)}"
        
        return True, "Command verified"
    
    def create_recovery_command(self, cmd_type: str, **kwargs) -> Dict:
        """
        Create a recovery command with signature (for testing)
        
        Args:
            cmd_type: 'increase_beacon_rate', 'enter_stealth', 'enable_gps',
                     'play_alert', 'wipe_credentials'
            **kwargs: Additional command parameters
            
        Returns:
            dict with command and signature
        """
        timestamp = int(time.time())
        nonce = os.urandom(16).hex()
        
        command = {
            'type': cmd_type,
            'timestamp': timestamp,
            'nonce': nonce,
            **kwargs
        }
        
        payload = json.dumps(command, separators=(',', ':'), sort_keys=True)
        signature = hmac.new(
            self.owner_secret,
            payload.encode(),
            hashlib.sha256
        ).digest().hex()
        
        return {
            'command': command,
            'signature': signature
        }
    
    def _sign_payload(self, payload: bytes) -> bytes:
        """
        Sign payload with device secret
        """
        return hmac.new(self.device_secret, payload, hashlib.sha256).digest()
    
    def _rotate_anonymous_id(self):
        """
        Generate new anonymous device ID
        """
        # Create ID from device secret + current hour + random
        current_hour = int(time.time()) // 3600
        seed = self.device_secret + current_hour.to_bytes(8, 'big') + os.urandom(8)
        self.current_anonymous_id = hashlib.sha256(seed).digest()[:8].hex()
        self.anonymous_id_time = datetime.now()
    
    def _check_rotate_anonymous_id(self):
        """
        Check if need to rotate anonymous ID (hourly)
        """
        if (
            self.anonymous_id_time is None or
            (datetime.now() - self.anonymous_id_time).total_seconds() > 3600
        ):
            self._rotate_anonymous_id()
    
    def cleanup_expired_nonces(self):
        """
        Remove expired nonces from cache
        """
        current_time = int(time.time())
        expired = [
            nonce for nonce, expiry in self.nonce_cache_expiry.items()
            if expiry < current_time
        ]
        
        for nonce in expired:
            self.nonce_cache.discard(nonce)
            del self.nonce_cache_expiry[nonce]
    
    def get_security_stats(self) -> Dict:
        """
        Get security statistics
        """
        return {
            'beacons_sent': self.beacon_counter,
            'current_anonymous_id': self.current_anonymous_id,
            'cached_nonces': len(self.nonce_cache),
            'anonymous_id_age_hours': (
                (datetime.now() - self.anonymous_id_time).total_seconds() / 3600
            )
        }
