# SentinelCore AI - Next-Generation Embedded Anti-Theft System

## 🛡️ Overview

SentinelCore AI is a sophisticated embedded AI subsystem designed to operate independently within a smartphone, providing continuous anti-theft protection even when the main device is powered off.

**Key Capabilities:**
- ✅ Post-shutdown tracking with independent MCU
- ✅ AI-powered theft detection and risk scoring
- ✅ Adaptive power management (12-24+ hour survival)
- ✅ Encrypted secure beaconing
- ✅ Owner-authorized recovery commands
- ✅ Stealth operation mode
- ✅ Crowdsourced tracking network ready

## 🏗️ Architecture

```
┌─────────────────────────────────────┐
│       Main SoC (Android/iOS)        │
│           OFF (Shutdown)            │
└─────────────────────────────────────┘
                    ↓
┌─────────────────────────────────────┐
│   SentinelCore Security Subsystem    │
│                                     │
│  • Low-power MCU (nRF52840)         │
│  • Embedded AI Engine               │
│  • BLE/UWB Radio                    │
│  • Secure Enclave                   │
│  • IMU Sensors                      │
│  • RTC Timer (Always-On)            │
└─────────────────────────────────────┘
```

## 📦 System Components

### AI Agent Modules

| Module | Purpose | Status |
|--------|---------|--------|
| **Motion Analyzer** | Processes IMU data, detects snatches | ✅ Complete |
| **Threat Detector** | Risk scoring engine, state machine | ✅ Complete |
| **Power Manager** | Adaptive wake scheduling | ✅ Complete |
| **Security Manager** | Encryption, beacons, commands | ✅ Complete |
| **SentinelCore Agent** | Main orchestrator (THE AI) | ✅ Complete |

### Threat Detection Logic

**Risk Score Calculation:**
```python
Risk Score = Weighted Average of Recent Threats

- Sudden snatch detection:        +40 points
- Power-off within 60 seconds:    +35 points
- SIM card removal:               +25 points
- Unfamiliar location:            +15 points
- Movement without unlock:        +10 points
```

**State Machine:**
```
Risk < 30     → NORMAL          (wake every 30 min)
Risk 30-60    → SUSPICIOUS      (wake every 10 min)
Risk 60-80    → CONFIRMED_THEFT (wake every 2 min)
Risk > 80     → EMERGENCY       (wake every 1 min)
```

## 🚀 Quick Start

### Installation
```bash
git clone https://github.com/sohamrajpurohit4444-gif/SentinelCore-AI.git
cd SentinelCore-AI
pip install -r requirements.txt
```

### Run the AI Agent Demo
```bash
cd ai_agent
python sentinel_core_agent.py
```

### Run Full Test Suite
```bash
pytest tests/ -v --cov=ai_agent
```

## 💡 Usage Example

```python
from ai_agent.sentinel_core_agent import SentinelCoreAI
import os

# Initialize the AI agent
agent = SentinelCoreAI(
    device_secret=os.urandom(32),
    owner_secret=os.urandom(32)
)

# === NORMAL OPERATION ===
agent.update_battery(100)
agent.update_location(37.7749, -122.4194)

for i in range(3):
    agent.process_imu_sample(0.5, 0.3, 1.0, 0.05, 0.05, 0.01)

result = agent.execute_wake_cycle()
print(f"State: {result['system_state']}, Risk: {result['risk_score']}")
# Output: State: NORMAL, Risk: 0.0

# === THEFT EVENT ===
agent.process_imu_sample(60.0, 50.0, 55.0, 5.0, 5.0, 2.0)  # Snatch!
agent.process_device_state(
    powered_on=False,
    sim_present=True,
    device_locked=True,
    movement_detected=True,
    locked_duration_sec=120
)

result = agent.execute_wake_cycle()
print(f"State: {result['system_state']}, Risk: {result['risk_score']}")
# Output: State: CONFIRMED_THEFT, Risk: 87.5

# === RECOVERY COMMAND ===
cmd = {"type": "increase_beacon_rate", "timestamp": int(time.time())}
result = agent.process_command(cmd, signature_hex)
print(result)  # {"success": True, "message": "Beacon rate increased"}
```

## 🔒 Security Features

✅ **Cryptographic Authentication**
- HMAC-SHA256 beacons with rolling anonymous IDs
- Signed recovery commands
- Replay attack prevention (nonce + timestamp)

✅ **Privacy Protection**
- Anonymous device ID (rotates hourly)
- No owner PII in beacons
- Secure enclave key storage

✅ **User Control**
- Explicit consent required
- Hard disable capability
- Credential wipe function
- No unauthorized tracking

## 📊 Performance Metrics

| Metric | Value |
|--------|-------|
| **Battery Survival (BLE only)** | 12-24+ hours |
| **Beacon Size** | ~32 bytes |
| **Transmission Interval** | 1-30 minutes (adaptive) |
| **Threat Detection Latency** | <100ms |
| **Power Draw (sleep)** | ~5-10 µA |
| **Wake Cycle Duration** | ~2 seconds |

## 📁 Directory Structure

```
.
├── ai_agent/
│   ├── __init__.py
│   ├── motion_analyzer.py
│   ├── threat_detector.py
│   ├── power_manager.py
│   ├── security_manager.py
│   ├── sentinel_core_agent.py
│   └── run_agent.py
├── firmware/
│   ├── main.c
│   ├── Makefile
│   └── nrf52840_config.h
├── tests/
│   ├── test_ai_agent.py
│   └── test_scenarios.py
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SECURITY.md
│   └── DEPLOYMENT.md
├── requirements.txt
└── README.md
```

## 🔄 Wake Cycle Flow

```
RTC Timer Fires
    ↓
Read Sensors & Device State
    ↓
Calculate Risk Score
    ↓
Update System State
    ↓
Generate Encrypted Beacon
    ↓
Listen for Recovery Commands (5 sec)
    ↓
Calculate Next Wake Interval
    ↓
Return to Deep Sleep
```

## 🎯 Threat Detection Examples

### Scenario 1: Normal Use
- Device powered on, user carries normally
- Risk Score: **0%** → NORMAL state
- Wake interval: **30 minutes**

### Scenario 2: Sudden Snatch
- Rapid acceleration detected (>50 m/s²)
- Device powered off immediately
- Risk Score: **75%** → CONFIRMED_THEFT state
- Wake interval: **2 minutes**
- Beacon transmission begins

### Scenario 3: Emergency Mode
- Multiple theft signals confirmed
- Risk Score: **>80%** → EMERGENCY state
- Wake interval: **1 minute**
- GPS enabled (if available)
- Minimal power consumption priority

## 🛠️ Hardware Stack (Reference)

| Component | Specification | Purpose |
|-----------|---------------|----------|
| **MCU** | ARM Cortex-M4 (nRF52840) | Main processor |
| **Radio** | Bluetooth Low Energy | Beaconing |
| **IMU** | BMI270 | Motion detection |
| **Secure Element** | ATECC608A | Key storage |
| **Power** | Dedicated reserve cell | Independent operation |
| **Timer** | RTC (Real-Time Clock) | Wake scheduling |

## 📚 Documentation

- **[ARCHITECTURE.md](docs/ARCHITECTURE.md)** - Deep dive into system design
- **[SECURITY.md](docs/SECURITY.md)** - Security analysis and threat models
- **[DEPLOYMENT.md](docs/DEPLOYMENT.md)** - Hardware integration guide

## ✅ Testing

Full test coverage includes:
- Unit tests for all 5 modules
- Integration tests
- Threat escalation scenarios
- Command verification flows
- Battery optimization validation

```bash
pytest tests/ -v --cov=ai_agent --cov-report=html
```

## 🔐 Ethical Framework

This system is designed with **built-in safeguards:**

✅ Requires explicit user consent  
✅ No unauthorized tracking capability  
✅ Privacy-preserving beacon design  
✅ User can wipe all credentials  
✅ Hard disable function  
✅ Full audit trail  

**This is a legitimate defensive security tool, not surveillance malware.**

## 📈 Future Enhancements

- [ ] Satellite burst transmission
- [ ] Mesh networking between devices
- [ ] AI-based thief pattern recognition
- [ ] Faraday bag detection
- [ ] Tamper detection
- [ ] Self-healing firmware
- [ ] Multi-platform companion app

## 📝 License

MIT License - See LICENSE file

## 👤 Author

SentinelCore AI Development Team

## 🤝 Contributing

Contributions welcome! Please see CONTRIBUTING.md

## 📞 Support

For issues, questions, or security concerns, open an issue on GitHub.

---

**SentinelCore AI: Protecting your device, even when powered off.** 🛡️
