AI Powered Anomaly Detector

A Computer Networks project that captures live network packets, shows them on a web dashboard and raises alerts for suspicious activity.

Features
Live packet capture with TShark and PyShark
Real-time table, statistics and charts through Socket.IO
TCP, UDP, ICMP, DNS and HTTP classification
Rule-based alerts: port scans, repeated connection attempts, ping floods, traffic spikes
Isolation Forest model that learns from the network's own traffic
No database required
Tech stack

Python 3.12, Flask, Flask-SocketIO, PyShark, scikit-learn, HTML, CSS, JavaScript, Chart.js

Requirements

Windows 10, Wireshark (with TShark), Npcap and an internet connection for first-time setup.

How to run
Run start.bat in AI_Powered_Anomaly_Detector_Backend.
Run start.bat in SentinelAI_Frontend.
Log in with admin / sentinel123 (demo login only).
Open Live Packet Monitor, choose your network interface and click Start capture.
Limitations
Detects and alerts only; it does not block traffic.
The local API has no authentication.
The Isolation Forest model has not been shown to detect attacks reliably.
Tested on Linux (loopback interface); verify on your Windows setup.
Responsible use

Monitor and scan only networks and devices you own or have permission to test.
