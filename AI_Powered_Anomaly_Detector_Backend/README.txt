AI POWERED ANOMALY DETECTOR - SETUP AND TESTING

REQUIRED: Windows 10, Python 3.12, Wireshark with TShark, Npcap. No database.
Internet is needed for the first pip install and for Chart.js / Socket.IO / fonts.

START
1. Extract both ZIPs (any location). Close any old backend window.
2. Backend: double-click start.bat. Wait for "Backend running at http://127.0.0.1:5000".
3. Frontend: double-click the frontend's start.bat (or index.html). Login: admin / sentinel123.
If TShark is not found:  set TSHARK_PATH=D:\path\tshark.exe  then run python app.py
If Npcap was installed "for administrators only", run start.bat as Administrator.

SELECT THE INTERFACE
Open Live Packet Monitor and pick from the list (Wi-Fi 2 is preselected). IDs can change after
reboot or VPN install, so go by the name. Same list as: tshark -D

TEST LIVE CAPTURE
Press Start capture, then run:  ping 8.8.8.8   or open a website. Rows, counters and charts should
move. Filter by ICMP or DNS. Press Stop: counters freeze. Each Start clears the session.

TEST ANOMALY DETECTION (only on networks/devices you own or may test)
1. Start capture and browse normally until AI Detection shows ISOLATION FOREST ACTIVE
   (at least 60 s, longer on a quiet network).
2. Port-scan rule: find your router with ipconfig (Default Gateway), then
      python test_portscan.py 192.168.x.1
   Expect "Possible port scanning" in Security Alerts. Do not target your own PC's IP:
   that traffic never crosses Wi-Fi.
3. Volume: from another device or to another LAN device, generate a large burst. A source sending
   100+ packets in 5 s that is far above the baseline peak gives "Traffic spike above baseline".

HOW DETECTION WORKS
- Isolation Forest: per-source 5-second windows, trained on your own first traffic. Alerts are named
  "Unusual traffic pattern (AI)". Whatever happens during learning is treated as normal.
- Rules: port scan (8+ ports on one target in 10 s), 30+ SYNs to one port, 50+ pings in 10 s,
  and traffic spike. These are not AI.
- The baseline is kept until the backend restarts or you change interface.

LIMITS
- Cisco Packet Tracer traffic is simulated inside the program and will not appear on Wi-Fi.
- The table shows the latest 500 packets; on very busy links it samples the newest 200 per 0.5 s.
  Statistics count every packet TShark delivers. PyShark can lag under heavy load.
- The login is a demo. The local API has no authentication, so stop the backend when not in use.

CHANGES
Root causes fixed
- PyShark had no asyncio event loop in the capture thread on Windows (capture stopped at once).
- The copy in the frontend's Backend folder had lost its /api/start and /api/stop routes.
  That duplicate folder is removed; use this backend only.
- Stop did not reliably end capture (an empty PyShark capture object counts as False).
- A failed dumpcap could go unnoticed; its error is now shown.
Backend
- Interface validation, TShark path detection, batched Socket.IO events (packets, stats,
  capture_status, alert), per-session statistics.
- Synthetic training data replaced by learning from real traffic.
Frontend
- Interface dropdown replaces the hard-coded ID 4. All sample packets, figures and alerts removed.
- Stats, charts, alerts and AI page now use live data; network text is escaped; errors are shown.
- Same design, pages and login.
