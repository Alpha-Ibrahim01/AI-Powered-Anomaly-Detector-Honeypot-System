"""Makes real TCP connection attempts to 30 ports. Use only on a device you own, e.g. your router."""
import ipaddress, socket, sys
target = sys.argv[1]
if not ipaddress.ip_address(target).is_private:
    sys.exit("Private (LAN) addresses only.")
for port in range(20, 50):
    s = socket.socket(); s.settimeout(0.2); s.connect_ex((target, port)); s.close()
print("Done. Check Security Alerts.")
