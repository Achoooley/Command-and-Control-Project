
#!/usr/bin/env python
# Python 2.7 defensive detection script

import os
import subprocess

SERVICE = "c2-agent.service" #change to sys_maint.service when done
alerts = []

def inspect(command):
    try:
        return subprocess.check_output(
            command, stderr=subprocess.STDOUT
        )
    except (OSError, subprocess.CalledProcessError):
        print("Unable to complete check")
        return None

print("Week4 Defensive Scanner")

# Check 1: Installed systemd services
print("\nChecking installed services...")
units = inspect([
    "systemctl", "list-unit-files",
    "--type=service", "--no-pager"
])

if units is not None:
    for line in units.splitlines():
        if line.split() and line.split()[0] == SERVICE:
            alerts.append("Known service detected: " + line.strip())

# Check 2: Loaded services
print("\nChecking loaded services...")
loaded = inspect([
    "systemctl", "list-units", "--all",
    "--type=service", "--no-pager"
])

if loaded is not None:
    for line in loaded.splitlines():
        if SERVICE in line:
            alerts.append("Loaded service detected: " + line.strip())

# Check 3: Known service files
print("\nChecking service files...")

directories = [
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/run/systemd/system"
]

for directory in directories:
    path = os.path.join(directory, SERVICE)
    if os.path.lexists(path):
        alerts.append("Known service file found: " + path)
        
if alerts:
    for alert in alerts:
        print("ALERT: " + alert)

    print("\nBackdoor indicators detected")
else:
    print("No known indicators detected")
    print("This does not guarantee a good system")

print("\nScan Completed ")
