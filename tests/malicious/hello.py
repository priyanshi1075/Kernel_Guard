import subprocess
import time

print("hello.py: starting harmless test")
for cmd in (["ls", "/tmp"], ["whoami"], ["date"]):
    subprocess.run(cmd, stdout=subprocess.DEVNULL)
    time.sleep(1)
print("hello.py: done")
