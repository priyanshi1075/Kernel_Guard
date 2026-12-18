import os
import sys
import time

from bcc import BPF

BPF_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bpf", "guard.c")

HEADER = "%-8s %-8s %-6s %-16s %s" % ("TIME", "PID", "UID", "COMMAND", "FILE")


def main():
    if os.geteuid() != 0:
        sys.exit("Run with sudo: sudo python3 -m kernelguard.controller")

    b = BPF(src_file=BPF_SRC)
    b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="syscall__execve")

    def handle(cpu, data, size):
        e = b["events"].event(data)
        comm = e.comm.decode("utf-8", "replace")
        fname = e.fname.decode("utf-8", "replace")
        now = time.strftime("%H:%M:%S")
        print("%-8s %-8d %-6d %-16s %s" % (now, e.pid, e.uid, comm, fname))

    b["events"].open_perf_buffer(handle)
    print("KernelGuard watching execve... Press Ctrl-C to stop")
    print(HEADER)
    try:
        while True:
            b.perf_buffer_poll()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
