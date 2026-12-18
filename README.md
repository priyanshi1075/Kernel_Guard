# Kernel_Guard

eBPF-powered runtime security sandbox for untrusted Python code.
Built with C (eBPF) and Python (bcc).

## Project idea

Untrusted Python code, such as a downloaded pip package, runs with the
full permissions of the user. KernelGuard uses eBPF programs inside the
Linux kernel to watch (and later block) the system calls a script makes.

## Status

- Week 1: eBPF foundations and the bcc loader (done)
- Week 2: syscall hooking and PID filtering (next)
- Week 3: active blocking and policy engine
- Week 4: packaging and polish

## Week 1: what it does

KernelGuard hooks the execve system call with a kprobe. For every
program launched on the system, the kernel sends an event (time, PID,
UID, command and file) to Python through a perf buffer, and the Python
controller prints it.

## How to run

Requirements: Ubuntu 24.04, bpfcc-tools, python3-bpfcc, linux-headers.

    cd Kernel_Guard
    sudo python3 -m kernelguard.controller

In another terminal, run any command, or the harmless test:

    python3 tests/malicious/hello.py

## Project layout

    kernelguard/bpf/guard.c     eBPF C program (runs in the kernel)
    kernelguard/controller.py   loads the BPF program and prints events
    tests/malicious/hello.py    harmless test script
    week1.py                    first single-file prototype
    docs/                       screenshots

## Week 1 result

![execve tracer output](docs/week1snapshot.png)

## What I learned

- eBPF programs are small C programs verified and run inside the kernel.
- A kprobe lets a program run each time a kernel function is called.
- A perf buffer sends events from the kernel to a Python program.
- Python needs exact indentation, and C function names must match exactly.

## Safety

Test only inside a virtual machine. The scripts in tests/malicious/
are harmless simulators, never real malware.
