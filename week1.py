from bcc import BPF 

prog =r"""
#include <uapi/linux/ptrace.h>

struct event_t {
    u32 pid;
    u32 uid;
    char comm[16];
    char fname[256];
};
BPF_PERF_OUTPUT(events);

int syscall__execve(struct pt_regs *ctx, const char __user *filename) {
    struct event_t e = {};
    e.pid = bpf_get_current_pid_tgid() >> 32;
    e.uid = bpf_get_current_uid_gid();
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    bpf_probe_read_user_str(&e.fname, sizeof(e.fname), filename);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
"""

b = BPF(text=prog)
b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="syscall__execve")

def handle(cpu, data, size):
    e = b["events"].event(data)
    comm = e.comm.decode("utf-8","replace")
    fname = e.fname.decode("utf-8", "replace")
    print("[execve]", e.pid, e.uid, comm, fname)


b["events"].open_perf_buffer(handle)
print('Watching execve... Press Ctrl-c to stop')
try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    print("\nStopped.")
