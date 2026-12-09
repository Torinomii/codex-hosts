# Long-running work and progress checks

Use this before jobs lasting more than a few minutes or unsafe to repeat (builds, migrations, backups, test suites). `codex-hosts` has no job-manager tools by design; run ordinary `exec` commands under a host-side multiplexer and record a job ID or completion log.

After any disconnect, cancellation, or timeout, inspect the existing job and exit log before deciding whether to restart.

## Detach

Detect once: `command -v tmux || command -v screen || echo none`. Prefer `tmux`, then `screen`, then `nohup` (suggest installing `tmux` if needed; do not install it yourself).

```sh
# tmux
tmux new-session -d -s build 'make -j4 > build.log 2>&1; echo EXIT=$? >> build.log; tmux wait-for -S build-done'
tmux has-session -t build 2>/dev/null && echo running || echo session-absent
tmux wait-for build-done            # blocks until completion signal
tmux kill-session -t build

# screen
screen -dmS build sh -c 'make -j4 > build.log 2>&1; echo EXIT=$? >> build.log'
screen -ls | grep -q build && echo running || echo session-absent

# nohup
nohup sh -c 'make -j4 > build.log 2>&1; echo EXIT=$? >> build.log' > /dev/null 2>&1 & echo $! > build.pid
kill -0 "$(cat build.pid)" 2>/dev/null && echo running || echo pid-absent

tail -n 40 build.log
```

On Windows remotes, use the host's native job runner, record its ID, and inspect progress with `Get-Content -Tail 40 build.log`.

## Check efficiently

- Bundle status + log tail into one `exec_many` (`["tmux has-session -t build && echo running || echo session-absent", "tail -n 40 build.log"]`) to reuse one authentication.
- For blocking waits (`tmux wait-for build-done`), set `command_timeout_ms` to the desired wait (ms) and ensure client `tool_timeout_sec` (s) covers it. If a wait times out, check status/log before waiting again.
- Space checks by several minutes (each call on a per-call host re-authenticates and may require a hardware touch). `exec` does not stream—print only what you need next.
