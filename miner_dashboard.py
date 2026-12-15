"""Local macOS dashboard for the Bitcoin miner."""
import json
import os
import re
import signal
import subprocess
import sys
import tkinter as tk
from datetime import datetime
from pathlib import Path
from time import monotonic
from tkinter import ttk

REPO = Path(__file__).resolve().parent
PAYOUT = "bc1qe3sxhwgqw54fdvyq9sr3sqwvd3h2k3vvrjr0fk"
MODES = {
    "Ranked": "--version-ranked-branches",
    "Hybrid test": "--version-hybrid",
    "Fixed version": "--fixed-version",
    "Tip rotation": "--version-tip-rotation",
}
DURATIONS = {"10 minutes": 600, "1 hour": 3600, "8 hours": 28800, "Until stopped": 0}


class Dashboard:
    def __init__(self, window):
        self.window = window
        self.process = self.log = self.console = None
        self.closing = self.stopping = False
        self.mode = tk.StringVar(value="Ranked")
        self.duration = tk.StringVar(value="10 minutes")
        self.version = tk.StringVar(value="210f8000")
        self.status = tk.StringVar(value="Ready to start")
        self.work = tk.StringVar(value="No session")
        self.lowest = tk.StringVar(value="—")
        self.result = tk.StringVar(value="Accepted blocks: 0")
        self.window.title("Bitcoin Miner")
        self.window.minsize(650, 340)
        panel = ttk.Frame(window, padding=24)
        panel.pack(fill="both", expand=True)
        panel.columnconfigure(1, weight=1)
        ttk.Label(panel, text="Bitcoin Miner", font=("", 24, "bold")).grid(
            row=0, columnspan=2, sticky="w", pady=(0, 14))
        for row, label, value, options in (
            (1, "Strategy", self.mode, MODES), (2, "Duration", self.duration, DURATIONS),
        ):
            ttk.Label(panel, text=label).grid(row=row, column=0, sticky="w", padx=(0, 16))
            ttk.Combobox(panel, textvariable=value, values=list(options), state="readonly").grid(
                row=row, column=1, sticky="ew", pady=3)
        ttk.Label(panel, text="Fixed version").grid(row=3, column=0, sticky="w")
        version_input = ttk.Entry(panel, textvariable=self.version)
        version_input.grid(row=3, column=1, sticky="ew", pady=3)
        def update_version(*_):
            version_input.configure(state="normal" if self.mode.get() == "Fixed version" else "disabled")
        self.mode.trace_add("write", update_version)
        update_version()
        actions = ttk.Frame(panel)
        actions.grid(row=4, columnspan=2, sticky="w", pady=14)
        self.start_button = ttk.Button(actions, text="Start", command=self.start)
        self.stop_button = ttk.Button(actions, text="Stop", command=self.stop, state="disabled")
        self.log_button = ttk.Button(actions, text="Open Log", command=self.open_log, state="disabled")
        for button in (self.start_button, self.stop_button, self.log_button):
            button.pack(side="left", padx=(0, 8))
        for row, field in ((5, self.status), (6, self.work), (9, self.result)):
            ttk.Label(panel, textvariable=field, wraplength=580).grid(
                row=row, columnspan=2, sticky="w", pady=4)
        ttk.Label(panel, text="Lowest logged hash").grid(row=7, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Entry(panel, textvariable=self.lowest, state="readonly", font="TkFixedFont").grid(
            row=8, columnspan=2, sticky="ew")
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.poll()

    def start(self):
        if self.process:
            return
        if subprocess.run(["pgrep", "-f", "[l]ive_solo.py"], capture_output=True).returncode == 0:
            self.status.set("Stop the running miner before starting a dashboard session.")
            return
        mode = self.mode.get()
        seconds = DURATIONS[self.duration.get()]
        flags = [MODES[mode]]
        if mode == "Fixed version":
            version = self.version.get().strip()
            if seconds == 0 or not re.fullmatch(r"[0-9a-fA-F]{8}", version):
                self.status.set("Choose a timed run and an eight-digit hexadecimal version.")
                return
            flags.append(version)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        self.log = REPO / f"miner-dashboard-{stamp}.jsonl"
        self.console = self.log.with_suffix(".console.txt")
        try:
            with self.console.open("w") as output:
                self.process = subprocess.Popen([
                    "caffeinate", "-i", "-s", sys.executable, "-u", str(REPO / "live_solo.py"),
                    *flags, "--seconds", str(seconds), "--reuse-rounds",
                    "--payout-address", PAYOUT, "--log", str(self.log),
                ], cwd=REPO, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        except OSError as error:
            self.status.set(str(error))
            return
        self.offset = self.hashes = self.sweeps = self.accepted = 0
        self.best = None
        self.ratio = None
        self.started = monotonic()
        self.elapsed = None
        self.stopping = False
        self.status.set(f"Starting · {mode}")
        self.lowest.set("Waiting for a logged hash")
        self.result.set("Accepted blocks: 0")
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")

    def read_log(self):
        if not self.log.exists():
            return
        self.log_button.configure(state="normal")
        with self.log.open("rb") as stream:
            stream.seek(self.offset)
            for line in stream:
                if not line.endswith(b"\n"):
                    break
                self.offset += len(line)
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                event = row.get("event")
                if event == "rotation_tip" and not self.stopping:
                    self.status.set(f"Tip {row['height']:,} · {row['policy']}")
                if event == "version_coverage":
                    self.hashes += row["nonce_stop_exclusive"] - row["nonce_start"]
                elif event == "coverage":
                    self.hashes += row["distinct_hashes"]
                    self.sweeps += bool(row.get("full_sweep"))
                elif event == "interval":
                    self.hashes = max(self.hashes, row.get("distinct_hashes", 0))
                elif event == "version_complete":
                    self.sweeps += 1
                elif event == "accepted":
                    self.accepted += 1
                elif event == "summary":
                    self.hashes = row["distinct_hashes"]
                    self.accepted = max(self.accepted, row["accepted_blocks"])
                    self.elapsed = row.get("elapsed_seconds")
                digest = row.get("best_hash") if event == "version_coverage" else (
                    row.get("hash") if event == "low_hash" else None)
                if digest and (self.best is None or digest < self.best):
                    self.best = digest
                    self.ratio = row.get("best_ratio", row.get("hash_to_network_target"))
                    self.lowest.set(digest)

    def poll(self):
        if self.process:
            code = self.process.poll()
            self.read_log()
            rate = self.hashes / max(self.elapsed or (monotonic() - self.started), 1) / 1e6
            ratio = f" · hash / target {self.ratio:,.6g}" if self.ratio is not None else ""
            self.work.set(f"{self.hashes:,} hashes · {rate:,.1f} MH/s · {self.sweeps:,} sweeps{ratio}")
            self.result.set(f"Block accepted! Total: {self.accepted}" if self.accepted else "Accepted blocks: 0")
            if code is not None:
                if self.stopping or code == 0:
                    self.status.set("Stopped" if self.stopping else "Session finished")
                else:
                    with self.console.open("rb") as output:
                        output.seek(max(0, self.console.stat().st_size - 2048))
                        lines = output.read().decode(errors="replace").splitlines()
                    self.status.set(lines[-1] if lines else f"Miner exited with status {code}")
                self.process = None
                self.start_button.configure(state="normal")
                self.stop_button.configure(state="disabled")
        if self.closing and self.process is None:
            self.window.destroy()
        else:
            self.window.after(750, self.poll)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.stopping = True
            self.status.set("Stopping…")
            self.stop_button.configure(state="disabled")
            try:
                os.killpg(self.process.pid, signal.SIGINT)
            except ProcessLookupError:
                pass

    def open_log(self):
        if self.log and self.log.exists():
            subprocess.Popen(["open", str(self.log)])

    def close(self):
        self.closing = True
        self.stop()


if __name__ == "__main__":
    window = tk.Tk()
    dashboard = Dashboard(window)
    window.mainloop()
