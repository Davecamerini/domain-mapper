#!/usr/bin/env python3
"""
Domain Mapper - GUI
Launch the Domain Mapper and URL Scanner from a graphical interface.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import threading
import queue
from typing import Optional

# Suppress SSL warnings before importing domain_mapper
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from domain_mapper import DomainMapper, URLScanner


def run_scan(
    domain: str,
    mode: int,
    threads: int,
    output_path: Optional[str],
    result_queue: queue.Queue,
    progress_queue: queue.Queue,
) -> None:
    """Run Domain Mapper or URL Scanner in background. Puts (success, report_text, save_path) on result_queue, progress messages on progress_queue."""
    def progress(msg: str) -> None:
        progress_queue.put(msg)

    try:
        if mode == 1:
            mapper = DomainMapper(domain, verbose=False, threads=threads, progress_callback=progress)
            mapper.map_domain()
            report = mapper.format_human_readable()
            save_path = output_path
            if save_path:
                mapper.save_results(save_path)
        else:
            scanner = URLScanner(domain, verbose=False, threads=threads, progress_callback=progress)
            scanner.scan_urls()
            report = scanner.format_human_readable()
            save_path = output_path
            if save_path:
                scanner.save_results(save_path)
        result_queue.put((True, report, save_path))
    except Exception as e:
        result_queue.put((False, str(e), None))


class DomainMapperApp:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Domain Mapper - Pentesting Tool")
        self.root.minsize(640, 480)
        self.root.geometry("800x600")

        self.result_queue = queue.Queue()
        self.progress_queue = queue.Queue()
        self.worker_thread = None
        self._poll_queue()

        self._build_ui()

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill=tk.BOTH, expand=True)

        # --- Target ---
        target_frame = ttk.LabelFrame(main, text="Target", padding=8)
        target_frame.pack(fill=tk.X, pady=(0, 8))

        ttk.Label(target_frame, text="Domain:").grid(row=0, column=0, sticky=tk.W, padx=(0, 8), pady=4)
        self.domain_var = tk.StringVar(value="example.com")
        self.domain_entry = ttk.Entry(target_frame, textvariable=self.domain_var, width=40)
        self.domain_entry.grid(row=0, column=1, sticky=tk.EW, padx=(0, 8), pady=4)
        target_frame.columnconfigure(1, weight=1)

        # --- Mode ---
        mode_frame = ttk.LabelFrame(main, text="Mode", padding=8)
        mode_frame.pack(fill=tk.X, pady=(0, 8))

        self.mode_var = tk.IntVar(value=1)
        ttk.Radiobutton(
            mode_frame,
            text="Domain Mapper (DNS, subdomains, ports, SSL, tech stack, WHOIS)",
            variable=self.mode_var,
            value=1,
        ).grid(row=0, column=0, columnspan=2, sticky=tk.W, pady=2)
        ttk.Radiobutton(
            mode_frame,
            text="URL Scanner (directories, common paths, status codes)",
            variable=self.mode_var,
            value=2,
        ).grid(row=1, column=0, columnspan=2, sticky=tk.W, pady=2)

        # --- Options ---
        opt_frame = ttk.LabelFrame(main, text="Options", padding=8)
        opt_frame.pack(fill=tk.X, pady=(0, 8))

        ttk.Label(opt_frame, text="Threads:").grid(row=0, column=0, sticky=tk.W, padx=(0, 8), pady=4)
        self.threads_var = tk.StringVar(value="50")
        self.threads_spin = ttk.Spinbox(
            opt_frame,
            textvariable=self.threads_var,
            from_=1,
            to=200,
            width=6,
        )
        self.threads_spin.grid(row=0, column=1, sticky=tk.W, pady=4)

        ttk.Label(opt_frame, text="Save to file (optional):").grid(row=1, column=0, sticky=tk.W, padx=(0, 8), pady=4)
        self.output_var = tk.StringVar()
        output_row = ttk.Frame(opt_frame)
        output_row.grid(row=1, column=1, sticky=tk.EW, pady=4)
        ttk.Entry(output_row, textvariable=self.output_var, width=35).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        ttk.Button(output_row, text="Browse…", command=self._browse_output).pack(side=tk.LEFT)
        opt_frame.columnconfigure(1, weight=1)

        # --- Run ---
        btn_frame = ttk.Frame(main)
        btn_frame.pack(fill=tk.X, pady=(0, 8))

        self.run_btn = ttk.Button(btn_frame, text="Run scan", command=self._on_run)
        self.run_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.status_var = tk.StringVar(value="Ready.")
        self.status_label = ttk.Label(btn_frame, textvariable=self.status_var)
        self.status_label.pack(side=tk.LEFT)

        # --- Progress (step-by-step log) ---
        progress_frame = ttk.LabelFrame(main, text="Progress", padding=8)
        progress_frame.pack(fill=tk.X, pady=(0, 8))

        self.progress_text = scrolledtext.ScrolledText(
            progress_frame,
            wrap=tk.WORD,
            font=("Consolas", 9),
            height=6,
            state=tk.DISABLED,
        )
        self.progress_text.pack(fill=tk.X)

        # --- Results ---
        result_frame = ttk.LabelFrame(main, text="Report", padding=8)
        result_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 8))

        self.report_text = scrolledtext.ScrolledText(
            result_frame,
            wrap=tk.WORD,
            font=("Consolas", 10),
            state=tk.DISABLED,
        )
        self.report_text.pack(fill=tk.BOTH, expand=True)

    def _browse_output(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".md",
            filetypes=[("Markdown", "*.md"), ("All files", "*.*")],
        )
        if path:
            self.output_var.set(path)

    def _on_run(self):
        domain = self.domain_var.get().strip().lower()
        if not domain:
            messagebox.showwarning("Missing domain", "Please enter a target domain.")
            return

        try:
            threads = int(self.threads_var.get())
            if threads < 1 or threads > 500:
                raise ValueError("Threads must be between 1 and 500")
        except ValueError as e:
            messagebox.showwarning("Invalid threads", str(e))
            return

        output_path = self.output_var.get().strip() or None
        if output_path and not output_path.endswith(".md"):
            output_path = output_path + ".md"

        self.run_btn.config(state=tk.DISABLED)
        self.status_var.set("Scanning… (this may take a while)")
        self._set_report_text("")
        self._clear_progress()
        self._append_progress("Scan started.")

        self.worker_thread = threading.Thread(
            target=run_scan,
            args=(
                domain,
                self.mode_var.get(),
                threads,
                output_path,
                self.result_queue,
                self.progress_queue,
            ),
            daemon=True,
        )
        self.worker_thread.start()

    def _poll_queue(self):
        # Drain progress messages first
        try:
            while True:
                msg = self.progress_queue.get_nowait()
                self._append_progress(msg)
        except queue.Empty:
            pass
        # Then check for final result
        try:
            while True:
                success, report_or_error, save_path = self.result_queue.get_nowait()
                self._apply_result(success, report_or_error, save_path)
        except queue.Empty:
            pass
        self.root.after(200, self._poll_queue)

    def _apply_result(self, success: bool, report_or_error: str, save_path: Optional[str]):
        self.run_btn.config(state=tk.NORMAL)
        if success:
            self._append_progress("Scan complete.")
            self.status_var.set("Done.")
            self._set_report_text(report_or_error)
            if save_path:
                self.status_var.set(f"Done. Saved to {save_path}")
        else:
            self._append_progress("Scan failed.")
            self.status_var.set("Error.")
            self._set_report_text(f"Error:\n{report_or_error}")
            messagebox.showerror("Scan failed", report_or_error)

    def _clear_progress(self):
        self.progress_text.config(state=tk.NORMAL)
        self.progress_text.delete(1.0, tk.END)
        self.progress_text.config(state=tk.DISABLED)

    def _append_progress(self, message: str):
        self.progress_text.config(state=tk.NORMAL)
        self.progress_text.insert(tk.END, message + "\n")
        self.progress_text.see(tk.END)
        self.progress_text.config(state=tk.DISABLED)

    def _set_report_text(self, text: str):
        self.report_text.config(state=tk.NORMAL)
        self.report_text.delete(1.0, tk.END)
        self.report_text.insert(tk.END, text)
        self.report_text.config(state=tk.DISABLED)

    def run(self):
        self.root.mainloop()


def main():
    app = DomainMapperApp()
    app.run()


if __name__ == "__main__":
    main()
