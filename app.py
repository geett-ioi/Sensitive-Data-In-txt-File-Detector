"""
app.py — Sensitive Data Exposure Detector

"""

import tkinter as tk
from tkinter import ttk, messagebox
from tkinter import filedialog
from pathlib import Path
import csv

from scanner import scan_and_summarize

CSV_FILE = Path("findings.csv")
REPORT_FILE = Path("report.txt")

# Colors
PINK_LIGHT = "#ffe6f2"       # baby pink background
PINK_DARK = "#ffb6c1"        # soft pink
PINK_BUTTON_OLD = "#ffc1e3"  # old button pink
PINK_BUTTON_NEW = "#ffcad4"  # new slightly different pink
PINK_BUTTON_HOVER = "#ff9ed4"  # hover pink
WHITE = "#ffffff"
TEXT_DARK = "#4a4a4a"
TEXT_PINK = "#8b5a7a"
GREEN = "#10b981"
ORANGE = "#f59e0b"
RED = "#ef4444"


def save_csv(findings):
    with CSV_FILE.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["line_number", "category", "match", "score", "line"]
        )
        writer.writeheader()
        writer.writerows(findings)


def save_report(summary, file_path):
    lines = []
    lines.append("SENSITIVE DATA EXPOSURE REPORT")
    lines.append("=" * 60)
    lines.append(f"Generated: {summary['generated_at']}")
    lines.append(f"Source file: {file_path}")
    lines.append(f"Total findings: {len(summary['findings'])}")
    lines.append(f"Total risk score: {summary['total_score']}")
    lines.append(f"Risk level: {summary['risk_level']}")
    lines.append("")
    lines.append("Category breakdown:")

    if summary["category_counts"]:
        for cat, count in sorted(summary["category_counts"].items(), key=lambda x: x[1], reverse=True):
            lines.append(f"- {cat}: {count}")
    else:
        lines.append("- No sensitive data found.")

    lines.append("")
    lines.append("Top findings:")
    if summary["findings"]:
        for finding in summary["findings"][:10]:
            lines.append(
                f"- Line {finding['line_number']} | {finding['category']} | "
                f"Score {finding['score']} | Match: {finding['match']}"
            )
    else:
        lines.append("- No findings to show.")

    REPORT_FILE.write_text("\n".join(lines), encoding="utf-8")


class CuteButton(tk.Button):
    """A cute rounded button with hover effect."""
    def __init__(self, parent, text="", command=None, **kwargs):
        super().__init__(parent, text=text, command=command, **kwargs)
        self.bg_normal = PINK_BUTTON_NEW
        self.bg_hover = PINK_BUTTON_HOVER
        self.configure(
            bg=self.bg_normal,
            fg=WHITE,
            font=("Comic Sans MS", 12, "bold"),
            relief="flat",
            cursor="hand2",
            padx=25,
            pady=10,
            borderwidth=0,
            highlightthickness=0
        )
        self.bind("<Enter>", self.on_enter)
        self.bind("<Leave>", self.on_leave)

    def on_enter(self, event):
        self.configure(bg=self.bg_hover)

    def on_leave(self, event):
        self.configure(bg=self.bg_normal)


class DetectorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Sensitive Data Detector ✨")
        self.root.geometry("1000x700")
        self.root.configure(bg=PINK_LIGHT)

        self.selected_file = tk.StringVar(value="No file selected")
        self.summary_data = None

        self.build_ui()

    def build_ui(self):
        # Header
        header = tk.Frame(self.root, bg=WHITE, height=80)
        header.pack(fill="x", padx=30, pady=20)
        header.config(height=80)

        title = tk.Label(
            header,
            text="✨ Sensitive Data Exposure Detector ✨",
            bg=WHITE,
            fg=PINK_DARK,
            font=("Comic Sans MS", 22, "bold")
        )
        title.pack(anchor="center", pady=(10, 0))

        subtitle = tk.Label(
            header,
            text="Scan text files for emails, passwords, tokens, and other risky data 💕",
            bg=WHITE,
            fg=TEXT_PINK,
            font=("Comic Sans MS", 11)
        )
        subtitle.pack(anchor="center")

        # Top Bar with CENTERED buttons
        top_bar = tk.Frame(self.root, bg=PINK_LIGHT)
        top_bar.pack(fill="x", padx=30, pady=15)

        # Center the buttons using pack with expand=False
        button_container = tk.Frame(top_bar, bg=PINK_LIGHT)
        button_container.pack(side="top", anchor="center")

        choose_btn = CuteButton(button_container, text="📂 Choose File", command=self.choose_file)
        choose_btn.pack(side="left", padx=15)

        scan_btn = CuteButton(button_container, text="🔍 Scan Now", command=self.scan_file)
        scan_btn.pack(side="left", padx=15)

        file_label = tk.Label(
            self.root,
            textvariable=self.selected_file,
            bg=PINK_LIGHT,
            fg=TEXT_DARK,
            font=("Comic Sans MS", 10, "italic"),
            anchor="center"
        )
        file_label.pack(fill="x", padx=30, pady=(0, 10))

        # Stats Frame
        stats_frame = tk.Frame(self.root, bg=WHITE, height=60)
        stats_frame.pack(fill="x", padx=30, pady=10)
        stats_frame.config(height=60)

        self.risk_label = tk.Label(
            stats_frame,
            text="Risk: NONE",
            bg=WHITE,
            fg=GREEN,
            font=("Comic Sans MS", 13, "bold")
        )
        self.risk_label.pack(side="left", padx=(20, 30))

        self.score_label = tk.Label(
            stats_frame,
            text="Total Score: 0",
            bg=WHITE,
            fg=TEXT_DARK,
            font=("Comic Sans MS", 13, "bold")
        )
        self.score_label.pack(side="left", padx=30)

        self.count_label = tk.Label(
            stats_frame,
            text="Findings: 0",
            bg=WHITE,
            fg=TEXT_DARK,
            font=("Comic Sans MS", 13, "bold")
        )
        self.count_label.pack(side="left", padx=30)

        # Table
        table_frame = tk.Frame(self.root, bg=PINK_LIGHT)
        table_frame.pack(fill="both", expand=True, padx=30, pady=15)

        columns = ("line", "category", "match", "score", "excerpt")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")

        self.tree.heading("line", text="Line")
        self.tree.heading("category", text="Category")
        self.tree.heading("match", text="Match")
        self.tree.heading("score", text="Score")
        self.tree.heading("excerpt", text="Line Excerpt")

        self.tree.column("line", width=60, anchor="center")
        self.tree.column("category", width=200)
        self.tree.column("match", width=220)
        self.tree.column("score", width=70, anchor="center")
        self.tree.column("excerpt", width=400)

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Status
        bottom_frame = tk.Frame(self.root, bg=PINK_LIGHT)
        bottom_frame.pack(fill="x", padx=30, pady=(0, 15))

        self.status = tk.Label(
            bottom_frame,
            text="Ready ✨",
            bg=PINK_LIGHT,
            fg=TEXT_DARK,
            font=("Comic Sans MS", 10)
        )
        self.status.pack(anchor="center")

    def choose_file(self):
        file_path = filedialog.askopenfilename(
            title="Select a text file",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        if file_path:
            self.selected_file.set(file_path)
            self.status.config(text="File selected 💕 Click Scan Now")

    def scan_file(self):
        file_str = self.selected_file.get()
        if file_str == "No file selected":
            messagebox.showwarning("Warning 💕", "Please choose a file first!")
            return

        file_path = Path(file_str)

        try:
            self.summary_data = scan_and_summarize(file_path)
        except Exception as e:
            messagebox.showerror("Error 💔", str(e))
            return

        findings = self.summary_data["findings"]
        self.clear_table()

        for finding in findings:
            self.tree.insert(
                "",
                "end",
                values=(
                    finding["line_number"],
                    finding["category"],
                    finding["match"],
                    finding["score"],
                    finding["line"],
                )
            )

        save_csv(findings)
        save_report(self.summary_data, file_path)

        self.risk_label.config(text=f"Risk: {self.summary_data['risk_level']}")
        self.score_label.config(text=f"Total Score: {self.summary_data['total_score']}")
        self.count_label.config(text=f"Findings: {len(findings)}")

        if self.summary_data["risk_level"] == "HIGH":
            self.risk_label.config(fg=RED)
            messagebox.showerror(
                "⚠️ High Risk Alert!",
                "High-risk sensitive data was found!\n\nPlease review the findings immediately 💔"
            )
        elif self.summary_data["risk_level"] == "MEDIUM":
            self.risk_label.config(fg=ORANGE)
            messagebox.showwarning(
                "⚠️ Medium Risk Alert",
                "Some sensitive data was found!\n\nPlease review and clean the file 💕"
            )
        elif self.summary_data["risk_level"] == "LOW":
            self.risk_label.config(fg=GREEN)
            messagebox.showinfo(
                "💕 Low Risk Alert",
                "A few low-risk items were found."
            )
        else:
            self.risk_label.config(fg=GREEN)
            messagebox.showinfo(
                "✨ Clean Scan!",
                "No sensitive data found! Your file is safe 💖"
            )

        self.status.config(text=f"Scan complete ✨ Saved {len(findings)} findings to findings.csv and report.txt 💕")

    def clear_table(self):
        for row in self.tree.get_children():
            self.tree.delete(row)


def main():
    root = tk.Tk()
    app = DetectorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()