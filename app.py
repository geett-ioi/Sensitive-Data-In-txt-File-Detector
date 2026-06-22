"""
app.py — Sensitive Data Exposure Detector Pro ✨

This is the main GUI file for the project.
It creates a cute baby-pink window where users can:
- Choose a text file to scan
- Click "Scan Now" to detect sensitive data
- See findings in a table
- Get alert popups based on risk level
- Automatically save findings.csv and report.txt
"""

# Import tkinter for GUI
import tkinter as tk
from tkinter import ttk, messagebox
from tkinter import filedialog

# Import Path to handle file paths
from pathlib import Path

# Import csv module to write CSV files
import csv

# Import our scanner function from scanner.py
from scanner import scan_and_summarize


# ============================================================
# FILE PATHS FOR OUTPUT
# ============================================================
# These will be saved in the SAME folder where app.py is located
CSV_FILE = Path("findings.csv")
REPORT_FILE = Path("report.txt")


# ============================================================
# COLORS FOR THE BABY-PINK THEME
# ============================================================
PINK_LIGHT = "#ffe6f2"       # baby pink background color
PINK_DARK = "#ffb6c1"        # soft pink for text
PINK_BUTTON_OLD = "#ffc1e3"  # old button pink (not used)
PINK_BUTTON_NEW = "#ffcad4"  # new slightly different pink for buttons
PINK_BUTTON_HOVER = "#ff9ed4"  # pink color when hovering over button
WHITE = "#ffffff"             # white background
TEXT_DARK = "#4a4a4a"         # dark gray text
TEXT_PINK = "#8b5a7a"         # pink text
GREEN = "#10b981"             # green for low risk
ORANGE = "#f59e0b"            # orange for medium risk
RED = "#ef4444"               # red for high risk


# ============================================================
# FUNCTION: save_csv
# ============================================================
# What this does:
# - Takes the list of findings (sensitive data detected)
# - Writes them to a CSV file (findings.csv)
# - CSV can be opened in Excel or Google Sheets
def save_csv(findings):
    # Open the CSV file for writing
    with CSV_FILE.open("w", newline="", encoding="utf-8") as f:
        # Create a CSV writer that writes dictionaries
        writer = csv.DictWriter(
            f,
            # Define the column names in the CSV
            fieldnames=["line_number", "category", "match", "score", "line"]
        )
        # Write the header row (column names)
        writer.writeheader()
        # Write all the findings as rows
        writer.writerows(findings)


# ============================================================
# FUNCTION: save_report
# ============================================================
# What this does:
# - Takes the summary data and file path
# - Creates a human-readable text report (report.txt)
# - Shows total findings, risk level, and top matches
def save_report(summary, file_path):
    # Create a list of text lines for the report
    lines = []
    
    # Add report title
    lines.append("SENSITIVE DATA EXPOSURE REPORT")
    lines.append("=" * 60)
    
    # Add metadata (when, what file, how many findings)
    lines.append(f"Generated: {summary['generated_at']}")
    lines.append(f"Source file: {file_path}")
    lines.append(f"Total findings: {len(summary['findings'])}")
    lines.append(f"Total risk score: {summary['total_score']}")
    lines.append(f"Risk level: {summary['risk_level']}")
    lines.append("")
    
    # Add category breakdown (how many of each type)
    lines.append("Category breakdown:")
    
    if summary["category_counts"]:
        # Sort categories by count (highest first)
        for cat, count in sorted(summary["category_counts"].items(), key=lambda x: x[1], reverse=True):
            lines.append(f"- {cat}: {count}")
    else:
        lines.append("- No sensitive data found.")
    
    lines.append("")
    
    # Add top 10 findings
    lines.append("Top findings:")
    if summary["findings"]:
        for finding in summary["findings"][:10]:
            lines.append(
                f"- Line {finding['line_number']} | {finding['category']} | "
                f"Score {finding['score']} | Match: {finding['match']}"
            )
    else:
        lines.append("- No findings to show.")
    
    lines.append("")
    
    # Add recommendations
    lines.append("Suggested next steps:")
    lines.append("- Remove exposed secrets from the file.")
    lines.append("- Replace real values with placeholders.")
    lines.append("- Store secrets in a secure vault or environment variables.")
    lines.append("- Review who has access to the data.")
    
    # Write all lines to the report.txt file
    REPORT_FILE.write_text("\n".join(lines), encoding="utf-8")


# ============================================================
# CLASS: CuteButton
# ============================================================
# What this does:
# - Creates a custom button with hover effect
# - Changes color when you hover over it
# - Makes the UI look cute and interactive
class CuteButton(tk.Button):
    """A cute rounded button with hover effect."""
    
    def __init__(self, parent, text="", command=None, **kwargs):
        # Initialize the parent Button class
        super().__init__(parent, text=text, command=command, **kwargs)
        
        # Set the normal and hover colors
        self.bg_normal = PINK_BUTTON_NEW
        self.bg_hover = PINK_BUTTON_HOVER
        
        # Configure the button style
        self.configure(
            bg=self.bg_normal,              # background color
            fg=WHITE,                       # text color (white)
            font=("Comic Sans MS", 12, "bold"),  # font style
            relief="flat",                  # no border
            cursor="hand2",                 # show hand cursor
            padx=25,                        # horizontal padding
            pady=10,                        # vertical padding
            borderwidth=0,                  # no border width
            highlightthickness=0            # no highlight thickness
        )
        
        # Bind hover events to change color
        self.bind("<Enter>", self.on_enter)
        self.bind("<Leave>", self.on_leave)
    
    # When mouse enters (hover)
    def on_enter(self, event):
        self.configure(bg=self.bg_hover)
    
    # When mouse leaves
    def on_leave(self, event):
        self.configure(bg=self.bg_normal)


# ============================================================
# CLASS: DetectorApp
# ============================================================
# What this does:
# - Main class that creates the entire GUI window
# - Handles all button clicks and file operations
class DetectorApp:
    def __init__(self, root):
        # Set up the main window
        self.root = root
        self.root.title("Sensitive Data Detector ✨")
        self.root.geometry("1000x700")  # window size
        self.root.configure(bg=PINK_LIGHT)  # background color
        
        # Variable to store the selected file path
        self.selected_file = tk.StringVar(value="No file selected")
        
        # Variable to store scan results
        self.summary_data = None
        
        # Build the UI
        self.build_ui()
    
    # ============================================================
    # METHOD: build_ui
    # ============================================================
    # What this does:
    # - Creates all the GUI elements (header, buttons, table, labels)
    def build_ui(self):
        # ----- HEADER SECTION -----
        header = tk.Frame(self.root, bg=WHITE, height=80)
        header.pack(fill="x", padx=30, pady=20)
        header.config(height=80)
        
        # App title
        title = tk.Label(
            header,
            text="✨ Sensitive Data Exposure Detector ✨",
            bg=WHITE,
            fg=PINK_DARK,
            font=("Comic Sans MS", 22, "bold")
        )
        title.pack(anchor="center", pady=(10, 0))
        
        # App subtitle
        subtitle = tk.Label(
            header,
            text="Scan text files for emails, passwords, tokens, and other risky data 💕",
            bg=WHITE,
            fg=TEXT_PINK,
            font=("Comic Sans MS", 11)
        )
        subtitle.pack(anchor="center")
        
        # ----- BUTTONS SECTION -----
        top_bar = tk.Frame(self.root, bg=PINK_LIGHT)
        top_bar.pack(fill="x", padx=30, pady=15)
        
        # Container to center the buttons
        button_container = tk.Frame(top_bar, bg=PINK_LIGHT)
        button_container.pack(side="top", anchor="center")
        
        # Choose File button
        choose_btn = CuteButton(button_container, text="📂 Choose File", command=self.choose_file)
        choose_btn.pack(side="left", padx=15)
        
        # Scan Now button
        scan_btn = CuteButton(button_container, text="🔍 Scan Now", command=self.scan_file)
        scan_btn.pack(side="left", padx=15)
        
        # File path label
        file_label = tk.Label(
            self.root,
            textvariable=self.selected_file,
            bg=PINK_LIGHT,
            fg=TEXT_DARK,
            font=("Comic Sans MS", 10, "italic"),
            anchor="center"
        )
        file_label.pack(fill="x", padx=30, pady=(0, 10))
        
        # ----- STATS SECTION -----
        stats_frame = tk.Frame(self.root, bg=WHITE, height=60)
        stats_frame.pack(fill="x", padx=30, pady=10)
        stats_frame.config(height=60)
        
        # Risk label
        self.risk_label = tk.Label(
            stats_frame,
            text="Risk: NONE",
            bg=WHITE,
            fg=GREEN,
            font=("Comic Sans MS", 13, "bold")
        )
        self.risk_label.pack(side="left", padx=(20, 30))
        
        # Score label
        self.score_label = tk.Label(
            stats_frame,
            text="Total Score: 0",
            bg=WHITE,
            fg=TEXT_DARK,
            font=("Comic Sans MS", 13, "bold")
        )
        self.score_label.pack(side="left", padx=30)
        
        # Findings count label
        self.count_label = tk.Label(
            stats_frame,
            text="Findings: 0",
            bg=WHITE,
            fg=TEXT_DARK,
            font=("Comic Sans MS", 13, "bold")
        )
        self.count_label.pack(side="left", padx=30)
        
        # ----- TABLE SECTION -----
        table_frame = tk.Frame(self.root, bg=PINK_LIGHT)
        table_frame.pack(fill="both", expand=True, padx=30, pady=15)
        
        # Define table columns
        columns = ("line", "category", "match", "score", "excerpt")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        
        # Set column headers
        self.tree.heading("line", text="Line")
        self.tree.heading("category", text="Category")
        self.tree.heading("match", text="Match")
        self.tree.heading("score", text="Score")
        self.tree.heading("excerpt", text="Line Excerpt")
        
        # Set column widths
        self.tree.column("line", width=60, anchor="center")
        self.tree.column("category", width=200)
        self.tree.column("match", width=220)
        self.tree.column("score", width=70, anchor="center")
        self.tree.column("excerpt", width=400)
        
        # Add scrollbar
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        
        # Pack table and scrollbar
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # ----- STATUS SECTION -----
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
    
    # ============================================================
    # METHOD: choose_file
    # ============================================================
    # What this does:
    # - Opens file dialog to select a text file
    # - Stores the file path in selected_file variable
    def choose_file(self):
        file_path = filedialog.askopenfilename(
            title="Select a text file",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        if file_path:
            self.selected_file.set(file_path)
            self.status.config(text="File selected 💕 Click Scan Now")
    
    # ============================================================
    # METHOD: scan_file
    # ============================================================
    # What this does:
    # - Gets the selected file path
    # - Calls scanner.py to scan for sensitive data
    # - Shows findings in the table
    # - Saves CSV and report files
    # - Shows alert popup based on risk level
    def scan_file(self):
        file_str = self.selected_file.get()
        
        # Check if a file was selected
        if file_str == "No file selected":
            messagebox.showwarning("Warning 💕", "Please choose a file first!")
            return
        
        file_path = Path(file_str)
        
        # Try to scan the file
        try:
            self.summary_data = scan_and_summarize(file_path)
        except Exception as e:
            messagebox.showerror("Error 💔", str(e))
            return
        
        # Get the findings list
        findings = self.summary_data["findings"]
        
        # Clear the table before showing new results
        self.clear_table()
        
        # Add each finding to the table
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
        
        # SAVE THE FILES HERE!
        save_csv(findings)                # creates findings.csv
        save_report(self.summary_data, file_path)  # creates report.txt
        
        # Update the stats labels
        self.risk_label.config(text=f"Risk: {self.summary_data['risk_level']}")
        self.score_label.config(text=f"Total Score: {self.summary_data['total_score']}")
        self.count_label.config(text=f"Findings: {len(findings)}")
        
        # Show alert popup based on risk level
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
        
        # Update status message
        self.status.config(text=f"Scan complete ✨ Saved {len(findings)} findings to findings.csv and report.txt 💕")
    
    # ============================================================
    # METHOD: clear_table
    # ============================================================
    # What this does:
    # - Removes all rows from the findings table
    # - Prepares the table for new results
    def clear_table(self):
        for row in self.tree.get_children():
            self.tree.delete(row)


# ============================================================
# FUNCTION: main
# ============================================================
# What this does:
# - Creates the main window
# - Starts the DetectorApp
# - Runs the GUI loop
def main():
    root = tk.Tk()
    app = DetectorApp(root)
    root.mainloop()


# ============================================================
# MAIN ENTRY POINT
# ============================================================
# This runs when you execute app.py
if __name__ == "__main__":
    main()

    